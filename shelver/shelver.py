"""Shelver copies finished downloads into the Plex library.

It exists so that an agent can file a download without holding write access to
the media drive. The agent names a finished download and a library folder.
Every rule that protects the library is enforced here, in code.

What it can do:
- Read the finished downloads folder, which is mounted read-only.
- Create new folders and new files under `movies/` and `shows/`.

What it cannot do, because no code path exists for it:
- Delete, rename, move or replace anything that is already in the library.
- Write outside those two library folders.

Every reply carries a `text` field written for the agent to read. A refusal
says what was wrong and what to try next, so the caller never has to guess.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import secrets
import shutil
import sys
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

MOVIES = "movies"
SHOWS = "shows"
LIBRARY_ROOTS = (MOVIES, SHOWS)
# The value `create` must carry before a new top-level folder is made.
CREATE_VALUE = {MOVIES: "movie", SHOWS: "show"}

VIDEO_EXTENSIONS = frozenset(
    {".mkv", ".mp4", ".avi", ".m4v", ".mov", ".webm", ".wmv", ".mpg", ".mpeg", ".ts"}
)
SUBTITLE_EXTENSIONS = frozenset({".srt", ".sub", ".idx", ".ass", ".ssa", ".vtt"})
EXTRA_EXTENSIONS = frozenset({".nfo", ".jpg", ".jpeg", ".png"})

# Folders inside a release that hold no part of the film or episode.
JUNK_FOLDERS = frozenset({"sample", "samples", "proof", "screens", "screenshots"})
# Transmission adds this suffix to a file it has not finished writing.
PARTIAL_SUFFIX = ".part"

# The media drive is exFAT, which rejects these characters in a name.
FORBIDDEN_NAME_CHARACTERS = frozenset('"*/:<>?\\|')
MAX_NAME_LENGTH = 255

COPY_CHUNK_BYTES = 4 * 1024**2
MAX_REQUEST_BYTES = 256 * 1024
MAX_SOURCES = 2000
# Longest list of names or files printed in one reply.
MAX_LISTED = 60
CLOSE_TITLE_RATIO = 0.82
FIND_MIN_RATIO = 0.6
FIND_MAX_RESULTS = 10

_MOVIE_FOLDER_RE = re.compile(r"^.+ \(\d{4}\)$")
_YEAR_RE = re.compile(r"\((\d{4})\)\s*$")
_SAMPLE_RE = re.compile(r"(?:^|[._ -])sample(?:[._ -]|$)", re.IGNORECASE)
# S02E03, s02.e03, and multi-episode files such as S02E03E04 or S02E03-E04.
_EPISODE_RE = re.compile(
    r"(?<![a-z0-9])s(\d{1,2})[ ._-]?e(\d{1,3})((?:[ ._-]?e\d{1,3})*)", re.IGNORECASE
)
_EXTRA_EPISODE_RE = re.compile(r"e(\d{1,3})", re.IGNORECASE)
# The older 2x03 form. The digit guards keep 1920x1080 from matching.
_ALT_EPISODE_RE = re.compile(r"(?<!\d)(\d{1,2})x(\d{2,3})(?!\d)", re.IGNORECASE)
# "Season 2", "S02", and release names such as "Show.S02.1080p-GRP".
_SEASON_FOLDER_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:season[ ._-]?(\d{1,2})|s(\d{1,2}))(?![a-z0-9])", re.IGNORECASE
)
_LEADING_ARTICLES = frozenset({"the", "a", "an"})


class Refusal(Exception):
    """A request Shelver will not carry out, with the reason and a next step."""

    def __init__(self, code: str, message: str, status: int = 409, **details):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.details = details


@dataclass(frozen=True)
class Config:
    downloads: Path
    library: Path
    log_file: Path | None = None


@dataclass(frozen=True)
class SourceFile:
    path: Path
    # Where the file lands below the destination folder.
    relative: tuple[str, ...]
    size: int
    kind: str


@dataclass(frozen=True)
class PlannedFile:
    source: Path
    target: Path
    size: int
    kind: str


@dataclass
class Plan:
    destination: str
    files: list[PlannedFile] = field(default_factory=list)
    new_folders: list[Path] = field(default_factory=list)
    already_there: list[Path] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


# --- Names -----------------------------------------------------------------


def name_key(name: str) -> str:
    """Fold a name the way exFAT compares names: without case or Unicode form."""
    return unicodedata.normalize("NFC", name).casefold()


def title_tokens(name: str) -> tuple[str, ...]:
    """Reduce a folder name to comparable words.

    Drops the year, punctuation, accents and a leading article, so that
    "The World's End (2013)" and "Worlds End" compare equal.
    """
    text = unicodedata.normalize("NFKD", name)
    text = "".join(char for char in text if not unicodedata.combining(char))
    text = _YEAR_RE.sub("", text.casefold()).replace("&", " and ")
    text = re.sub(r"['’`]", "", text)
    tokens = re.sub(r"[^a-z0-9]+", " ", text).split()
    if len(tokens) > 1 and tokens[0] in _LEADING_ARTICLES:
        tokens = tokens[1:]
    return tuple(tokens)


def title_year(name: str) -> str | None:
    match = _YEAR_RE.search(name)
    return match.group(1) if match else None


def title_closeness(left: tuple[str, ...], right: tuple[str, ...]) -> str | None:
    """Return "same", "close" or None for two token tuples."""
    if not left or not right:
        return None
    if left == right:
        return "same"
    shorter, longer = sorted((left, right), key=len)
    if longer[: len(shorter)] == shorter:
        return "close"
    ratio = difflib.SequenceMatcher(None, " ".join(left), " ".join(right)).ratio()
    return "close" if ratio >= CLOSE_TITLE_RATIO else None


def episode_tags(name: str) -> frozenset[tuple[int, int]]:
    """Return every (season, episode) pair a file name carries."""
    tags: set[tuple[int, int]] = set()
    for match in _EPISODE_RE.finditer(name):
        season = int(match.group(1))
        tags.add((season, int(match.group(2))))
        for extra in _EXTRA_EPISODE_RE.finditer(match.group(3) or ""):
            tags.add((season, int(extra.group(1))))
    if not tags:
        for match in _ALT_EPISODE_RE.finditer(name):
            tags.add((int(match.group(1)), int(match.group(2))))
    return frozenset(tags)


def season_number(folder_name: str) -> int | None:
    match = _SEASON_FOLDER_RE.search(folder_name)
    if not match:
        return None
    return int(match.group(1) or match.group(2))


def format_tag(tag: tuple[int, int]) -> str:
    return f"S{tag[0]:02d}E{tag[1]:02d}"


def file_kind(name: str) -> str | None:
    extension = os.path.splitext(name)[1].lower()
    if extension in VIDEO_EXTENSIONS:
        return "video"
    if extension in SUBTITLE_EXTENSIONS:
        return "subtitle"
    if extension in EXTRA_EXTENSIONS:
        return "extra"
    return None


def name_problem(name: str) -> str | None:
    """Say why a name cannot be created on the media drive, or return None."""
    if not name or name in (".", ".."):
        return "it is empty or a dot path"
    if name != name.strip():
        return "it starts or ends with a space"
    if name.startswith("."):
        return "it starts with a dot"
    if name.endswith("."):
        return "it ends with a dot"
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        return "it holds a control character"
    bad = sorted(FORBIDDEN_NAME_CHARACTERS.intersection(name))
    if bad:
        return "the media drive does not allow " + " ".join(bad)
    if len(name.encode("utf-16-le")) // 2 > MAX_NAME_LENGTH:
        return f"it is longer than {MAX_NAME_LENGTH} characters"
    return None


def human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB"):
        if value < 1024:
            return f"{value:.0f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


def count_phrase(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def listed(lines: list[str]) -> list[str]:
    """Cap a long list so one reply stays readable."""
    if len(lines) <= MAX_LISTED:
        return lines
    return lines[:MAX_LISTED] + [f"... and {len(lines) - MAX_LISTED} more"]


# --- File system reads -------------------------------------------------------


def visible_entries(directory: Path) -> list[os.DirEntry]:
    """List a folder without dot files, which are macOS metadata here."""
    with os.scandir(directory) as scan:
        entries = [entry for entry in scan if not entry.name.startswith(".")]
    return sorted(entries, key=lambda entry: name_key(entry.name))


def folder_names(directory: Path) -> list[str]:
    return [
        entry.name
        for entry in visible_entries(directory)
        if entry.is_dir(follow_symlinks=False)
    ]


def split_path(text: object, what: str) -> tuple[str, ...]:
    if not isinstance(text, str) or not text.strip("/"):
        raise Refusal("bad_request", f"{what} must be a non-empty path.", 400)
    parts = tuple(text.strip("/").split("/"))
    if any(part in ("", ".", "..") or "\x00" in part for part in parts):
        raise Refusal(
            "bad_path",
            f'{what} "{text}" is not a plain relative path. Use the names Shelver '
            "listed, joined with single slashes.",
            400,
        )
    return parts


def skip_reason(relative: tuple[str, ...]) -> str | None:
    if any(part.startswith(".") for part in relative):
        return "hidden file"
    if any(name_key(part) in JUNK_FOLDERS for part in relative[:-1]):
        return "sample or proof folder"
    stem, _ = os.path.splitext(relative[-1])
    if _SAMPLE_RE.search(stem):
        return "sample clip"
    if file_kind(relative[-1]) is None:
        return "not a video, subtitle, .nfo or image file"
    return None


def gather(source: Path) -> tuple[list[SourceFile], list[tuple[str, str]], bool]:
    """Collect what a download offers.

    Returns the copyable files, the files left behind with a reason each, and
    whether anything is still being downloaded.
    """
    if source.is_file():
        candidates = [(source, (source.name,))]
    else:
        candidates = []
        for folder, subfolders, filenames in os.walk(source):
            subfolders.sort(key=name_key)
            for filename in sorted(filenames, key=name_key):
                path = Path(folder) / filename
                candidates.append((path, path.relative_to(source).parts))

    files: list[SourceFile] = []
    skipped: list[tuple[str, str]] = []
    partial = False
    for path, relative in candidates:
        shown = "/".join(relative)
        if relative[-1].endswith(PARTIAL_SUFFIX):
            partial = True
            continue
        if path.is_symlink() or not path.is_file():
            skipped.append((shown, "not a regular file"))
            continue
        reason = skip_reason(relative)
        if reason:
            if not relative[-1].startswith("."):
                skipped.append((shown, reason))
            continue
        kind = file_kind(relative[-1])
        files.append(SourceFile(path, relative, path.stat().st_size, kind))
    return files, skipped, partial


def describe_files(files: list[SourceFile] | list[PlannedFile]) -> str:
    counts = {"video": 0, "subtitle": 0, "extra": 0}
    for item in files:
        counts[item.kind] += 1
    parts = [count_phrase(counts["video"], "video")]
    if counts["subtitle"]:
        parts.append(count_phrase(counts["subtitle"], "subtitle"))
    if counts["extra"]:
        parts.append(count_phrase(counts["extra"], "artwork or .nfo file"))
    return ", ".join(parts)


def describe_episodes(names: list[str]) -> str:
    tags = sorted(set().union(*(episode_tags(name) for name in names)) if names else [])
    if not tags:
        return "no episode numbers in the file names"
    if len(tags) == 1:
        return f"episode {format_tag(tags[0])}"
    by_season: dict[int, int] = {}
    for season, _ in tags:
        by_season[season] = by_season.get(season, 0) + 1
    return ", ".join(
        f"season {season}: {count_phrase(count, 'episode')}"
        for season, count in sorted(by_season.items())
    )


# --- The service -------------------------------------------------------------


class Shelver:
    def __init__(self, config: Config):
        self.config = config
        # One copy at a time. A second request is refused, not queued.
        self._copy_lock = threading.Lock()

    # Mounts

    def require_mounts(self) -> None:
        """Refuse to work when a drive is missing.

        An unmounted drive shows up as an empty folder, and copying into that
        would fill the wrong disk. A real library root is never empty.
        """
        if not self.config.downloads.is_dir():
            raise Refusal(
                "downloads_unavailable",
                "The downloads folder is not mounted. Tell Greg, and do not retry.",
                503,
            )
        for root in LIBRARY_ROOTS:
            path = self.config.library / root
            if not path.is_dir() or not visible_entries(path):
                raise Refusal(
                    "library_unavailable",
                    f"The {root} library folder is missing or empty, so the media "
                    "drive is probably not mounted. Tell Greg, and do not retry.",
                    503,
                )

    # Downloads

    def resolve_source(self, text: object) -> Path:
        parts = split_path(text, "source")
        current = self.config.downloads
        for index, part in enumerate(parts):
            names = [entry.name for entry in visible_entries(current)]
            if part not in names:
                where = "/".join(parts[:index]) or "the finished downloads"
                choices = "\n".join(listed([f"  {name}" for name in names]))
                raise Refusal(
                    "source_not_found",
                    f'There is no "{part}" in {where}. Use one of these exact '
                    f"names:\n{choices or '  (nothing is there)'}",
                    404,
                )
            current = current / part
            if current.is_symlink():
                raise Refusal(
                    "bad_source", f'"{part}" is a link, which Shelver will not follow.'
                )
        return current

    def downloads(self, path: str | None = None) -> dict:
        self.require_mounts()
        if path:
            return self._download_folder(path)
        entries = visible_entries(self.config.downloads)
        if not entries:
            return {
                "downloads": [],
                "text": "There are no finished downloads. A torrent that is still "
                "downloading does not appear here.",
            }
        items = []
        lines = [f"Finished downloads ({len(entries)}):"]
        for entry in entries:
            files, _, partial = gather(Path(entry.path))
            videos = [item for item in files if item.kind == "video"]
            kind = "folder" if entry.is_dir(follow_symlinks=False) else "file"
            size = sum(item.size for item in files)
            if partial:
                verdict = "still downloading, do not copy yet"
            elif not videos:
                verdict = (
                    "holds no video, so it is not a fit for the movies or shows library"
                )
            else:
                verdict = describe_episodes(
                    ["/".join(item.relative) for item in videos]
                )
            items.append(
                {
                    "name": entry.name,
                    "kind": kind,
                    "bytes": size,
                    "videos": len(videos),
                    "partial": partial,
                }
            )
            lines.append(
                f'- "{entry.name}" ({kind}, {human_size(size)}, '
                f"{describe_files(files)}): {verdict}"
            )
        lines.append(
            "Pass a folder name as `path` to see inside it. Pass a name, or a "
            "path inside one, as the `source` of a copy."
        )
        return {"downloads": items, "text": "\n".join(lines)}

    def _download_folder(self, path: str) -> dict:
        folder = self.resolve_source(path)
        if not folder.is_dir():
            raise Refusal(
                "not_a_folder",
                f'"{path}" is a single file. Use it directly as a copy source.',
                400,
            )
        shown = path.strip("/")
        lines = [f'Inside "{shown}":']
        for entry in visible_entries(folder):
            if entry.is_dir(follow_symlinks=False):
                files, _, _ = gather(Path(entry.path))
                videos = ["/".join(item.relative) for item in files]
                lines.append(
                    f"- {entry.name}/ ({describe_files(files)}, "
                    f"{describe_episodes(videos)})"
                )
                continue
            reason = skip_reason((entry.name,))
            size = human_size(entry.stat(follow_symlinks=False).st_size)
            if entry.name.endswith(PARTIAL_SUFFIX):
                lines.append(f"- {entry.name} ({size}): still downloading")
            elif reason:
                lines.append(f"- {entry.name} ({size}): would be skipped, {reason}")
            else:
                tags = ", ".join(
                    format_tag(tag) for tag in sorted(episode_tags(entry.name))
                )
                detail = f", {tags}" if tags else ""
                lines.append(f"- {entry.name} ({size}{detail})")
        if len(lines) == 1:
            lines.append("  (empty)")
        return {"path": shown, "text": "\n".join(listed(lines))}

    # Library

    def _resolve_library(self, parts: tuple[str, ...]) -> Path:
        """Walk an existing library path using exact names only."""
        if parts[0] not in LIBRARY_ROOTS:
            raise Refusal(
                "bad_path",
                f'Library paths start with "{MOVIES}" or "{SHOWS}", not "{parts[0]}".',
                400,
            )
        current = self.config.library / parts[0]
        for index, part in enumerate(parts[1:], start=1):
            names = [entry.name for entry in visible_entries(current)]
            if part not in names:
                where = "/".join(parts[:index])
                near = [name for name in names if name_key(name) == name_key(part)]
                hint = (
                    f' Use the exact name "{near[0]}".'
                    if near
                    else " Use `find` or list the parent folder to get exact names."
                )
                raise Refusal(
                    "not_found", f'There is no "{part}" in {where}.{hint}', 404
                )
            current = current / part
            if current.is_symlink():
                raise Refusal("bad_path", f'"{part}" is a link, which is not allowed.')
        return current

    def library(self, path: str) -> dict:
        self.require_mounts()
        parts = split_path(path, "path")
        folder = self._resolve_library(parts)
        shown = "/".join(parts)
        if not folder.is_dir():
            raise Refusal("not_a_folder", f"{shown} is a file, not a folder.", 400)
        entries = visible_entries(folder)
        folders = [entry for entry in entries if entry.is_dir(follow_symlinks=False)]
        files = [entry for entry in entries if entry.is_file(follow_symlinks=False)]

        if len(parts) == 1:
            lines = [f"{shown} ({count_phrase(len(folders), 'folder')}):"]
            lines += [f"  {entry.name}" for entry in folders]
            return {
                "path": shown,
                "folders": [entry.name for entry in folders],
                "text": "\n".join(lines),
            }

        lines = [f"{shown}:"]
        for entry in folders:
            videos = [
                item.name
                for item in visible_entries(Path(entry.path))
                if item.is_file(follow_symlinks=False)
                and file_kind(item.name) == "video"
            ]
            number = season_number(entry.name)
            label = f"season {number}" if number is not None else "no season number"
            lines.append(
                f"- {entry.name}/ ({label}, {count_phrase(len(videos), 'video')})"
            )
        for entry in files:
            lines.append(f"- {entry.name}")
        if len(lines) == 1:
            lines.append("  (empty)")
        if parts[0] == SHOWS and len(parts) == 2:
            lines.append(
                "A new season folder must follow the naming pattern of the "
                "folders above. If they follow no clear pattern, ask Greg."
            )
        return {
            "path": shown,
            "folders": [entry.name for entry in folders],
            "files": [entry.name for entry in files],
            "text": "\n".join(listed(lines)),
        }

    def find(self, query: object) -> dict:
        self.require_mounts()
        if not isinstance(query, str) or not title_tokens(query):
            raise Refusal("bad_request", "q must hold a movie or show title.", 400)
        wanted = title_tokens(query)
        scored = []
        for root in LIBRARY_ROOTS:
            for name in folder_names(self.config.library / root):
                tokens = title_tokens(name)
                closeness = title_closeness(wanted, tokens)
                ratio = difflib.SequenceMatcher(
                    None, " ".join(wanted), " ".join(tokens)
                ).ratio()
                if closeness == "same":
                    ratio = 2.0
                elif closeness == "close":
                    ratio += 1.0
                elif ratio < FIND_MIN_RATIO:
                    continue
                scored.append(
                    (ratio, f"{root}/{name}", closeness or "similar spelling")
                )
        scored.sort(key=lambda item: (-item[0], item[1]))
        matches = scored[:FIND_MAX_RESULTS]
        if not matches:
            text = (
                f'Nothing in movies or shows resembles "{query}". Search again with '
                "only the title, without year, season or release tags, before you "
                "treat it as new."
            )
        else:
            lines = [f'Library folders resembling "{query}":']
            lines += [f"- {path} ({label} title)" for _, path, label in matches]
            lines.append(
                "A different spelling, year or punctuation can still be the same "
                "title. Treat a match as the existing folder unless it is clearly "
                "a different work."
            )
            text = "\n".join(lines)
        return {
            "matches": [{"path": path, "match": label} for _, path, label in matches],
            "text": text,
        }

    # Copy

    def copy(self, request: object) -> dict:
        self.require_mounts()
        if not isinstance(request, dict):
            raise Refusal("bad_request", "The request body must be a JSON object.", 400)
        dry_run = request.get("dry_run", False)
        if not isinstance(dry_run, bool):
            raise Refusal("bad_request", "dry_run must be true or false.", 400)
        if not self._copy_lock.acquire(blocking=False):
            raise Refusal(
                "busy", "Another copy is running. Wait a minute and try again.", 409
            )
        try:
            plan = self._plan(request)
            if dry_run or not plan.files:
                return self._report(plan, dry_run=dry_run, seconds=None)
            started = time.monotonic()
            self._execute(plan)
            seconds = time.monotonic() - started
            self._log(plan, seconds)
            return self._report(plan, dry_run=False, seconds=seconds)
        finally:
            self._copy_lock.release()

    def _sources(self, request: dict) -> list[str]:
        single, many = request.get("source"), request.get("sources")
        if (single is None) == (many is None):
            raise Refusal(
                "bad_request", "Give either source or sources, and not both.", 400
            )
        sources = [single] if many is None else many
        if (
            not isinstance(sources, list)
            or not sources
            or len(sources) > MAX_SOURCES
            or not all(isinstance(item, str) for item in sources)
        ):
            raise Refusal(
                "bad_request", "sources must be a non-empty list of paths.", 400
            )
        return sources

    def _plan(self, request: dict) -> Plan:
        sources = self._sources(request)
        parts = split_path(request.get("destination"), "destination")
        create = request.get("create")
        acknowledged = request.get("not_duplicate_of") or []
        if create is not None and create not in CREATE_VALUE.values():
            raise Refusal("bad_request", 'create must be "movie" or "show".', 400)
        if not isinstance(acknowledged, list) or not all(
            isinstance(item, str) for item in acknowledged
        ):
            raise Refusal(
                "bad_request", "not_duplicate_of must be a list of folder names.", 400
            )

        # Sources come first. A download that is unfinished or holds no video
        # is refused before any question about where it would go.
        plan = Plan(destination="/".join(parts))
        gathered: list[SourceFile] = []
        for source in sources:
            files, skipped, partial = gather(self.resolve_source(source))
            if partial:
                raise Refusal(
                    "still_downloading",
                    f'"{source}" still has files being downloaded. Wait until '
                    "Transmission finishes it.",
                )
            gathered += files
            plan.skipped += skipped
        videos = [item for item in gathered if item.kind == "video"]
        if not videos:
            raise Refusal(
                "not_media",
                "The source holds no video file, so it is neither a movie nor a "
                "show. It is not a fit for this library. Tell Greg that, and copy "
                "nothing.",
            )

        root = parts[0]
        if root not in LIBRARY_ROOTS:
            raise Refusal(
                "bad_destination",
                f'A destination starts with "{MOVIES}/" or "{SHOWS}/". Anything that '
                "is neither a movie nor a show does not belong in this library. Tell "
                "Greg it is not a fit.",
                400,
            )
        allowed_depths = (2,) if root == MOVIES else (2, 3)
        if len(parts) not in allowed_depths:
            shape = (
                "movies/Title (Year)"
                if root == MOVIES
                else "shows/Show Name or shows/Show Name/Season Folder"
            )
            raise Refusal(
                "bad_destination", f"A {root} destination has the shape {shape}.", 400
            )
        for part in parts[1:]:
            problem = name_problem(part)
            if problem:
                raise Refusal(
                    "bad_name", f'"{part}" cannot be a folder name: {problem}.', 400
                )

        top_exists = self._check_top_folder(root, parts[1], create, acknowledged)
        destination = self.config.library.joinpath(*parts)
        show_folder = self.config.library / SHOWS / parts[1] if root == SHOWS else None
        if root == SHOWS and len(parts) == 3 and top_exists:
            self._check_season_folder(show_folder, parts[2])

        if root == MOVIES:
            self._check_movie(destination, top_exists, videos)
        else:
            self._check_show(show_folder, parts, top_exists, gathered, plan)

        self._place(plan, destination, gathered)
        return plan

    def _check_top_folder(
        self, root: str, name: str, create: str | None, acknowledged: list[str]
    ) -> bool:
        """Decide whether the movie or show folder exists, or may be created.

        Returns True when it exists. Raises unless a new folder is both asked
        for with `create` and clear of every likely duplicate.
        """
        existing = folder_names(self.config.library / root)
        noun = CREATE_VALUE[root]
        if name in existing:
            if create is not None:
                raise Refusal(
                    "already_exists",
                    f'{root}/{name} already exists. Remove "create" to add to it.',
                )
            return True
        same_key = [item for item in existing if name_key(item) == name_key(name)]
        if same_key:
            raise Refusal(
                "use_exact_name",
                f'That folder exists as "{same_key[0]}". Use that exact spelling.',
            )

        tokens = title_tokens(name)
        same, close = [], []
        for item in existing:
            closeness = title_closeness(tokens, title_tokens(item))
            if closeness == "same" and (
                root == SHOWS or title_year(item) == title_year(name)
            ):
                same.append(item)
            elif closeness:
                close.append(item)
        if same:
            raise Refusal(
                "already_exists",
                f'This {noun} is already in the library as "{same[0]}". Use '
                f"{root}/{same[0]} as the destination, or tell Greg it is already "
                "there.",
            )
        if create != noun:
            hint = (
                "Close existing names: " + ", ".join(f'"{item}"' for item in close[:8])
                if close
                else "No existing folder has a similar name"
            )
            raise Refusal(
                "needs_create",
                f"{root}/{name} does not exist. {hint}. If this really is a new "
                f'{noun}, confirm that with Greg, then repeat with "create": '
                f'"{noun}".',
            )
        if root == MOVIES and not _MOVIE_FOLDER_RE.match(name):
            raise Refusal(
                "bad_name",
                'A new movie folder is named "Title (Year)", for example '
                '"Blade Runner (1982)".',
                400,
            )
        unacknowledged = [item for item in close if item not in acknowledged]
        if unacknowledged:
            names = ", ".join(f'"{item}"' for item in unacknowledged)
            raise Refusal(
                "possible_duplicate",
                f'"{name}" resembles existing {root} folders: {names}. If one of '
                "them is the same title, use it as the destination. If each is a "
                "different work, confirm with Greg, then repeat with those exact "
                'names listed in "not_duplicate_of".',
                similar=unacknowledged,
            )
        return False

    def _check_season_folder(self, show_folder: Path, name: str) -> None:
        """Stop a second folder for a season the show already has."""
        existing = folder_names(show_folder)
        if name in existing:
            return
        same_key = [item for item in existing if name_key(item) == name_key(name)]
        if same_key:
            raise Refusal(
                "use_exact_name",
                f'That folder exists as "{same_key[0]}". Use that exact spelling.',
            )
        number = season_number(name)
        if number is None:
            return
        twins = [item for item in existing if season_number(item) == number]
        if twins:
            raise Refusal(
                "season_exists",
                f'{show_folder.name} already has season {number} as "{twins[0]}". '
                f"Use shows/{show_folder.name}/{twins[0]} as the destination.",
            )

    def _check_movie(
        self, destination: Path, exists: bool, videos: list[SourceFile]
    ) -> None:
        episodes = [item for item in videos if episode_tags(item.relative[-1])]
        if episodes:
            raise Refusal(
                "looks_like_episode",
                f'"{episodes[0].relative[-1]}" carries an episode number, so it '
                "belongs under shows/, not movies/.",
            )
        if not exists:
            return
        present = [
            item.name
            for item in visible_entries(destination)
            if file_kind(item.name) == "video"
        ]
        if present:
            raise Refusal(
                "movie_exists",
                f'movies/{destination.name} already holds "{present[0]}". Shelver '
                "does not add a second copy of a movie. Tell Greg it is already in "
                "the library.",
            )

    def _check_show(
        self,
        show_folder: Path,
        parts: tuple[str, ...],
        show_exists: bool,
        files: list[SourceFile],
        plan: Plan,
    ) -> None:
        videos = [item for item in files if item.kind == "video"]
        untagged = [
            item.relative[-1] for item in videos if not episode_tags(item.relative[-1])
        ]
        if untagged:
            plan.notes.append(
                f"{count_phrase(len(untagged), 'video')} carry no episode number "
                f'(for example "{untagged[0]}"), so Shelver could not check them '
                "against the season."
            )

        if len(parts) == 3:
            wanted = season_number(parts[2])
            for item in videos:
                seasons = {season for season, _ in episode_tags(item.relative[-1])}
                if wanted is not None and seasons and wanted not in seasons:
                    raise Refusal(
                        "wrong_season",
                        f'"{item.relative[-1]}" is from season {min(seasons)}, but '
                        f'"{parts[2]}" is season {wanted}. Send each season to its '
                        "own folder.",
                    )
        elif show_exists:
            season_folders = {
                season_number(name): name
                for name in folder_names(show_folder)
                if season_number(name) is not None
            }
            for item in files:
                if len(item.relative) > 1:
                    self._check_season_folder(show_folder, item.relative[0])
                    continue
                for season, _ in episode_tags(item.relative[-1]):
                    if item.kind == "video" and season in season_folders:
                        raise Refusal(
                            "needs_season_folder",
                            f'"{item.relative[-1]}" is from season {season}. Use '
                            f"shows/{parts[1]}/{season_folders[season]} as the "
                            "destination.",
                        )

        if not show_exists:
            return
        on_shelf: dict[tuple[int, int], Path] = {}
        for folder, _, filenames in os.walk(show_folder):
            for filename in filenames:
                if file_kind(filename) == "video" and not filename.startswith("."):
                    for tag in episode_tags(filename):
                        on_shelf.setdefault(tag, Path(folder) / filename)
        for item in videos:
            for tag in sorted(episode_tags(item.relative[-1])):
                held = on_shelf.get(tag)
                if held is not None and name_key(held.name) != name_key(
                    item.relative[-1]
                ):
                    where = held.relative_to(self.config.library)
                    raise Refusal(
                        "episode_exists",
                        f"{format_tag(tag)} is already in the library as {where}. "
                        "Shelver does not add a second copy of an episode. Leave "
                        "that file out, or tell Greg it is already there.",
                    )

    def _place(self, plan: Plan, destination: Path, files: list[SourceFile]) -> None:
        """Map each file to its target and refuse anything that would overwrite."""
        claimed: dict[str, Path] = {}
        conflicts: list[str] = []
        for item in files:
            for part in item.relative:
                problem = name_problem(part)
                if problem:
                    raise Refusal(
                        "bad_name",
                        f'"{part}" cannot be written to the media drive: {problem}. '
                        "Greg has to file this one by hand.",
                    )
            target = destination.joinpath(*item.relative)
            shown = str(target.relative_to(self.config.library))
            if name_key(shown) in claimed:
                raise Refusal(
                    "duplicate_targets",
                    f"Two sources would both become {shown}. Copy them in separate "
                    "calls, to different folders.",
                )
            claimed[name_key(shown)] = item.path
            if os.path.lexists(target):
                # Same name and size means an earlier copy already put it there.
                if target.is_file() and target.stat().st_size == item.size:
                    plan.already_there.append(target)
                else:
                    conflicts.append(shown)
                continue
            plan.files.append(PlannedFile(item.path, target, item.size, item.kind))
        if conflicts:
            names = "\n".join(listed([f"  {name}" for name in conflicts]))
            raise Refusal(
                "would_overwrite",
                "These files already exist with different contents, and Shelver "
                f"never replaces a file:\n{names}\nNothing was copied. Tell Greg.",
            )

        missing: set[Path] = set()
        for item in plan.files:
            folder = item.target.parent
            while folder != self.config.library and not os.path.lexists(folder):
                missing.add(folder)
                folder = folder.parent
        plan.new_folders = sorted(missing, key=lambda path: len(path.parts))

    def _execute(self, plan: Plan) -> None:
        """Write every file under a temporary name, then reveal them together.

        Plex never sees a half-written file, and a failed copy leaves nothing
        behind. The only things removed here are this call's own temporary
        files and the empty folders it made.

        There is no free-space check before the copy. Docker Desktop reports
        the Mac's internal disk for every mounted drive, so a check would
        measure the wrong disk. A full drive fails here and is cleaned up.
        """
        token = secrets.token_hex(4)
        made_folders: list[Path] = []
        staged: list[tuple[Path, Path]] = []
        landed: list[Path] = []
        try:
            for folder in plan.new_folders:
                os.mkdir(folder)
                made_folders.append(folder)
            for index, item in enumerate(plan.files):
                temporary = item.target.parent / f".shelver-{token}-{index}.part"
                staged.append((temporary, item.target))
                self._copy_file(item.source, temporary, item.size)
            for temporary, target in staged:
                if os.path.lexists(target):
                    raise OSError(f"{target.name} appeared during the copy")
                os.rename(temporary, target)
                landed.append(target)
        except OSError as error:
            for temporary, _ in staged:
                if os.path.lexists(temporary):
                    os.unlink(temporary)
            for folder in reversed(made_folders):
                try:
                    os.rmdir(folder)
                except OSError:
                    pass
            kept = [str(path.relative_to(self.config.library)) for path in landed]
            detail = (
                "These files were already in place and remain: " + ", ".join(kept)
                if kept
                else "Nothing was left in the library"
            )
            raise Refusal(
                "copy_failed", f"The copy failed ({error}). {detail}. Tell Greg.", 500
            ) from error

    @staticmethod
    def _copy_file(source: Path, temporary: Path, expected_size: int) -> None:
        # Mode "xb" fails if the name exists, so even a temporary file is new.
        with open(source, "rb") as reader, open(temporary, "xb") as writer:
            shutil.copyfileobj(reader, writer, COPY_CHUNK_BYTES)
            writer.flush()
            os.fsync(writer.fileno())
        written = temporary.stat().st_size
        if written != expected_size:
            raise OSError(
                f"{source.name} changed size during the copy "
                f"({written} of {expected_size} bytes)"
            )

    def _relative(self, path: Path) -> str:
        return str(path.relative_to(self.config.library))

    def _report(self, plan: Plan, dry_run: bool, seconds: float | None) -> dict:
        total = sum(item.size for item in plan.files)
        lines: list[str] = []
        if not plan.files:
            lines.append(
                f"Nothing to copy. Every file is already in {plan.destination}, "
                "so the library is up to date. Tell Greg no move was needed."
            )
        elif dry_run:
            lines.append("Dry run. Nothing was written.")
            for folder in plan.new_folders:
                lines.append(f"Would create folder: {self._relative(folder)}")
            lines.append(
                f"Would copy {count_phrase(len(plan.files), 'file')} "
                f"({human_size(total)}, {describe_files(plan.files)}):"
            )
        else:
            for folder in plan.new_folders:
                lines.append(f"Created folder: {self._relative(folder)}")
            lines.append(
                f"Copied {count_phrase(len(plan.files), 'file')} "
                f"({human_size(total)}, {describe_files(plan.files)}) "
                f"in {seconds:.0f} seconds:"
            )
        lines += listed(
            [
                f"  {self._relative(item.target)} ({human_size(item.size)})"
                for item in plan.files
            ]
        )
        if plan.already_there and plan.files:
            lines.append("Already in place and left untouched:")
            lines += listed(
                [f"  {self._relative(path)}" for path in plan.already_there]
            )
        if plan.skipped:
            lines.append("Left in the downloads folder, not copied:")
            lines += listed([f"  {name} ({reason})" for name, reason in plan.skipped])
        lines += plan.notes
        if plan.files and not dry_run:
            lines.append(
                "The download itself is unchanged and still seeding. Plex shows "
                "the new files after its next library scan."
            )
        return {
            "dry_run": dry_run,
            "destination": plan.destination,
            "created_folders": [self._relative(path) for path in plan.new_folders],
            "files": [self._relative(item.target) for item in plan.files],
            "already_there": [self._relative(path) for path in plan.already_there],
            "bytes": total,
            "text": "\n".join(lines),
        }

    # History

    def _log(self, plan: Plan, seconds: float) -> None:
        record = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "destination": plan.destination,
            "created_folders": [self._relative(path) for path in plan.new_folders],
            "files": [self._relative(item.target) for item in plan.files],
            "sources": [
                str(item.source.relative_to(self.config.downloads))
                for item in plan.files
            ],
            "bytes": sum(item.size for item in plan.files),
            "seconds": round(seconds, 1),
        }
        line = json.dumps(record, ensure_ascii=False)
        print(line, flush=True)
        if self.config.log_file is None:
            return
        try:
            with open(self.config.log_file, "a", encoding="utf-8") as log:
                log.write(line + "\n")
        except OSError as error:
            # The copy succeeded. A full or missing log volume must not hide that.
            print(f"could not write the import log: {error}", file=sys.stderr)

    def history(self, limit: int = 20) -> dict:
        records: list[dict] = []
        log_file = self.config.log_file
        if log_file is not None and log_file.is_file():
            with open(log_file, encoding="utf-8") as log:
                records = [json.loads(line) for line in log if line.strip()]
        records = records[-limit:]
        if not records:
            return {"imports": [], "text": "Shelver has not copied anything yet."}
        lines = ["Most recent copies, oldest first:"]
        for record in records:
            lines.append(
                f"- {record['time']}: {count_phrase(len(record['files']), 'file')} "
                f"to {record['destination']}"
            )
        return {"imports": records, "text": "\n".join(lines)}


# --- HTTP ------------------------------------------------------------------


def make_handler(shelver: Shelver) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "shelver"

        def _send(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                # The caller gave up waiting. The copy itself already finished.
                pass

        def _respond(self, action) -> None:
            try:
                self._send(200, {"ok": True, **action()})
            except Refusal as refusal:
                self._send(
                    refusal.status,
                    {
                        "ok": False,
                        "error": refusal.code,
                        "text": f"Refused ({refusal.code}): {refusal.message}",
                        **refusal.details,
                    },
                )
            except Exception as error:  # noqa: BLE001
                print(f"unexpected error: {error!r}", file=sys.stderr, flush=True)
                self._send(
                    500,
                    {
                        "ok": False,
                        "error": "internal",
                        "text": "Shelver hit an unexpected error and copied "
                        f"nothing more ({error.__class__.__name__}). Tell Greg.",
                    },
                )

        def do_GET(self) -> None:  # noqa: N802
            url = urlsplit(self.path)
            query = {key: values[-1] for key, values in parse_qs(url.query).items()}
            if url.path == "/health":
                self._respond(lambda: (shelver.require_mounts(), {"text": "ready"})[1])
            elif url.path == "/downloads":
                self._respond(lambda: shelver.downloads(query.get("path")))
            elif url.path == "/library":
                self._respond(lambda: shelver.library(query.get("path", "")))
            elif url.path == "/find":
                self._respond(lambda: shelver.find(query.get("q", "")))
            elif url.path == "/history":
                self._respond(shelver.history)
            else:
                self._send(404, {"ok": False, "error": "no_route", "text": "No route."})

        def do_POST(self) -> None:  # noqa: N802
            if urlsplit(self.path).path != "/copy":
                self._send(404, {"ok": False, "error": "no_route", "text": "No route."})
                return

            def action() -> dict:
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    length = -1
                if not 0 < length <= MAX_REQUEST_BYTES:
                    raise Refusal("bad_request", "Send a JSON body.", 400)
                try:
                    request = json.loads(self.rfile.read(length))
                except ValueError:
                    raise Refusal("bad_request", "The body is not valid JSON.", 400)
                return shelver.copy(request)

            self._respond(action)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            if self.path != "/health":
                print(f"{self.address_string()} {format % args}", flush=True)

    return Handler


def main() -> None:
    log_file = os.environ.get("SHELVER_LOG_FILE")
    config = Config(
        downloads=Path(os.environ.get("SHELVER_DOWNLOADS", "/downloads")),
        library=Path(os.environ.get("SHELVER_LIBRARY", "/library")),
        log_file=Path(log_file) if log_file else None,
    )
    port = int(os.environ.get("SHELVER_PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), make_handler(Shelver(config)))
    print(f"shelver listening on {port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
