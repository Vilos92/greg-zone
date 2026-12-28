"""Tests for Shelver. Every test works in a temporary folder.

Run with: python3 -m unittest discover -s greg-zone/shelver
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import shelver
from shelver import Config, Refusal, Shelver


def write(path: Path, content: bytes = b"video") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def snapshot(root: Path) -> dict[str, bytes | None]:
    """Record every path under root, with file contents."""
    state: dict[str, bytes | None] = {}
    for path in sorted(root.rglob("*")):
        state[str(path.relative_to(root))] = (
            path.read_bytes() if path.is_file() else None
        )
    return state


class ShelverTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        base = Path(self._temporary.name)
        self.downloads = base / "downloads"
        self.library = base / "library"
        self.downloads.mkdir()
        write(self.library / "movies/Alien (1979)/Alien.1979.1080p.mkv")
        write(self.library / "movies/The Worlds End (2013)/Worlds.End.mkv")
        write(self.library / "shows/Severance/Season 1/Severance.S01E01.mkv")
        write(self.library / "shows/Severance/Season 2/Severance.S02E01.mkv")
        write(self.library / "shows/Futurama/S01/Futurama.S01E01.mkv")
        write(self.library / "shows/Malcom in the Middle/M.S01.1080p-GRP/M.S01E01.mkv")
        self.log_file = base / "imports.jsonl"
        self.shelver = Shelver(Config(self.downloads, self.library, self.log_file))

    def refusal(self, **request) -> Refusal:
        """Run a copy that must be refused, and prove it changed nothing."""
        before = snapshot(self.library)
        with self.assertRaises(Refusal) as caught:
            self.shelver.copy(request)
        self.assertEqual(snapshot(self.library), before)
        return caught.exception


class CopyTests(ShelverTestCase):
    def test_episode_lands_in_existing_season_under_its_own_name(self) -> None:
        write(self.downloads / "Severance.S02E03.1080p.mkv", b"episode three")
        result = self.shelver.copy(
            {
                "source": "Severance.S02E03.1080p.mkv",
                "destination": "shows/Severance/Season 2",
            }
        )
        target = self.library / "shows/Severance/Season 2/Severance.S02E03.1080p.mkv"
        self.assertEqual(target.read_bytes(), b"episode three")
        self.assertEqual(
            result["files"], ["shows/Severance/Season 2/Severance.S02E03.1080p.mkv"]
        )
        self.assertEqual(result["created_folders"], [])
        # The download stays where it was, so Transmission keeps seeding.
        self.assertTrue((self.downloads / "Severance.S02E03.1080p.mkv").exists())

    def test_movie_folder_contents_land_under_the_chosen_name(self) -> None:
        release = self.downloads / "Heat.1995.1080p.BluRay-GRP"
        write(release / "Heat.1995.1080p.BluRay-GRP.mkv")
        write(release / "Subs/English.srt", b"subs")
        write(release / "Sample/sample.mkv")
        write(release / "RARBG.txt")
        write(release / "setup.exe")
        result = self.shelver.copy(
            {
                "source": "Heat.1995.1080p.BluRay-GRP",
                "destination": "movies/Heat (1995)",
                "create": "movie",
            }
        )
        movie = self.library / "movies/Heat (1995)"
        self.assertEqual(
            sorted(
                str(path.relative_to(movie))
                for path in movie.rglob("*")
                if path.is_file()
            ),
            ["Heat.1995.1080p.BluRay-GRP.mkv", "Subs/English.srt"],
        )
        self.assertIn("RARBG.txt", result["text"])
        self.assertIn("setup.exe", result["text"])

    def test_dry_run_writes_nothing(self) -> None:
        write(self.downloads / "Heat.1995.mkv")
        before = snapshot(self.library)
        result = self.shelver.copy(
            {
                "source": "Heat.1995.mkv",
                "destination": "movies/Heat (1995)",
                "create": "movie",
                "dry_run": True,
            }
        )
        self.assertEqual(snapshot(self.library), before)
        self.assertEqual(result["created_folders"], ["movies/Heat (1995)"])
        self.assertIn("Nothing was written", result["text"])

    def test_new_show_and_season_are_created_with_the_flag(self) -> None:
        write(self.downloads / "Pluribus.S01E01.mkv")
        result = self.shelver.copy(
            {
                "source": "Pluribus.S01E01.mkv",
                "destination": "shows/Pluribus/Season 1",
                "create": "show",
            }
        )
        self.assertEqual(
            result["created_folders"], ["shows/Pluribus", "shows/Pluribus/Season 1"]
        )
        self.assertTrue(
            (self.library / "shows/Pluribus/Season 1/Pluribus.S01E01.mkv").is_file()
        )

    def test_new_season_of_existing_show_needs_no_flag(self) -> None:
        write(self.downloads / "Severance.S03E01.mkv")
        result = self.shelver.copy(
            {
                "source": "Severance.S03E01.mkv",
                "destination": "shows/Severance/Season 3",
            }
        )
        self.assertEqual(result["created_folders"], ["shows/Severance/Season 3"])

    def test_flat_pack_is_split_with_a_file_list(self) -> None:
        pack = self.downloads / "Pluribus.Complete"
        write(pack / "Pluribus.S01E01.mkv")
        write(pack / "Pluribus.S02E01.mkv")
        self.shelver.copy(
            {
                "sources": ["Pluribus.Complete/Pluribus.S01E01.mkv"],
                "destination": "shows/Pluribus/Season 1",
                "create": "show",
            }
        )
        self.shelver.copy(
            {
                "sources": ["Pluribus.Complete/Pluribus.S02E01.mkv"],
                "destination": "shows/Pluribus/Season 2",
            }
        )
        self.assertTrue(
            (self.library / "shows/Pluribus/Season 2/Pluribus.S02E01.mkv").is_file()
        )

    def test_subfolder_of_a_multi_season_download_is_a_valid_source(self) -> None:
        write(self.downloads / "Severance.S03-S04/Season 3/Severance.S03E01.mkv")
        write(self.downloads / "Severance.S03-S04/Season 4/Severance.S04E01.mkv")
        result = self.shelver.copy(
            {
                "source": "Severance.S03-S04/Season 4",
                "destination": "shows/Severance/Season 4",
            }
        )
        self.assertEqual(
            result["files"], ["shows/Severance/Season 4/Severance.S04E01.mkv"]
        )

    def test_repeat_of_a_finished_copy_reports_nothing_to_do(self) -> None:
        write(self.downloads / "Severance.S02E03.mkv")
        request = {
            "source": "Severance.S02E03.mkv",
            "destination": "shows/Severance/Season 2",
        }
        self.shelver.copy(request)
        before = snapshot(self.library)
        result = self.shelver.copy(request)
        self.assertEqual(result["files"], [])
        self.assertIn("Nothing to copy", result["text"])
        self.assertEqual(snapshot(self.library), before)

    def test_copy_is_logged(self) -> None:
        write(self.downloads / "Severance.S02E03.mkv")
        self.shelver.copy(
            {
                "source": "Severance.S02E03.mkv",
                "destination": "shows/Severance/Season 2",
            }
        )
        record = json.loads(self.log_file.read_text().strip())
        self.assertEqual(
            record["files"], ["shows/Severance/Season 2/Severance.S02E03.mkv"]
        )
        self.assertEqual(len(self.shelver.history()["imports"]), 1)


class RefusalTests(ShelverTestCase):
    def test_existing_file_is_never_replaced(self) -> None:
        write(self.downloads / "Severance.S02E01.mkv", b"a different, longer file")
        error = self.refusal(
            source="Severance.S02E01.mkv", destination="shows/Severance/Season 2"
        )
        self.assertEqual(error.code, "would_overwrite")

    def test_second_release_of_an_episode_is_refused(self) -> None:
        write(self.downloads / "Severance.S02E01.2160p.OTHER.mkv")
        error = self.refusal(
            source="Severance.S02E01.2160p.OTHER.mkv",
            destination="shows/Severance/Season 2",
        )
        self.assertEqual(error.code, "episode_exists")

    def test_episode_in_the_wrong_season_is_refused(self) -> None:
        write(self.downloads / "Severance.S01E05.mkv")
        error = self.refusal(
            source="Severance.S01E05.mkv", destination="shows/Severance/Season 2"
        )
        self.assertEqual(error.code, "wrong_season")

    def test_second_folder_for_an_existing_season_is_refused(self) -> None:
        write(self.downloads / "Futurama.S01E02.mkv")
        error = self.refusal(
            source="Futurama.S01E02.mkv", destination="shows/Futurama/Season 1"
        )
        self.assertEqual(error.code, "season_exists")
        self.assertIn("shows/Futurama/S01", error.message)

    def test_release_named_season_folder_counts_as_that_season(self) -> None:
        write(self.downloads / "M.S01E02.mkv")
        error = self.refusal(
            source="M.S01E02.mkv", destination="shows/Malcom in the Middle/Season 1"
        )
        self.assertEqual(error.code, "season_exists")

    def test_tagged_episode_in_show_root_is_sent_to_its_season(self) -> None:
        write(self.downloads / "Severance.S02E09.mkv")
        error = self.refusal(
            source="Severance.S02E09.mkv", destination="shows/Severance"
        )
        self.assertEqual(error.code, "needs_season_folder")

    def test_new_top_folder_without_the_flag_is_refused(self) -> None:
        write(self.downloads / "Pluribus.S01E01.mkv")
        error = self.refusal(
            source="Pluribus.S01E01.mkv", destination="shows/Pluribus/Season 1"
        )
        self.assertEqual(error.code, "needs_create")

    def test_misspelled_show_is_caught_as_a_duplicate(self) -> None:
        write(self.downloads / "Severence.S02E05.mkv")
        error = self.refusal(
            source="Severence.S02E05.mkv",
            destination="shows/Severence/Season 2",
            create="show",
        )
        self.assertEqual(error.code, "possible_duplicate")
        self.assertEqual(error.details["similar"], ["Severance"])

    def test_same_title_in_other_punctuation_is_refused_outright(self) -> None:
        write(self.downloads / "The.Worlds.End.2013.mkv")
        error = self.refusal(
            source="The.Worlds.End.2013.mkv",
            destination="movies/The World's End (2013)",
            create="movie",
            not_duplicate_of=["The Worlds End (2013)"],
        )
        self.assertEqual(error.code, "already_exists")

    def test_sequel_passes_once_each_similar_title_is_acknowledged(self) -> None:
        write(self.downloads / "Aliens.1986.mkv")
        request = {
            "source": "Aliens.1986.mkv",
            "destination": "movies/Aliens (1986)",
            "create": "movie",
        }
        self.assertEqual(self.refusal(**request).code, "possible_duplicate")
        self.shelver.copy({**request, "not_duplicate_of": ["Alien (1979)"]})
        self.assertTrue(
            (self.library / "movies/Aliens (1986)/Aliens.1986.mkv").is_file()
        )

    def test_different_case_must_use_the_exact_existing_name(self) -> None:
        write(self.downloads / "Severance.S02E03.mkv")
        error = self.refusal(
            source="Severance.S02E03.mkv", destination="shows/severance/Season 2"
        )
        self.assertEqual(error.code, "use_exact_name")

    def test_existing_movie_is_not_given_a_second_copy(self) -> None:
        write(self.downloads / "Alien.1979.2160p.mkv")
        error = self.refusal(
            source="Alien.1979.2160p.mkv", destination="movies/Alien (1979)"
        )
        self.assertEqual(error.code, "movie_exists")

    def test_new_movie_folder_must_carry_a_year(self) -> None:
        write(self.downloads / "Heat.mkv")
        error = self.refusal(
            source="Heat.mkv", destination="movies/Heat", create="movie"
        )
        self.assertEqual(error.code, "bad_name")

    def test_episode_is_not_filed_as_a_movie(self) -> None:
        write(self.downloads / "Pluribus.S01E01.mkv")
        error = self.refusal(
            source="Pluribus.S01E01.mkv",
            destination="movies/Pluribus (2025)",
            create="movie",
        )
        self.assertEqual(error.code, "looks_like_episode")

    def test_download_without_video_is_not_media(self) -> None:
        write(self.downloads / "Some Album/01 Track.flac")
        write(self.downloads / "Some Album/cover.jpg")
        error = self.refusal(
            source="Some Album", destination="movies/Some Album (2020)", create="movie"
        )
        self.assertEqual(error.code, "not_media")

    def test_unfinished_download_is_refused(self) -> None:
        write(self.downloads / "Heat.1995/Heat.1995.mkv.part")
        error = self.refusal(
            source="Heat.1995", destination="movies/Heat (1995)", create="movie"
        )
        self.assertEqual(error.code, "still_downloading")

    def test_destination_outside_the_two_roots_is_refused(self) -> None:
        write(self.downloads / "Heat.mkv")
        for destination in ("music/Heat", "movies", "movies/A (2000)/B", "shows/A/B/C"):
            with self.subTest(destination=destination):
                error = self.refusal(source="Heat.mkv", destination=destination)
                self.assertEqual(error.code, "bad_destination")

    def test_path_escapes_are_refused(self) -> None:
        write(self.downloads / "Heat.mkv")
        outside = write(self.downloads.parent / "secret.mkv")
        for request in (
            {"source": "../secret.mkv", "destination": "movies/Heat (1995)"},
            {"source": "Heat.mkv", "destination": "movies/../../Heat (1995)"},
            {"source": "Heat.mkv", "destination": "movies/.."},
        ):
            with self.subTest(request=request):
                self.assertEqual(self.refusal(**request).code, "bad_path")
        os.symlink(outside, self.downloads / "link.mkv")
        os.symlink(self.downloads.parent, self.downloads / "linkdir")
        self.assertEqual(
            self.refusal(source="link.mkv", destination="movies/Heat (1995)").code,
            "bad_source",
        )
        self.assertEqual(
            self.refusal(
                source="linkdir/secret.mkv", destination="movies/Heat (1995)"
            ).code,
            "bad_source",
        )

    def test_unknown_source_lists_the_real_names(self) -> None:
        write(self.downloads / "Heat.1995.mkv")
        error = self.refusal(source="Heat.mkv", destination="movies/Heat (1995)")
        self.assertEqual(error.code, "source_not_found")
        self.assertIn("Heat.1995.mkv", error.message)

    def test_name_the_media_drive_rejects_is_refused(self) -> None:
        write(self.downloads / "Heat.mkv")
        error = self.refusal(
            source="Heat.mkv",
            destination="movies/Heat: Director's Cut (1995)",
            create="movie",
        )
        self.assertEqual(error.code, "bad_name")

    def test_empty_library_root_means_the_drive_is_not_mounted(self) -> None:
        empty = Path(self._temporary.name) / "unmounted"
        (empty / "movies").mkdir(parents=True)
        (empty / "shows").mkdir()
        with self.assertRaises(Refusal) as caught:
            Shelver(Config(self.downloads, empty)).downloads()
        self.assertEqual(caught.exception.code, "library_unavailable")

    def test_failed_copy_leaves_nothing_behind(self) -> None:
        pack = self.downloads / "Pluribus.S01"
        write(pack / "Pluribus.S01E01.mkv")
        write(pack / "Pluribus.S01E02.mkv")
        real_copy = Shelver._copy_file
        calls = []

        def fail_on_second(source, temporary, size):
            calls.append(source)
            if len(calls) == 2:
                raise OSError("disk went away")
            real_copy(source, temporary, size)

        with mock.patch.object(Shelver, "_copy_file", staticmethod(fail_on_second)):
            error = self.refusal(
                source="Pluribus.S01",
                destination="shows/Pluribus/Season 1",
                create="show",
            )
        self.assertEqual(error.code, "copy_failed")
        self.assertFalse((self.library / "shows/Pluribus").exists())


class ReadTests(ShelverTestCase):
    def test_downloads_flags_what_is_not_media(self) -> None:
        write(self.downloads / "Severance.S02E03.mkv")
        write(self.downloads / "Some Album/01 Track.flac")
        text = self.shelver.downloads()["text"]
        self.assertIn("episode S02E03", text)
        self.assertIn("not a fit", text)

    def test_find_sees_through_spelling_and_punctuation(self) -> None:
        cases = {
            "Malcolm in the Middle": "shows/Malcom in the Middle",
            "the world's end": "movies/The Worlds End (2013)",
            "severance": "shows/Severance",
        }
        for query, expected in cases.items():
            with self.subTest(query=query):
                paths = [match["path"] for match in self.shelver.find(query)["matches"]]
                self.assertEqual(paths[0], expected)
        self.assertEqual(self.shelver.find("Blade Runner")["matches"], [])

    def test_show_listing_gives_each_folder_its_season_number(self) -> None:
        text = self.shelver.library("shows/Malcom in the Middle")["text"]
        self.assertIn("M.S01.1080p-GRP/ (season 1, 1 video)", text)

    def test_library_listing_wants_exact_names(self) -> None:
        with self.assertRaises(Refusal) as caught:
            self.shelver.library("shows/severance")
        self.assertIn('"Severance"', caught.exception.message)


class NameTests(unittest.TestCase):
    def test_episode_tags(self) -> None:
        cases = {
            "Show.S02E03.1080p.mkv": {(2, 3)},
            "Show.S02E03E04.mkv": {(2, 3), (2, 4)},
            "Show.S02E03-E04.mkv": {(2, 3), (2, 4)},
            "Show - 2x03 - Title.mkv": {(2, 3)},
            "Movie.2019.1920x1080.x264.mkv": set(),
            "Movie.1080p.mkv": set(),
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(shelver.episode_tags(name), expected)

    def test_season_number(self) -> None:
        cases = {
            "Season 2": 2,
            "S02": 2,
            "Malcolm.In.The.Middle.S04.1080p.WEBRip.x265-RARBG": 4,
            "HarmonQuest (2016) Season 3 S03 (1080p)": 3,
            "Book One - Water": None,
            "Specials": None,
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(shelver.season_number(name), expected)


class HttpTests(ShelverTestCase):
    def setUp(self) -> None:
        super().setUp()
        # Binding looks up the host name, which can take half a minute on macOS.
        with mock.patch("socket.getfqdn", return_value="localhost"):
            self.server = ThreadingHTTPServer(
                ("127.0.0.1", 0), shelver.make_handler(self.shelver)
            )
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def call(self, path: str, body: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        try:
            with urllib.request.urlopen(
                urllib.request.Request(self.base + path, data)
            ) as reply:
                return reply.status, json.load(reply)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.load(error)

    def test_copy_and_refusal_over_http(self) -> None:
        write(self.downloads / "Severance.S02E03.mkv")
        request = {
            "source": "Severance.S02E03.mkv",
            "destination": "shows/Severance/Season 2",
        }
        status, reply = self.call("/copy", request)
        self.assertEqual((status, reply["ok"]), (200, True))
        status, reply = self.call(
            "/copy", {**request, "destination": "shows/severance"}
        )
        self.assertEqual((status, reply["error"]), (409, "use_exact_name"))
        self.assertTrue(reply["text"].startswith("Refused (use_exact_name)"))

    def test_read_routes(self) -> None:
        self.assertEqual(self.call("/health")[0], 200)
        self.assertEqual(self.call("/library?path=shows")[1]["folders"][0], "Futurama")
        self.assertEqual(
            self.call("/find?q=alien")[1]["matches"][0]["path"], "movies/Alien (1979)"
        )
        self.assertEqual(self.call("/nope")[0], 404)


if __name__ == "__main__":
    unittest.main()
