"""Parse Caddy's JSON access log lines into the fields the alert monitors use."""

import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional

# Caddy names its access loggers http.log.access.<name>. Its own runtime
# messages share the container's output and carry other logger names.
ACCESS_LOGGER_PREFIX = "http.log.access"

# Caddy records status 0 when it closes a connection without responding, which
# is what the `abort` directive does.
CONNECTION_ABORTED_STATUS = "0"

# Placeholder for an absent value, as the alert templates expect.
MISSING = "-"


def _first_header(headers: Dict[str, Any], name: str) -> Optional[str]:
    """Return the first value of a request header, matched case-insensitively."""
    wanted = name.lower()
    for key, values in headers.items():
        if key.lower() == wanted and values:
            return values[0]
    return None


def _format_timestamp(epoch_seconds: Any) -> str:
    """Format Caddy's `ts` field as `2025-10-16 00:00:44 UTC`."""
    if not isinstance(epoch_seconds, (int, float)):
        return "Recent"
    moment = datetime.fromtimestamp(epoch_seconds, tz=timezone.utc)
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def _listener_port(entry: Dict[str, Any], host: str) -> str:
    """Return the port a request arrived on, or "" when the log does not say.

    Only the tailnet proxy appends a `port` field, and Caddy leaves it off a
    stream the client cut short. The Host header carries the same port for
    every listener except 80.
    """
    if entry.get("port"):
        return str(entry["port"])
    _, separator, host_port = host.rpartition(":")
    return host_port if separator and host_port.isdigit() else ""


def parse_access_log(message: str) -> Optional[Dict[str, str]]:
    """Return one request's fields, or None if the line is not an access log entry.

    `remote_addr` is the peer that connected to Caddy. `client_ip` is the real
    client: Caddy takes it from CF-Connecting-IP when the peer is a trusted
    proxy, and otherwise it equals `remote_addr`.
    """
    try:
        entry = json.loads(message)
    except ValueError:
        return None

    if not isinstance(entry, dict):
        return None
    if not str(entry.get("logger", "")).startswith(ACCESS_LOGGER_PREFIX):
        return None

    request = entry.get("request") or {}
    headers = request.get("headers") or {}
    host = request.get("host") or ""
    remote_addr = request.get("remote_ip") or MISSING
    client_ip = request.get("client_ip") or MISSING

    # Caddy logs the headers as the client sent them, so anyone can put a
    # Cloudflare header in the log. They are real only when Caddy accepted the
    # peer as a trusted proxy, which is when the two addresses differ.
    cloudflare_headers = headers if client_ip != remote_addr else {}

    return {
        "remote_addr": remote_addr,
        "client_ip": client_ip,
        "remote_user": entry.get("user_id") or MISSING,
        "formatted_time": _format_timestamp(entry.get("ts")),
        "method": request.get("method") or MISSING,
        "request_uri": request.get("uri") or MISSING,
        "protocol": request.get("proto") or MISSING,
        "status": str(entry.get("status", "")),
        "body_bytes_sent": str(entry.get("size", 0)),
        "http_referer": _first_header(headers, "Referer") or MISSING,
        "http_user_agent": _first_header(headers, "User-Agent") or MISSING,
        "host": host,
        "port": _listener_port(entry, host),
        "cf_country": _first_header(cloudflare_headers, "CF-IPCountry") or "",
        "cf_ray": _first_header(cloudflare_headers, "CF-Ray") or MISSING,
        "health_check": _first_header(headers, "X-Health-Check") or MISSING,
    }
