"""Turn raw log lines into structured events.

Three log formats are understood, and each line is matched on its own,
so a folder can mix files from different sources:

* Linux auth logs (``/var/log/auth.log``, ``/var/log/secure``): sshd and sudo
* UFW firewall logs (``/var/log/ufw.log`` or kernel lines in syslog)
* Apache / Nginx access logs in the "combined" format

Timestamps are kept as local wall-clock time without a time zone, which is
how syslog writes them. Classic syslog lines carry no year, so the caller
supplies one.
"""

from __future__ import annotations

import gzip
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator
from urllib.parse import unquote_plus


@dataclass(frozen=True)
class Event:
    """One security-relevant thing that happened, taken from one log line."""

    time: datetime
    kind: str  # e.g. "ssh_failed", "fw_block", "http_request"
    source_ip: str | None
    raw: str
    origin: str  # "file:line", so every alert can point back at its evidence
    fields: dict = field(default_factory=dict, compare=False, hash=False)


# --- timestamps -------------------------------------------------------------

_SYSLOG_TS = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<rest>.*)$")
_ISO_TS = re.compile(r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(?P<host>\S+)\s+(?P<rest>.*)$")


def _split_syslog(line: str, year: int) -> tuple[datetime, str] | None:
    """Return (timestamp, message) for a syslog line in either common format."""
    m = _ISO_TS.match(line)
    if m:
        return datetime.fromisoformat(m["iso"]), m["rest"]
    m = _SYSLOG_TS.match(line)
    if m:
        ts = datetime.strptime(f"{year} {m['mon']} {int(m['day'])} {m['time']}", "%Y %b %d %H:%M:%S")
        return ts, m["rest"]
    return None


# --- auth.log: sshd and sudo -----------------------------------------------

_SSH_FAILED = re.compile(r"sshd\[\d+\]: Failed (?:password|publickey) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port \d+")
_SSH_INVALID = re.compile(r"sshd\[\d+\]: Invalid user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)")
_SSH_ACCEPTED = re.compile(r"sshd\[\d+\]: Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port \d+")
_SUDO_DENIED = re.compile(r"sudo(?:\[\d+\])?:\s+(?P<user>\S+) : (?:user NOT in sudoers|\d+ incorrect password attempts?)\s*;.*?COMMAND=(?P<command>.*)$")


def _parse_auth(msg: str) -> tuple[str, str | None, dict] | None:
    if m := _SSH_FAILED.search(msg):
        return "ssh_failed", m["ip"], {"user": m["user"], "invalid_user": bool(m["invalid"])}
    if m := _SSH_INVALID.search(msg):
        return "ssh_invalid_user", m["ip"], {"user": m["user"]}
    if m := _SSH_ACCEPTED.search(msg):
        return "ssh_accepted", m["ip"], {"user": m["user"], "method": m["method"]}
    if m := _SUDO_DENIED.search(msg):
        return "sudo_denied", None, {"user": m["user"], "command": m["command"].strip()}
    return None


# --- UFW firewall -----------------------------------------------------------

_UFW = re.compile(r"\[UFW (?P<action>BLOCK|AUDIT|ALLOW|LIMIT BLOCK)\].*?SRC=(?P<src>\S+) DST=(?P<dst>\S+).*?PROTO=(?P<proto>\S+)(?:.*?DPT=(?P<dpt>\d+))?")


def _parse_ufw(msg: str) -> tuple[str, str | None, dict] | None:
    m = _UFW.search(msg)
    if not m or "BLOCK" not in m["action"]:
        return None
    port = int(m["dpt"]) if m["dpt"] else None
    return "fw_block", m["src"], {"dst": m["dst"], "proto": m["proto"], "port": port}


# --- web access logs (combined format) --------------------------------------

_ACCESS = re.compile(
    r'^(?P<ip>[\d.:a-fA-F]+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: HTTP/[\d.]+)?" (?P<status>\d{3}) \S+'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)


def _parse_access(line: str) -> Event | None:
    m = _ACCESS.match(line)
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    return Event(
        time=ts,
        kind="http_request",
        source_ip=m["ip"],
        raw=line,
        origin="",
        fields={
            "method": m["method"],
            "path": m["path"],
            "decoded_path": unquote_plus(m["path"]),
            "status": int(m["status"]),
            "agent": m["agent"] or "",
        },
    )


# --- public API -------------------------------------------------------------


def parse_line(line: str, year: int, origin: str = "") -> Event | None:
    """Parse one line. Returns ``None`` for lines that carry nothing we track."""
    line = line.rstrip("\r\n")
    if not line.strip():
        return None

    if (event := _parse_access(line)) is not None:
        return Event(event.time, event.kind, event.source_ip, line, origin, event.fields)

    split = _split_syslog(line, year)
    if split is None:
        return None
    ts, msg = split
    parsed = _parse_auth(msg) or _parse_ufw(msg)
    if parsed is None:
        return None
    kind, ip, fields = parsed
    return Event(ts, kind, ip, line, origin, fields)


def _open(path: Path) -> Iterable[str]:
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def read_events(paths: Iterable[Path], year: int) -> Iterator[Event]:
    """Yield every recognised event from the given files, in file order."""
    for path in paths:
        with _open(path) as handle:
            for number, line in enumerate(handle, start=1):
                event = parse_line(line, year, origin=f"{path.name}:{number}")
                if event is not None:
                    yield event


def collect_files(targets: Iterable[str | Path]) -> list[Path]:
    """Expand files and folders into a sorted list of log files."""
    files: list[Path] = []
    for target in targets:
        p = Path(target)
        if p.is_dir():
            files.extend(sorted(f for f in p.rglob("*") if f.is_file() and not f.name.startswith(".")))
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(f"No such file or folder: {p}")
    return files
