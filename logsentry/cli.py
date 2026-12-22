"""Command-line entry point: ``logsentry PATH [PATH ...]``."""

from __future__ import annotations

import argparse
import sys
import tomllib
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from . import __version__
from .events import collect_files, read_events
from .report import to_html, to_json, to_text
from .rules import SEVERITY_ORDER, Settings, run_rules


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logsentry",
        description="Find brute force, port scans, web attacks and sudo abuse in Linux and web server logs.",
    )
    p.add_argument("paths", nargs="+", help="log files or folders (.gz files are read too)")
    p.add_argument("--year", type=int,
                   help="year for syslog lines, which don't record one (default: the most recent year that fits)")
    p.add_argument("--config", type=Path, help="TOML file of thresholds, see rules.example.toml")
    p.add_argument("--html", type=Path, metavar="FILE", help="write an HTML report to FILE")
    p.add_argument("--json", type=Path, metavar="FILE", help="write alerts as JSON to FILE")
    p.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="low",
                   help="hide alerts below this severity")
    p.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                   help="exit with status 2 if any alert is at or above this severity (for cron jobs and CI)")
    p.add_argument("--no-colour", action="store_true", help="plain terminal output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def load_settings(path: Path | None) -> Settings:
    if path is None:
        return Settings()
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    return Settings.from_mapping(data.get("thresholds", data))


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        settings = load_settings(args.config)
        files = collect_files(args.paths)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
        print(f"logsentry: {exc}", file=sys.stderr)
        return 1

    now = datetime.now()
    events = list(read_events(files, args.year or now.year, not_after=None if args.year else now))
    alerts = [a for a in run_rules(events, settings)
              if SEVERITY_ORDER[a.severity] >= SEVERITY_ORDER[args.min_severity]]

    times = [e.time for e in events]
    stats = {
        "files": len(files),
        "lines_matched": len(events),
        "first_event": min(times).strftime("%d %b %Y %H:%M") if times else None,
        "last_event": max(times).strftime("%d %b %Y %H:%M") if times else None,
        "generated": datetime.now().strftime("%d %b %Y %H:%M"),
        "thresholds": ", ".join(f"{k}={' '.join(v) if isinstance(v, tuple) else v}" for k, v in asdict(settings).items() if v != ()),
    }

    colour = sys.stdout.isatty() and not args.no_colour
    print(to_text(alerts, stats, colour=colour))

    if args.html:
        args.html.write_text(to_html(alerts, stats), encoding="utf-8")
        print(f"\nHTML report: {args.html}")
    if args.json:
        args.json.write_text(to_json(alerts, stats), encoding="utf-8")
        print(f"JSON alerts: {args.json}")

    if args.fail_on and any(SEVERITY_ORDER[a.severity] >= SEVERITY_ORDER[args.fail_on] for a in alerts):
        return 2
    return 0
