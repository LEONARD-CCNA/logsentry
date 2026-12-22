"""Detection rules.

Each rule looks at events from one source (an IP address or a local user)
and groups them into incidents: events less than ``window`` apart belong to
the same incident. An incident becomes an alert when it crosses the rule's
threshold. Thresholds live in ``Settings`` and can be overridden from a
TOML file, so they can be tuned without touching code.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta
from typing import Callable, Iterable

from .events import Event

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Settings:
    window_minutes: int = 10
    ssh_failures: int = 5
    invalid_users: int = 3
    port_scan_ports: int = 10
    web_404s: int = 20
    sudo_denials: int = 3
    spray_addresses: int = 5
    evidence_lines: int = 5
    ignore: tuple[str, ...] = ()  # addresses and networks that never raise an alert

    @property
    def window(self) -> timedelta:
        return timedelta(minutes=self.window_minutes)

    @classmethod
    def from_mapping(cls, data: dict) -> "Settings":
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"Unknown setting(s): {', '.join(sorted(unknown))}")
        values: dict = {k: int(v) for k, v in data.items() if k != "ignore"}
        if "ignore" in data:
            entries = data["ignore"]
            if not isinstance(entries, list):
                raise ValueError('ignore must be a list, such as ["10.0.0.0/24"]')
            for entry in entries:
                ipaddress.ip_network(entry, strict=False)  # raises ValueError with a readable message
            values["ignore"] = tuple(entries)
        return cls(**values)

    def ignores(self, ip: str | None) -> bool:
        if not self.ignore or not ip:
            return False
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in ipaddress.ip_network(n, strict=False) for n in self.ignore)


@dataclass
class Alert:
    rule: str
    title: str
    severity: str
    attack_id: str  # MITRE ATT&CK technique
    subject: str  # the IP address or user the alert is about
    first_seen: datetime
    last_seen: datetime
    count: int
    summary: str
    evidence: list[Event] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity,
            "attack_id": self.attack_id,
            "subject": self.subject,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "count": self.count,
            "summary": self.summary,
            "evidence": [{"origin": e.origin, "line": e.raw} for e in self.evidence],
        }


# --- helpers ----------------------------------------------------------------


def _by_key(events: Iterable[Event], kinds: set[str], key: Callable[[Event], str | None]) -> dict[str, list[Event]]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.kind in kinds and (k := key(e)):
            groups[k].append(e)
    for evs in groups.values():
        evs.sort(key=lambda e: e.time)
    return groups


def incidents(events: list[Event], window: timedelta) -> list[list[Event]]:
    """Split time-sorted events wherever the gap between two is larger than ``window``."""
    out: list[list[Event]] = []
    for e in events:
        if out and e.time - out[-1][-1].time <= window:
            out[-1].append(e)
        else:
            out.append([e])
    return out


def _sample(evs: list[Event], n: int) -> list[Event]:
    if len(evs) <= n:
        return list(evs)
    head = max(1, n - 1)
    return evs[:head] + [evs[-1]]


def _alert(rule, title, severity, attack_id, subject, evs, summary, s: Settings) -> Alert:
    return Alert(rule, title, severity, attack_id, subject, evs[0].time, evs[-1].time, _total(evs), summary, _sample(evs, s.evidence_lines))


def _total(evs: list[Event]) -> int:
    """How many times it happened, counting lines rsyslog folded together."""
    return sum(e.repeat for e in evs)


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _span(evs: list[Event]) -> str:
    seconds = int((evs[-1].time - evs[0].time).total_seconds())
    if seconds < 60:
        return f"{seconds} seconds"
    minutes = round(seconds / 60)
    return f"{minutes} minute{'s' if minutes != 1 else ''}"


# --- rules ------------------------------------------------------------------


def ssh_brute_force(events: list[Event], s: Settings) -> list[Alert]:
    """Many failed SSH logins from one address. Escalates if a login then succeeds."""
    alerts: list[Alert] = []
    failures = _by_key(events, {"ssh_failed"}, lambda e: e.source_ip)
    successes = _by_key(events, {"ssh_accepted"}, lambda e: e.source_ip)

    for ip, evs in failures.items():
        for inc in incidents(evs, s.window):
            if _total(inc) < s.ssh_failures:
                continue
            if all(e.fields["invalid_user"] for e in inc) and not successes.get(ip):
                continue  # only made-up usernames: the username-guessing rule reports this
            users = sorted({e.fields["user"] for e in inc})
            alerts.append(_alert(
                "ssh-brute-force", "SSH brute force", "high", "T1110.001", ip, inc,
                f"{_total(inc)} failed SSH logins in {_span(inc)} against {_plural(len(users), 'account')}: {', '.join(users[:5])}"
                + ("…" if len(users) > 5 else ""),
                s,
            ))
            # A success from the same address soon after the attack is the scary part.
            after = [e for e in successes.get(ip, []) if inc[0].time <= e.time <= inc[-1].time + s.window]
            if after:
                win = after[0]
                alerts.append(Alert(
                    "ssh-login-after-brute-force", "Successful login after brute force", "critical", "T1078",
                    ip, inc[0].time, win.time, 1,
                    f"{ip} logged in as '{win.fields['user']}' ({win.fields['method']}) after {_total(inc)} failures. "
                    "Treat the account as compromised until proven otherwise.",
                    [inc[-1], win],
                ))
    return alerts


def ssh_user_enumeration(events: list[Event], s: Settings) -> list[Alert]:
    """One address trying many usernames that don't exist."""
    alerts = []
    groups = _by_key(events, {"ssh_invalid_user"}, lambda e: e.source_ip)
    for ip, evs in groups.items():
        for inc in incidents(evs, s.window):
            names = sorted({e.fields["user"] or "(empty)" for e in inc})
            if len(names) >= s.invalid_users:
                alerts.append(_alert(
                    "ssh-user-enumeration", "SSH username guessing", "medium", "T1110.003", ip, inc,
                    f"Tried {len(names)} usernames that don't exist: {', '.join(names[:6])}" + ("…" if len(names) > 6 else ""),
                    s,
                ))
    return alerts


def ssh_password_spray(events: list[Event], s: Settings) -> list[Alert]:
    """Many addresses failing against one real account. Each stays under the brute-force limit, so together
    they'd go unnoticed; that's how botnets get past tools that count failures per address."""
    alerts = []
    groups = _by_key(events, {"ssh_failed"}, lambda e: None if e.fields["invalid_user"] else e.fields["user"])
    for user, evs in groups.items():
        for inc in incidents(evs, s.window):
            per_address: dict[str, int] = defaultdict(int)
            for e in inc:
                per_address[e.source_ip or "?"] += e.repeat
            quiet = sorted(ip for ip, n in per_address.items() if n < s.ssh_failures)
            if len(quiet) < s.spray_addresses:
                continue
            part = [e for e in inc if e.source_ip in quiet]
            alerts.append(_alert(
                "ssh-password-spray", "Distributed SSH guessing", "high", "T1110.003", user, part,
                f"{len(quiet)} addresses made {_total(part)} failed logins as '{user}' in {_span(part)}, each too few to "
                f"stand out: {', '.join(quiet[:5])}" + ("…" if len(quiet) > 5 else ""), s,
            ))
    return alerts


def port_scan(events: list[Event], s: Settings) -> list[Alert]:
    """One address hitting many different blocked ports on the firewall."""
    alerts = []
    groups = _by_key(events, {"fw_block"}, lambda e: e.source_ip)
    for ip, evs in groups.items():
        for inc in incidents(evs, s.window):
            ports = sorted({e.fields["port"] for e in inc if e.fields["port"] is not None})
            if len(ports) >= s.port_scan_ports:
                shown = ", ".join(map(str, ports[:10])) + ("…" if len(ports) > 10 else "")
                alerts.append(_alert(
                    "port-scan", "Port scan", "medium", "T1046", ip, inc,
                    f"Probed {len(ports)} ports in {_span(inc)}: {shown}", s,
                ))
    return alerts


_WEB_ATTACKS = [
    ("SQL injection", "SQL injection", re.compile(r"(\bunion\b.+\bselect\b|'\s*or\s+'?\d+'?\s*=\s*'?\d+|\bor\s+1\s*=\s*1\b|sleep\(\d+\)|information_schema)", re.I)),
    ("Path traversal", "path traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini)", re.I)),
    ("Cross-site scripting", "cross-site scripting", re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=)", re.I)),
    ("Command injection", "command injection", re.compile(r"(;|\|\||&&|\$\()\s*(cat|wget|curl|id|whoami|uname|bash|sh)\b", re.I)),
]
_SCANNER_AGENTS = re.compile(r"(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|zgrab|nuclei)", re.I)
_SCANNER = "Scanning tool"


def web_attacks(events: list[Event], s: Settings) -> list[Alert]:
    """Requests that carry an attack payload or come from a known scanning tool."""
    alerts = []
    hits: dict[tuple[str, str], list[Event]] = defaultdict(list)
    tools: dict[str, set[str]] = defaultdict(set)
    phrases = {name: phrase for name, phrase, _ in _WEB_ATTACKS}
    for e in events:
        if e.kind != "http_request":
            continue
        path = e.fields["decoded_path"]
        for name, _, pattern in _WEB_ATTACKS:
            if pattern.search(path):
                hits[(e.source_ip, name)].append(e)
        if m := _SCANNER_AGENTS.search(e.fields["agent"]):
            hits[(e.source_ip, _SCANNER)].append(e)
            tools[e.source_ip].add(m[1].lower())

    for (ip, name), evs in hits.items():
        evs.sort(key=lambda e: e.time)
        if name == _SCANNER:
            alerts.append(_alert(
                "web-scanner", "Scanning tool", "low", "T1595.002", ip, evs,
                f"{_plural(len(evs), 'request')} sent by {', '.join(sorted(tools[ip]))}", s,
            ))
            continue
        ok = [e for e in evs if e.fields["status"] < 400]
        note = f" {_plural(len(ok), 'request')} got a success response, so check whether the attack worked." if ok else " All were refused or failed."
        alerts.append(_alert(
            "web-attack", name, "high" if ok else "medium", "T1190", ip, evs,
            f"{_plural(len(evs), 'request')} carrying {phrases[name]} payloads.{note}", s,
        ))
    return alerts


def web_content_discovery(events: list[Event], s: Settings) -> list[Alert]:
    """Bursts of 404s from one address: someone guessing paths from a wordlist."""
    alerts = []
    groups = _by_key(events, {"http_request"}, lambda e: e.source_ip if e.fields["status"] == 404 else None)
    for ip, evs in groups.items():
        for inc in incidents(evs, s.window):
            if len(inc) >= s.web_404s:
                alerts.append(_alert(
                    "web-content-discovery", "Directory brute force", "medium", "T1595.003", ip, inc,
                    f"{len(inc)} requests for pages that don't exist in {_span(inc)}", s,
                ))
    return alerts


def sudo_abuse(events: list[Event], s: Settings) -> list[Alert]:
    """A local user repeatedly denied by sudo."""
    alerts = []
    groups = _by_key(events, {"sudo_denied"}, lambda e: e.fields["user"])
    for user, evs in groups.items():
        for inc in incidents(evs, s.window):
            if _total(inc) >= s.sudo_denials:
                commands = sorted({e.fields["command"] for e in inc})
                alerts.append(_alert(
                    "sudo-abuse", "Repeated sudo denials", "high", "T1548.003", user, inc,
                    f"'{user}' was refused root {_total(inc)} times. Commands tried: {'; '.join(commands[:3])}", s,
                ))
    return alerts


RULES = [ssh_brute_force, ssh_password_spray, ssh_user_enumeration, port_scan, web_attacks, web_content_discovery, sudo_abuse]


def run_rules(events: Iterable[Event], settings: Settings | None = None) -> list[Alert]:
    """Run every rule and return alerts, most severe first, then oldest first."""
    s = settings or Settings()
    evs = sorted((e for e in events if not s.ignores(e.source_ip)), key=lambda e: e.time)
    alerts = [a for rule in RULES for a in rule(evs, s)]
    alerts.sort(key=lambda a: (-SEVERITY_ORDER[a.severity], a.first_seen, a.subject))
    return alerts
