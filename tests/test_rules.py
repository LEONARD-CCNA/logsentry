from datetime import datetime, timedelta

from logsentry.events import Event
from logsentry.rules import Settings, incidents, run_rules

T0 = datetime(2026, 12, 18, 2, 0, 0)


def ev(kind, seconds, ip=None, **fields):
    return Event(T0 + timedelta(seconds=seconds), kind, ip, f"{kind} line", "test:1", fields)


def failed(seconds, ip="203.0.113.45", user="root", invalid=False):
    return ev("ssh_failed", seconds, ip, user=user, invalid_user=invalid)


def rules_hit(alerts):
    return sorted(a.rule for a in alerts)


def test_incidents_split_on_gaps():
    evs = [failed(0), failed(60), failed(60 + 11 * 60)]
    groups = incidents(evs, timedelta(minutes=10))
    assert [len(g) for g in groups] == [2, 1]


def test_brute_force_fires_at_threshold():
    alerts = run_rules([failed(i * 5) for i in range(5)])
    assert rules_hit(alerts) == ["ssh-brute-force"]
    a = alerts[0]
    assert (a.severity, a.subject, a.count, a.attack_id) == ("high", "203.0.113.45", 5, "T1110.001")


def test_brute_force_stays_quiet_below_threshold():
    assert run_rules([failed(i * 5) for i in range(4)]) == []


def test_slow_failures_are_not_one_incident():
    # five failures, each 20 minutes apart, never form a burst
    assert run_rules([failed(i * 20 * 60) for i in range(5)]) == []


def test_success_after_brute_force_is_critical():
    evs = [failed(i * 10, user="deploy") for i in range(6)]
    evs.append(ev("ssh_accepted", 120, "203.0.113.45", user="deploy", method="password"))
    alerts = run_rules(evs)
    assert rules_hit(alerts) == ["ssh-brute-force", "ssh-login-after-brute-force"]
    assert alerts[0].severity == "critical"
    assert "deploy" in alerts[0].summary


def test_success_from_another_address_is_not_linked():
    evs = [failed(i * 10) for i in range(6)]
    evs.append(ev("ssh_accepted", 120, "10.0.0.12", user="leonard", method="publickey"))
    assert rules_hit(run_rules(evs)) == ["ssh-brute-force"]


def test_made_up_usernames_report_as_guessing_not_brute_force():
    evs = []
    for i, name in enumerate(["test", "oracle", "pi", "git", "ftp"]):
        evs.append(ev("ssh_invalid_user", i * 10, "192.0.2.10", user=name))
        evs.append(failed(i * 10 + 1, ip="192.0.2.10", user=name, invalid=True))
    alerts = run_rules(evs)
    assert rules_hit(alerts) == ["ssh-user-enumeration"]
    assert alerts[0].severity == "medium"


def test_port_scan_counts_distinct_ports():
    scan = [ev("fw_block", i, "198.51.100.23", port=p, dst="10.0.0.5", proto="TCP") for i, p in enumerate(range(20, 32))]
    noise = [ev("fw_block", i, "198.51.100.24", port=23, dst="10.0.0.5", proto="TCP") for i in range(30)]
    alerts = run_rules(scan + noise)
    assert rules_hit(alerts) == ["port-scan"]
    assert alerts[0].subject == "198.51.100.23"


def http(seconds, ip, path, status=200, agent="Mozilla/5.0"):
    return ev("http_request", seconds, ip, method="GET", path=path, decoded_path=path, status=status, agent=agent)


def test_sql_injection_that_succeeded_is_high():
    alerts = run_rules([http(0, "203.0.113.9", "/p?id=1 UNION SELECT password FROM users", 200)])
    assert [(a.title, a.severity) for a in alerts] == [("SQL injection", "high")]


def test_blocked_attack_is_medium():
    alerts = run_rules([http(0, "198.51.100.4", "/dl?f=../../etc/passwd", 403)])
    assert [(a.title, a.severity) for a in alerts] == [("Path traversal", "medium")]


def test_scanner_user_agent_is_low():
    alerts = run_rules([http(0, "192.0.2.66", "/", 200, agent="Nikto/2.5")])
    assert [(a.title, a.severity) for a in alerts] == [("Scanning tool", "low")]
    assert "nikto" in alerts[0].summary


def test_normal_browsing_raises_nothing():
    pages = ["/", "/products?id=3", "/search?q=maize flour", "/cart", "/about-us"]
    assert run_rules([http(i, "10.0.1.20", p) for i, p in enumerate(pages)]) == []


def test_directory_brute_force():
    evs = [http(i, "192.0.2.66", f"/guess{i}", 404) for i in range(20)]
    assert "web-content-discovery" in rules_hit(run_rules(evs))


def test_sudo_denials():
    evs = [ev("sudo_denied", i * 30, None, user="intern", command="/bin/cat /etc/shadow") for i in range(3)]
    alerts = run_rules(evs)
    assert [(a.rule, a.subject, a.severity) for a in alerts] == [("sudo-abuse", "intern", "high")]


def test_custom_thresholds():
    s = Settings.from_mapping({"ssh_failures": 3})
    assert rules_hit(run_rules([failed(i) for i in range(3)], s)) == ["ssh-brute-force"]


def test_unknown_setting_is_rejected():
    import pytest

    with pytest.raises(ValueError, match="ssh_failurez"):
        Settings.from_mapping({"ssh_failurez": 3})


def test_alerts_sorted_by_severity():
    evs = [http(0, "192.0.2.66", "/", 200, agent="nmap")] + [failed(i) for i in range(5)]
    assert [a.severity for a in run_rules(evs)] == ["high", "low"]


def test_folded_repeats_reach_the_threshold():
    one = failed(0)
    folded = Event(one.time + timedelta(seconds=5), one.kind, one.source_ip, one.raw, one.origin, one.fields, repeat=4)
    (alert,) = run_rules([one, folded])
    assert alert.rule == "ssh-brute-force"
    assert alert.count == 5
    assert alert.summary.startswith("5 failed SSH logins")


def test_password_spray_from_many_quiet_addresses():
    evs = [failed(i * 20, ip=f"198.51.100.{i}", user="grace") for i in range(5)]
    (alert,) = run_rules(evs)
    assert (alert.rule, alert.subject, alert.severity) == ("ssh-password-spray", "grace", "high")
    assert run_rules(evs[:4]) == []


def test_spray_ignores_names_that_dont_exist():
    evs = [failed(i * 20, ip=f"198.51.100.{i}", user="oracle", invalid=True) for i in range(8)]
    assert run_rules(evs) == []


def test_ignored_networks_raise_nothing():
    s = Settings.from_mapping({"ignore": ["203.0.113.0/24"]})
    assert run_rules([failed(i * 5) for i in range(9)], s) == []
    assert rules_hit(run_rules([failed(i * 5, ip="198.51.100.9") for i in range(9)], s)) == ["ssh-brute-force"]


def test_a_bad_ignore_entry_is_refused():
    import pytest
    with pytest.raises(ValueError):
        Settings.from_mapping({"ignore": ["not-an-address"]})
