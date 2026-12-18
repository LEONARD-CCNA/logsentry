import json
from pathlib import Path

from logsentry.cli import main
from logsentry.events import Event
from logsentry.report import to_html
from logsentry.rules import Alert

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_sample_logs_find_every_planted_attack(tmp_path, capsys):
    out = tmp_path / "alerts.json"
    assert main([str(SAMPLES), "--year", "2026", "--json", str(out), "--no-colour"]) == 0
    data = json.loads(out.read_text())
    found = {(a["rule"], a["subject"]) for a in data["alerts"]}
    assert found >= {
        ("ssh-brute-force", "203.0.113.45"),
        ("ssh-login-after-brute-force", "198.51.100.77"),
        ("ssh-user-enumeration", "192.0.2.10"),
        ("port-scan", "198.51.100.23"),
        ("web-attack", "203.0.113.9"),
        ("web-content-discovery", "192.0.2.66"),
        ("sudo-abuse", "intern"),
    }
    # staff activity and background noise must not raise anything
    subjects = {a["subject"] for a in data["alerts"]}
    assert "10.0.0.12" not in subjects and "leonard" not in subjects and "192.0.2.200" not in subjects
    assert "1 critical" in capsys.readouterr().out


def test_fail_on_gives_exit_code_2():
    assert main([str(SAMPLES), "--year", "2026", "--fail-on", "critical", "--no-colour"]) == 2


def test_min_severity_filters(tmp_path):
    out = tmp_path / "a.json"
    main([str(SAMPLES), "--year", "2026", "--min-severity", "high", "--json", str(out), "--no-colour"])
    assert {a["severity"] for a in json.loads(out.read_text())["alerts"]} <= {"high", "critical"}


def test_missing_path_is_a_clean_error(capsys):
    assert main(["/no/such/folder"]) == 1
    assert "No such file" in capsys.readouterr().err


def test_config_file(tmp_path):
    cfg = tmp_path / "rules.toml"
    cfg.write_text("[thresholds]\nssh_failures = 100\n")
    out = tmp_path / "a.json"
    main([str(SAMPLES), "--year", "2026", "--config", str(cfg), "--json", str(out), "--no-colour"])
    rules = {a["rule"] for a in json.loads(out.read_text())["alerts"]}
    assert "ssh-brute-force" not in rules


def test_html_report_escapes_attacker_input():
    evil = '<script>alert("pwned")</script>'
    e = Event(__import__("datetime").datetime(2026, 12, 18), "http_request", "203.0.113.9", f'GET /?q={evil}', "access.log:1", {})
    a = Alert("web-attack", "Cross-site scripting", "high", "T1190", "203.0.113.9", e.time, e.time, 1, f"payload {evil}", [e])
    page = to_html([a], {"files": 1, "lines_matched": 1, "generated": "now", "thresholds": "x"})
    assert "<script>" not in page
    assert "&lt;script&gt;" in page
    assert "default-src 'none'" in page


def test_html_report_with_no_alerts():
    page = to_html([], {"files": 1, "lines_matched": 0, "generated": "now", "thresholds": "x"})
    assert "No alerts" in page
