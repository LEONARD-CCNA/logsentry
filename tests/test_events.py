import gzip
from datetime import datetime

from logsentry.events import collect_files, parse_line, read_events

Y = 2026


def test_ssh_failed_password():
    e = parse_line("Dec 18 00:14:00 web sshd[381]: Failed password for root from 203.0.113.45 port 55395 ssh2", Y)
    assert e.kind == "ssh_failed"
    assert e.source_ip == "203.0.113.45"
    assert e.fields == {"user": "root", "invalid_user": False}
    assert e.time == datetime(2026, 12, 18, 0, 14, 0)


def test_ssh_failed_for_invalid_user():
    e = parse_line("Dec  8 01:40:01 web sshd[25]: Failed password for invalid user oracle from 192.0.2.10 port 4533 ssh2", Y)
    assert e.kind == "ssh_failed"
    assert e.fields["user"] == "oracle"
    assert e.fields["invalid_user"] is True
    assert e.time.day == 8


def test_ssh_invalid_user_and_accepted():
    inv = parse_line("Dec 18 01:40:00 web sshd[42]: Invalid user test from 192.0.2.10 port 55545", Y)
    ok = parse_line("Dec 18 01:08:37 web sshd[632]: Accepted password for deploy from 198.51.100.77 port 53301 ssh2", Y)
    assert (inv.kind, inv.fields["user"]) == ("ssh_invalid_user", "test")
    assert (ok.kind, ok.fields["user"], ok.fields["method"]) == ("ssh_accepted", "deploy", "password")


def test_iso_timestamps_from_newer_distributions():
    e = parse_line("2026-12-18T00:14:00.123456+03:00 web sshd[1]: Failed password for root from 203.0.113.45 port 1 ssh2", Y)
    assert e.time == datetime(2026, 12, 18, 0, 14, 0)


def test_ipv6_source():
    e = parse_line("Dec 18 00:14:00 web sshd[1]: Failed password for root from 2001:db8::7 port 22 ssh2", Y)
    assert e.source_ip == "2001:db8::7"


def test_sudo_denied():
    e = parse_line("Dec 18 05:25:00 web sudo:   intern : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/intern ; USER=root ; COMMAND=/bin/cat /etc/shadow", Y)
    assert e.kind == "sudo_denied"
    assert e.fields == {"user": "intern", "command": "/bin/cat /etc/shadow"}


def test_normal_sudo_is_ignored():
    assert parse_line("Dec 18 05:00:00 web sudo:  leonard : TTY=pts/0 ; PWD=/home/leonard ; USER=root ; COMMAND=/usr/bin/apt update", Y) is None


def test_ufw_block():
    line = ("Dec 18 02:10:00 web kernel: [2026.484] [UFW BLOCK] IN=eth0 OUT= MAC=52:54 SRC=198.51.100.23 DST=10.0.0.5 "
            "LEN=44 TOS=0x00 PREC=0x00 TTL=49 ID=1 PROTO=TCP SPT=41337 DPT=3389 WINDOW=1024 RES=0x00 SYN URGP=0")
    e = parse_line(line, Y)
    assert e.kind == "fw_block"
    assert e.source_ip == "198.51.100.23"
    assert e.fields["port"] == 3389


def test_ufw_icmp_has_no_port():
    line = "Dec 18 02:10:00 web kernel: [1.1] [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.9 DST=10.0.0.5 LEN=84 PROTO=ICMP TYPE=8 CODE=0"
    assert parse_line(line, Y).fields["port"] is None


def test_ufw_allow_is_ignored():
    assert parse_line("Dec 18 02:10:00 web kernel: [1.1] [UFW ALLOW] IN=eth0 SRC=10.0.0.2 DST=10.0.0.5 PROTO=TCP DPT=22", Y) is None


def test_access_log_decodes_the_path():
    line = '203.0.113.9 - - [18/Dec/2026:03:30:05 +0300] "GET /p?id=1%27%20OR%201=1 HTTP/1.1" 200 1834 "-" "sqlmap/1.8"'
    e = parse_line(line, Y)
    assert e.kind == "http_request"
    assert e.fields["decoded_path"] == "/p?id=1' OR 1=1"
    assert e.fields["status"] == 200
    assert e.fields["agent"] == "sqlmap/1.8"
    assert e.time == datetime(2026, 12, 18, 3, 30, 5)


def test_unrelated_and_blank_lines_are_skipped():
    assert parse_line("Dec 18 00:00:01 web CRON[1]: pam_unix(cron:session): session opened for user root", Y) is None
    assert parse_line("", Y) is None
    assert parse_line("not a log line at all", Y) is None


def test_reads_folders_and_gzip(tmp_path):
    (tmp_path / "auth.log").write_text("Dec 18 00:14:00 web sshd[1]: Failed password for root from 203.0.113.45 port 1 ssh2\n")
    with gzip.open(tmp_path / "auth.log.1.gz", "wt") as fh:
        fh.write("Dec 17 00:14:00 web sshd[1]: Failed password for root from 203.0.113.46 port 1 ssh2\n")
    events = list(read_events(collect_files([tmp_path]), Y))
    assert {e.source_ip for e in events} == {"203.0.113.45", "203.0.113.46"}
    assert events[0].origin.endswith(":1")


def test_openssh_9_8_logs_as_sshd_session():
    failed = parse_line("Dec 18 00:14:00 web sshd-session[381]: Failed password for root from 203.0.113.45 port 55395 ssh2", Y)
    invalid = parse_line("Dec 18 00:14:00 web sshd-session[381]: Invalid user test from 192.0.2.10 port 55545", Y)
    accepted = parse_line("Dec 18 00:14:00 web sshd-session[381]: Accepted publickey for leonard from 10.0.0.12 port 1 ssh2", Y)
    assert [e.kind for e in (failed, invalid, accepted)] == ["ssh_failed", "ssh_invalid_user", "ssh_accepted"]


def test_keyboard_interactive_failures_count():
    e = parse_line("Dec 18 00:14:00 web sshd[1]: Failed keyboard-interactive/pam for root from 203.0.113.45 port 5 ssh2", Y)
    assert (e.kind, e.fields["user"]) == ("ssh_failed", "root")


def test_repeated_messages_are_counted_not_lost():
    e = parse_line("Dec 18 00:14:00 web sshd[1]: message repeated 4 times: [ Failed password for root from 203.0.113.45 port 5 ssh2]", Y)
    assert (e.kind, e.source_ip, e.repeat) == ("ssh_failed", "203.0.113.45", 4)


def test_leap_day_lines_dont_stop_the_run():
    e = parse_line("Feb 29 10:00:00 web sshd[1]: Failed password for root from 203.0.113.45 port 5 ssh2", 2026)
    assert e.time == datetime(2024, 2, 29, 10, 0, 0)


def test_impossible_dates_are_skipped():
    assert parse_line("Feb 31 10:00:00 web sshd[1]: Failed password for root from 203.0.113.45 port 5 ssh2", Y) is None
    assert parse_line('1.2.3.4 - - [99/Dec/2026:10:00:00 +0300] "GET / HTTP/1.1" 200 5 "-" "x"', Y) is None


def test_december_logs_read_in_january_belong_to_last_year(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("Dec 31 23:59:00 web sshd[1]: Failed password for root from 203.0.113.45 port 5 ssh2\n"
                   "Jan  1 00:01:00 web sshd[1]: Failed password for root from 203.0.113.45 port 5 ssh2\n")
    times = [e.time for e in read_events([log], 2027, not_after=datetime(2027, 1, 1, 8, 0))]
    assert times == [datetime(2026, 12, 31, 23, 59), datetime(2027, 1, 1, 0, 1)]
