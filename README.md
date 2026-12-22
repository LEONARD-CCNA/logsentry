# LogSentry

[![tests](https://github.com/LEONARD-CCNA/logsentry/actions/workflows/tests.yml/badge.svg)](https://github.com/LEONARD-CCNA/logsentry/actions/workflows/tests.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB)
![No dependencies](https://img.shields.io/badge/dependencies-none-success)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

LogSentry reads a Linux server's logs and tells you who is attacking it. It finds SSH brute force, logins that succeed after a brute force, username guessing, port scans, web attacks, directory brute forcing and sudo abuse. Each finding is tagged with its MITRE ATT&CK technique and points to the exact log lines behind it.

It is a small, readable SIEM-style detector written in plain Python, with no dependencies. I built it to put into practice what I learned in Google's IT Security course and Cisco's Network Defense course.

![LogSentry HTML report](docs/report.png)

**[Open the sample report](https://leonard-ccna.github.io/logsentry/sample-report.html)**, which was generated from the logs in [`samples/`](samples).

## Quick start

```bash
git clone https://github.com/LEONARD-CCNA/logsentry.git
cd logsentry
pip install -e .
logsentry samples --year 2026 --html report.html
```

```text
LogSentry scanned 3 file(s), 617 events.
1 critical, 5 high, 4 medium, 2 low

[CRITICAL] Successful login after brute force: 198.51.100.77  (T1078)
    18 Dec 2026 01:05:00 to 01:08:37
    198.51.100.77 logged in as 'deploy' (password) after 8 failures. Treat the account as compromised until proven otherwise.
    > auth.log:66  Dec 18 01:08:15 duka-web-01 sshd[6967]: Failed password for deploy from 198.51.100.77 port 38054 ssh2
    > auth.log:67  Dec 18 01:08:37 duka-web-01 sshd[63270]: Accepted password for deploy from 198.51.100.77 port 53301 ssh2

[HIGH] SSH brute force: 203.0.113.45  (T1110.001)
    18 Dec 2026 00:14:00 to 00:16:32
    46 failed SSH logins in 3 minutes against 2 accounts: admin, root
...
```

You can also run it without installing: `python -m logsentry samples --year 2026`.

## What it detects

| Alert | Severity | Fires when | ATT&CK |
|---|---|---|---|
| SSH brute force | High | 5+ failed SSH logins from one address | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| Successful login after brute force | Critical | that same address then logs in | [T1078](https://attack.mitre.org/techniques/T1078/) |
| Distributed SSH guessing | High | 5+ addresses each fail a few times against the same real account, all staying under the brute-force limit | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| SSH username guessing | Medium | 3+ different non-existent usernames from one address | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| Port scan | Medium | 10+ different ports blocked by the firewall for one address | [T1046](https://attack.mitre.org/techniques/T1046/) |
| SQL injection, path traversal, cross-site scripting, command injection | High if the server answered with success, medium if it refused | a request carries that kind of payload | [T1190](https://attack.mitre.org/techniques/T1190/) |
| Directory brute force | Medium | 20+ "page not found" responses to one address | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| Scanning tool | Low | the user agent is sqlmap, Nikto, gobuster, Nmap and similar | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) |
| Repeated sudo denials | High | a local user is refused root 3+ times | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) |

Events from the same source that are less than 10 minutes apart count as one incident. Every number above can be changed in a config file (see [`rules.example.toml`](rules.example.toml)):

```bash
cp rules.example.toml rules.toml
logsentry /var/log --config rules.toml
```

The same file can hold an `ignore` list of addresses and networks that never raise an alert, such as your own vulnerability scanner.

## Logs it reads

| Source | Typical file |
|---|---|
| sshd and sudo | `/var/log/auth.log` (Debian, Ubuntu) or `/var/log/secure` (RHEL, Fedora) |
| UFW firewall | `/var/log/ufw.log`, or kernel lines in `/var/log/syslog` |
| Apache and Nginx | `access.log` in the standard "combined" format |

Point it at files or whole folders. Rotated `.gz` files are read too, and each line is recognised on its own, so a folder can mix all three. Both the classic `Dec 18 00:14:00` syslog timestamp and the newer ISO 8601 one are understood. Classic syslog lines don't record the year, so each gets the most recent year that fits: December's logs read in January are dated to December. Pass `--year` when you analyse older ones. SSH lines are recognised from both `sshd` and `sshd-session`, the name OpenSSH has logged under since 9.8, and lines rsyslog folds into "message repeated 4 times" count as four.

## Using it on a real server

```bash
# Look at today's logs (reading auth.log needs root)
sudo logsentry /var/log/auth.log /var/log/ufw.log /var/log/nginx/access.log --html ~/report.html

# Only show what matters
sudo logsentry /var/log --min-severity high

# Run from cron: exit status 2 means a critical alert was found
sudo logsentry /var/log --fail-on critical --json /var/tmp/alerts.json || mail -s "LogSentry alert" admin@example.com < /var/tmp/alerts.json
```

| Option | What it does |
|---|---|
| `--html FILE` | write a self-contained HTML report |
| `--json FILE` | write alerts as JSON for other tools |
| `--min-severity LEVEL` | hide alerts below `low`, `medium`, `high` or `critical` |
| `--fail-on LEVEL` | exit with status 2 if any alert is at or above LEVEL |
| `--config FILE` | load thresholds from a TOML file |
| `--year YEAR` | year for syslog lines, which don't record one (default: the most recent that fits) |

## How it works

```text
log files ──► events.py ──► rules.py ──► report.py
              parse lines   group into    terminal, JSON
              into events   incidents,    or HTML
                            apply rules
```

1. **Parse.** [`events.py`](logsentry/events.py) turns each line into an `Event` with a time, a kind (`ssh_failed`, `fw_block`, `http_request` and so on), a source address and the original line. URL-encoded web requests are decoded first, so `%27%20OR%201=1` is seen as `' OR 1=1`.
2. **Group.** [`rules.py`](logsentry/rules.py) groups events by source and splits them into incidents wherever there is a long gap. That's why five failed logins in a minute raise an alert but five spread across a day don't.
3. **Report.** [`report.py`](logsentry/report.py) writes the results. Log lines are written by the attacker, so every value in the HTML report is escaped, and the page carries a Content Security Policy that blocks scripts. A request for `/search?q=<script>` shows up as text, not as running code.

## The sample logs

[`samples/`](samples) holds one night on a small shop's web server, `duka-web-01`. Staff log in with SSH keys, someone mistypes a password once, cron runs, and customers browse the shop. Seven attacks are mixed in with that normal activity, and the test suite checks that LogSentry finds all seven and raises nothing for the normal activity. The logs are generated by [`tools/make_samples.py`](tools/make_samples.py). Every outside address comes from the ranges reserved for documentation (RFC 5737), so none belong to a real person.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

There are 48 tests covering each log format, each rule's threshold and the noise it must ignore, the command line, and HTML escaping. GitHub Actions runs them on Python 3.11, 3.12 and 3.13 on every push, then scans the sample logs and keeps the report as a build artifact.

## What I practised

| Course | Where it shows up |
|---|---|
| Google IT Support: IT Security | authentication attacks, the principle of least privilege (sudo), reading logs |
| Google IT Support: System Administration and Operating Systems | where Linux keeps its logs, log rotation, cron |
| Cisco Network Defense | firewall logs, port scans, security monitoring and alert severity |
| CCNA: Introduction to Networks | TCP ports and services, IPv4 and IPv6 addresses |
| KCA University: Software Testing | unit tests for every rule, a sample data set with known answers, CI |

## Limitations

- It reads logs after the fact. It doesn't block anything; pair it with a tool like fail2ban for that.
- Web attack detection uses patterns, so an attacker who encodes a payload in an unusual way can get past it. Treat a clean report as "nothing obvious", not "nothing happened".
- Time zones are not converted. Use logs from one server at a time, or make sure they share a time zone.

## License

[MIT](LICENSE) © 2026 Leonard Kiprotich
