"""Generate the sample logs in ``samples/``.

The samples tell one night's story on a small web server, ``duka-web-01``.
Normal staff activity is mixed in with six attacks, so the detector has
both something to find and noise to ignore. Every outside address comes
from the ranges reserved for documentation (RFC 5737), so none of them
belong to a real person.

Run from the repository root:  python tools/make_samples.py
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

rng = random.Random(2026)
HOST = "duka-web-01"
OUT = Path(__file__).resolve().parent.parent / "samples"
NIGHT = datetime(2026, 12, 17, 22, 0, 0)

auth: list[tuple[datetime, str]] = []
ufw: list[tuple[datetime, str]] = []
web: list[tuple[datetime, str]] = []


def syslog(ts: datetime, msg: str) -> str:
    return f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {HOST} {msg}"


def pid() -> int:
    return rng.randint(1000, 65000)


def port() -> int:
    return rng.randint(32768, 60999)


def at(minutes: float) -> datetime:
    return NIGHT + timedelta(minutes=minutes)


# --- normal activity ------------------------------------------------------

for minutes in (5, 190, 470, 610):  # staff logging in with keys from the office network
    t = at(minutes)
    auth.append((t, syslog(t, f"sshd[{pid()}]: Accepted publickey for leonard from 10.0.0.12 port {port()} ssh2: ED25519 SHA256:q3bXv2kZ9hY")))
    auth.append((t, syslog(t + timedelta(seconds=1), f"sshd[{pid()}]: pam_unix(sshd:session): session opened for user leonard(uid=1000) by (uid=0)")))

for minutes in range(0, 720, 30):  # cron noise that should be ignored
    t = at(minutes)
    auth.append((t, syslog(t, f"CRON[{pid()}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")))

t = at(200)  # a mistyped password is not an attack
auth.append((t, syslog(t, f"sshd[{pid()}]: Failed password for leonard from 10.0.0.12 port {port()} ssh2")))
auth.append((t + timedelta(seconds=9), syslog(t + timedelta(seconds=9), f"sshd[{pid()}]: Accepted password for leonard from 10.0.0.12 port {port()} ssh2")))

for i in range(3):  # a slow trickle below the threshold
    t = at(100 + i * 40)
    auth.append((t, syslog(t, f"sshd[{pid()}]: Failed password for root from 192.0.2.200 port {port()} ssh2")))

t = at(300)  # an admin using sudo properly
auth.append((t, syslog(t, "sudo:  leonard : TTY=pts/0 ; PWD=/home/leonard ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx")))

for i in range(60):  # internet background noise on the firewall
    t = at(rng.uniform(0, 720))
    src = f"198.51.100.{rng.randint(100, 250)}"
    dpt = rng.choice([23, 445, 3389, 8080, 5900])
    ufw.append((t, syslog(t, f"kernel: [{rng.randint(100000, 999999)}.{rng.randint(100, 999)}] [UFW BLOCK] IN=eth0 OUT= MAC=52:54:00:12:34:56 SRC={src} DST=10.0.0.5 LEN=44 TOS=0x00 PREC=0x00 TTL=242 ID=54321 PROTO=TCP SPT={port()} DPT={dpt} WINDOW=1024 RES=0x00 SYN URGP=0")))

PAGES = ["/", "/products", "/products/maize-flour-2kg", "/products/cooking-oil-1l", "/cart", "/checkout", "/about", "/static/app.css", "/static/app.js"]
BROWSER = "Mozilla/5.0 (Linux; Android 14; SM-A155F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36"
for i in range(400):
    t = at(rng.uniform(0, 720))
    ip = f"10.0.{rng.randint(1, 3)}.{rng.randint(2, 254)}" if rng.random() < .3 else f"192.0.2.{rng.randint(20, 60)}"
    page = rng.choice(PAGES)
    status = 200 if rng.random() > .02 else 404
    web.append((t, f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0300] "GET {page} HTTP/1.1" {status} {rng.randint(400, 30000)} "-" "{BROWSER}"'))

# --- attack 1: SSH brute force against root, no success --------------------

t = at(134)
for i in range(46):
    user = rng.choice(["root", "root", "root", "admin"])
    auth.append((t, syslog(t, f"sshd[{pid()}]: Failed password for {user} from 203.0.113.45 port {port()} ssh2")))
    t += timedelta(seconds=rng.uniform(2, 5))

# --- attack 2: password spraying that works ---------------------------------

t = at(185)
for i, user in enumerate(["deploy", "ubuntu", "deploy", "git", "deploy", "backup", "deploy", "deploy"]):
    auth.append((t, syslog(t, f"sshd[{pid()}]: Failed password for {user} from 198.51.100.77 port {port()} ssh2")))
    t += timedelta(seconds=rng.uniform(20, 40))
auth.append((t, syslog(t, f"sshd[{pid()}]: Accepted password for deploy from 198.51.100.77 port {port()} ssh2")))

# --- attack 3: username guessing -------------------------------------------

t = at(220)
for user in ["test", "oracle", "postgres", "pi", "ftpuser", "support", "user1"]:
    auth.append((t, syslog(t, f"sshd[{pid()}]: Invalid user {user} from 192.0.2.10 port {port()}")))
    auth.append((t, syslog(t + timedelta(seconds=1), f"sshd[{pid()}]: Failed password for invalid user {user} from 192.0.2.10 port {port()} ssh2")))
    t += timedelta(seconds=rng.uniform(5, 15))

# --- attack 4: port scan ----------------------------------------------------

t = at(250)
for dpt in sorted(rng.sample([21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017], 25)):
    ufw.append((t, syslog(t, f"kernel: [{rng.randint(100000, 999999)}.{rng.randint(100, 999)}] [UFW BLOCK] IN=eth0 OUT= MAC=52:54:00:12:34:56 SRC=198.51.100.23 DST=10.0.0.5 LEN=44 TOS=0x00 PREC=0x00 TTL=49 ID=1 PROTO=TCP SPT=41337 DPT={dpt} WINDOW=1024 RES=0x00 SYN URGP=0")))
    t += timedelta(seconds=rng.uniform(.2, 1.5))

# --- attack 5: web attacks --------------------------------------------------

t = at(330)
sqlmap = "sqlmap/1.8.2#stable (https://sqlmap.org)"
for path, status in [
    ("/products?id=1", 200),
    ("/products?id=1%27", 500),
    ("/products?id=1%27%20OR%20%271%27=%271", 200),
    ("/products?id=1%20UNION%20SELECT%20NULL,username,password%20FROM%20users--", 500),
    ("/products?id=1%20AND%20SLEEP(5)", 200),
    ("/products?id=1%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables--", 500),
]:
    web.append((t, f'203.0.113.9 - - [{t:%d/%b/%Y:%H:%M:%S} +0300] "GET {path} HTTP/1.1" {status} 1834 "-" "{sqlmap}"'))
    t += timedelta(seconds=rng.uniform(1, 3))

t = at(360)
for path in ["/download?file=../../../../etc/passwd", "/download?file=..%2F..%2F..%2Fetc%2Fshadow", "/static/..%5c..%5cwindows%5cwin.ini"]:
    web.append((t, f'198.51.100.4 - - [{t:%d/%b/%Y:%H:%M:%S} +0300] "GET {path} HTTP/1.1" 403 162 "-" "curl/8.5.0"'))
    t += timedelta(seconds=4)

t = at(365)
web.append((t, f'198.51.100.4 - - [{t:%d/%b/%Y:%H:%M:%S} +0300] "GET /search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E HTTP/1.1" 200 2210 "-" "curl/8.5.0"'))

# --- attack 6: directory brute force ---------------------------------------

t = at(400)
WORDS = ["admin", "wp-admin", "wp-login.php", ".env", ".git/config", "backup.zip", "db.sql", "phpmyadmin", "server-status", "config.php",
         "old", "test", "dev", "api/v1", "uploads", "cgi-bin", "login", "dashboard", "xmlrpc.php", "console", "actuator/health",
         "debug", "staging", "private", "secret", "admin.php", "panel", "manager/html", "shell.php", "info.php", "web.config",
         "credentials.json", "id_rsa", "dump.sql", "database.sql", "site.tar.gz", "logs", "tmp", "vendor", "composer.json"]
for word in WORDS:
    status = 200 if word == "login" else 404
    web.append((t, f'192.0.2.66 - - [{t:%d/%b/%Y:%H:%M:%S} +0300] "GET /{word} HTTP/1.1" {status} 0 "-" "gobuster/3.6"'))
    t += timedelta(seconds=rng.uniform(.1, .6))

# --- attack 7: an intern trying to read the password file ------------------

t = at(445)
for cmd in ["/bin/cat /etc/shadow", "/bin/cat /etc/shadow", "/usr/bin/passwd root", "/bin/bash"]:
    auth.append((t, syslog(t, f"sudo:   intern : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/intern ; USER=root ; COMMAND={cmd}")))
    t += timedelta(seconds=rng.uniform(10, 50))


def write(name: str, entries: list[tuple[datetime, str]]) -> None:
    entries.sort(key=lambda x: x[0])
    (OUT / name).write_text("\n".join(line for _, line in entries) + "\n", encoding="utf-8")
    print(f"{name}: {len(entries)} lines")


OUT.mkdir(exist_ok=True)
write("auth.log", auth)
write("ufw.log", ufw)
write("access.log", web)
