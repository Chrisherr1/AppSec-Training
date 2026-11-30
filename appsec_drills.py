#!/usr/bin/env python3
"""AppSec Drills: hands on Bash and Python practice for security scripting assessments.

Run it with no arguments for the interactive menu:

    python3 appsec_drills.py

Or use commands directly:

    python3 appsec_drills.py list          list drills and your progress
    python3 appsec_drills.py blanks 6      fill in the blanks for drill 6 (also: fill 6)
    python3 appsec_drills.py show 6        show the lesson for drill 6
    python3 appsec_drills.py write 6       create a starter file to write drill 6 from scratch
    python3 appsec_drills.py check 6       check the file you wrote for drill 6
    python3 appsec_drills.py hint 6        show the hint for drill 6
    python3 appsec_drills.py solution 6    show the reference answer for drill 6
    python3 appsec_drills.py next          start the first drill you have not done
    python3 appsec_drills.py where         print where the data and your files live
    python3 appsec_drills.py reset-data    rebuild the practice data files
    python3 appsec_drills.py selftest      prove every answer and fix works on this machine

Drills 1 to 23 build scripts. Drills 24 to 61 are secure code review: spot the
bug, name it, watch it get exploited, fill in the fix, then prove the fix works.
24 to 34 are Python and Bash, 35 to 44 are Java, 45 to 54 are JavaScript (Node),
and 55 to 61 cover mass assignment, insecure randomness, JWT and argon2 password
hashing in Python and Node.

Works with the Python 3.8+ and bash 3.2 that ship with macOS. jq is only needed
for drill 17, a JDK (javac) for the Java drills, and Node.js for the JavaScript
drills. Anything missing is skipped with an install hint.
"""

import csv
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from collections import Counter
from pathlib import Path

try:
    import readline  # noqa: F401  (arrow keys and history while typing answers)
except ImportError:
    pass

SCRIPT_NAME = Path(__file__).name
HOME = Path(__file__).resolve().parent / "appsec_drills_workspace"
DATA = HOME / "data"
WORK = HOME / "work"
PROGRESS = HOME / "progress.json"
DATA_VERSION = "2"
TIMEOUT = 20

# ----------------------------------------------------------------------------
# Terminal output helpers
# ----------------------------------------------------------------------------

USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def bold(t):
    return _c(t, "1")


def dim(t):
    return _c(t, "2")


def green(t):
    return _c(t, "32")


def red(t):
    return _c(t, "31")


def yellow(t):
    return _c(t, "33")


def cyan(t):
    return _c(t, "36")


def magenta(t):
    return _c(t, "35")


def width():
    return max(60, min(100, shutil.get_terminal_size((90, 20)).columns))


def inline(s):
    """Color `code` spans and drop the backticks."""
    return re.sub(r"`([^`]+)`", lambda m: cyan(m.group(1)), s)


def wrap(text, indent=2):
    out = []
    pad = " " * indent
    for para in text.strip("\n").split("\n\n"):
        plines = para.split("\n")
        if any(l.startswith("  ") for l in plines):
            out.extend(pad + inline(l) for l in plines)
        else:
            joined = " ".join(l.strip() for l in plines)
            # keep `code spans` on one line by hiding their spaces from textwrap
            joined = re.sub(r"`[^`]+`", lambda m: m.group(0).replace(" ", "\x00"), joined)
            filled = textwrap.fill(joined, width=width() - 2, initial_indent=pad,
                                   subsequent_indent=pad, break_on_hyphens=False,
                                   break_long_words=False)
            out.append(inline(filled.replace("\x00", " ")))
        out.append("")
    return "\n".join(out).rstrip("\n")


def rule(char="="):
    return dim(char * (width() - 2))


def heading(text):
    return bold(magenta(text))


def lang_tag(lang):
    return {"bash": yellow("bash  "), "python": cyan("python"),
            "java": magenta("java  "), "javascript": green("js    ")}[lang]


# ----------------------------------------------------------------------------
# Practice data
# ----------------------------------------------------------------------------

BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
]
PROBER_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
SQLMAP_UA = "sqlmap/1.8.11#stable (https://sqlmap.org)"
NIKTO_UA = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:007512)"
API_UA = "python-requests/2.31.0"
CURL_UA = "curl/8.4.0"

BROWSE = [
    ("GET", "/", [200]),
    ("GET", "/products", [200]),
    ("GET", "/products/42", [200, 200, 404]),
    ("GET", "/cart", [200]),
    ("POST", "/login", [302, 302, 401]),
    ("GET", "/account", [200, 302]),
    ("GET", "/static/app.js", [200, 304]),
    ("GET", "/static/style.css", [200, 304]),
    ("GET", "/favicon.ico", [404]),
    ("GET", "/logout", [302]),
]
API = [
    ("GET", "/api/orders", [200]),
    ("GET", "/api/users", [200, 401]),
    ("POST", "/api/orders", [201]),
    ("GET", "/api/health", [200]),
]
CURL = [("GET", "/", [200]), ("GET", "/api/health", [200])]
SQLMAP = [
    ("GET", "/search?q=shoes", 200),
    ("GET", "/search?q=shoes%27", 500),
    ("GET", "/search?q=shoes%27%20OR%201%3D1--%20", 200),
    ("GET", "/search?q=shoes%27%20UNION%20SELECT%20NULL--%20", 500),
    ("GET", "/products?id=42%20AND%201%3D1", 200),
    ("GET", "/products?id=42%27%20AND%20SLEEP(5)--%20", 200),
]
NIKTO = [
    ("GET", "/admin/", 403),
    ("GET", "/wp-login.php", 404),
    ("GET", "/.git/config", 404),
    ("GET", "/phpmyadmin/", 404),
    ("GET", "/.env", 404),
    ("GET", "/server-status", 403),
    ("GET", "/backup.zip", 404),
    ("GET", "/config.php.bak", 404),
    ("GET", "/cgi-bin/test.cgi", 404),
    ("GET", "/.DS_Store", 404),
]
PROBES_50 = [
    ("GET", "/download?file=../../../../etc/passwd", 400),
    ("GET", "/.env", 404),
    ("GET", "/static/..%2F..%2F..%2Fetc%2Fpasswd", 404),
    ("GET", "/img?path=%2E%2E%2F%2E%2E%2Fwindows%2Fwin.ini", 400),
]
PROBE_15 = ("GET", "/files?name=..%2f..%2fetc%2fshadow", 403)

ACCESS_PLAN = [
    ("203.0.113.50", 42, "prober"),
    ("198.51.100.23", 31, "sqlmap"),
    ("10.0.0.15", 27, "browser"),
    ("192.0.2.77", 19, "nikto"),
    ("203.0.113.8", 14, "browser"),
    ("10.0.0.4", 11, "api"),
    ("198.51.100.140", 9, "browser"),
    ("192.0.2.15", 7, "curl_probe"),
    ("10.0.0.22", 5, "api"),
    ("198.51.100.7", 3, "browser"),
    ("203.0.113.99", 2, "curl"),
    ("192.0.2.201", 1, "browser"),
]


def _requests_for(profile, count, rng):
    reqs = []
    if profile in ("browser", "prober"):
        ua = PROBER_UA if profile == "prober" else rng.choice(BROWSER_UAS)
        normal = count - (len(PROBES_50) if profile == "prober" else 0)
        for _ in range(normal):
            m, p, st = rng.choice(BROWSE)
            reqs.append((m, p, rng.choice(st), ua))
        if profile == "prober":
            reqs.extend((m, p, st, ua) for m, p, st in PROBES_50)
    elif profile == "sqlmap":
        for i in range(count):
            m, p, st = SQLMAP[i % len(SQLMAP)]
            reqs.append((m, p, st, SQLMAP_UA))
    elif profile == "nikto":
        for i in range(count):
            m, p, st = NIKTO[i % len(NIKTO)]
            reqs.append((m, p, st, NIKTO_UA))
    elif profile == "api":
        for _ in range(count):
            m, p, st = rng.choice(API)
            reqs.append((m, p, rng.choice(st), API_UA))
    elif profile in ("curl", "curl_probe"):
        normal = count - (1 if profile == "curl_probe" else 0)
        for _ in range(normal):
            m, p, st = rng.choice(CURL)
            reqs.append((m, p, rng.choice(st), CURL_UA))
        if profile == "curl_probe":
            m, p, st = PROBE_15
            reqs.append((m, p, st, CURL_UA))
    return reqs


def _hms(t):
    return f"{t // 3600:02d}:{(t % 3600) // 60:02d}:{t % 60:02d}"


def build_access_log(rng):
    entries = []
    for ip, count, profile in ACCESS_PLAN:
        for m, p, st, ua in _requests_for(profile, count, rng):
            entries.append((ip, m, p, st, ua))
    rng.shuffle(entries)
    t = 7 * 3600 + 58 * 60 + 12
    out = []
    for ip, m, p, st, ua in entries:
        t += rng.randint(2, 30)
        size = "-" if st in (301, 302, 304) else str(rng.randint(180, 9800))
        out.append(f'{ip} - - [26/Nov/2026:{_hms(t)} -0800] "{m} {p} HTTP/1.1" {st} {size} "-" "{ua}"')
    return "\n".join(out) + "\n"


def build_auth_log(rng):
    ev = []
    pid = [2200]

    def port():
        return rng.randint(40000, 65000)

    def sshd(t, msg, new_pid=True):
        if new_pid:
            pid[0] += rng.randint(3, 40)
        ev.append((t, f"sshd[{pid[0]}]", msg))

    def cron(t):
        ev.append((t, f"CRON[{pid[0] + 7}]",
                   "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))

    def at(h, m, s):
        return h * 3600 + m * 60 + s

    cron(at(8, 0, 1))
    cron(at(9, 0, 1))
    cron(at(10, 0, 1))

    # alice fat fingers her password twice, then gets in
    t = at(8, 5, 10)
    sshd(t, f"Failed password for alice from 10.0.0.15 port {port()} ssh2")
    sshd(t + 8, f"Failed password for alice from 10.0.0.15 port {port()} ssh2")
    sshd(t + 15, f"Accepted password for alice from 10.0.0.15 port {port()} ssh2")
    sshd(t + 15, "pam_unix(sshd:session): session opened for user alice(uid=1001) by (uid=0)", False)

    # bob logs in normally
    t = at(8, 20, 44)
    bob_port = port()
    sshd(t, f"Accepted password for bob from 10.0.0.4 port {bob_port} ssh2")
    sshd(t, "pam_unix(sshd:session): session opened for user bob(uid=1002) by (uid=0)", False)
    sshd(at(8, 52, 3), f"Received disconnect from 10.0.0.4 port {bob_port}:11: disconnected by user", False)

    # attacker 1 brute forces, then gets in as deploy
    users = ["admin", "root", "test", "deploy", "ubuntu", "oracle"]
    invalid = {"test", "ubuntu", "oracle"}
    t = at(8, 40, 0)
    for i in range(24):
        u = users[i % len(users)]
        who = f"invalid user {u}" if u in invalid else u
        sshd(t, f"Failed password for {who} from 203.0.113.50 port {port()} ssh2")
        if i == 11:
            sshd(t + 1, f"error: maximum authentication attempts exceeded for root from 203.0.113.50 port {port()} ssh2 [preauth]", False)
        t += rng.randint(2, 5)
    sshd(t + 30, f"Accepted password for deploy from 203.0.113.50 port {port()} ssh2")
    sshd(t + 30, "pam_unix(sshd:session): session opened for user deploy(uid=1005) by (uid=0)", False)

    # attacker 2 brute forces and gives up
    t = at(9, 10, 0)
    for i in range(15):
        u = "root" if i % 2 == 0 else "admin"
        sshd(t, f"Failed password for {u} from 198.51.100.99 port {port()} ssh2")
        t += rng.randint(2, 4)
    sshd(t + 2, f"Connection closed by authenticating user root 198.51.100.99 port {port()} [preauth]", False)

    # attacker 3 brute forces admin and gets in
    t = at(9, 30, 0)
    for _ in range(9):
        sshd(t, f"Failed password for admin from 192.0.2.200 port {port()} ssh2")
        t += rng.randint(5, 9)
    sshd(t + 40, f"Accepted password for admin from 192.0.2.200 port {port()} ssh2")
    sshd(t + 40, "pam_unix(sshd:session): session opened for user admin(uid=1000) by (uid=0)", False)

    # a few half hearted tries
    t = at(10, 2, 0)
    for _ in range(4):
        sshd(t, f"Failed password for invalid user oracle from 198.51.100.7 port {port()} ssh2")
        t += rng.randint(3, 8)

    # key based logins have extra words at the end of the line
    t = at(10, 15, 30)
    sshd(t, f"Failed publickey for git from 10.0.0.22 port {port()} ssh2: ED25519 SHA256:q8demoFingerprintNotReal0001")
    sshd(t + 4, f"Accepted publickey for bob from 10.0.0.22 port {port()} ssh2: ED25519 SHA256:q8demoFingerprintNotReal0001")
    sshd(t + 4, "pam_unix(sshd:session): session opened for user bob(uid=1002) by (uid=0)", False)

    # carol logs in from home, outside the VPN
    t = at(10, 40, 12)
    sshd(t, f"Accepted password for carol from 198.51.100.140 port {port()} ssh2")
    sshd(t, "pam_unix(sshd:session): session opened for user carol(uid=1003) by (uid=0)", False)

    # attacker 3 comes back later with a second account it planted
    t = at(11, 5, 41)
    sshd(t, f"Accepted password for backup from 192.0.2.200 port {port()} ssh2")
    sshd(t, "pam_unix(sshd:session): session opened for user backup(uid=1006) by (uid=0)", False)

    ev.sort(key=lambda e: e[0])
    return "\n".join(f"Nov 26 {_hms(t)} web01 {proc}: {msg}" for t, proc, msg in ev) + "\n"


def build_logs(rng):
    info = ["request served in {n}ms", "cache hit for /products", "user session refreshed",
            "health check ok", "worker {n} started"]
    warn = ["slow upstream response ({n}ms)", "retrying connection to db (attempt {n})"]
    error = ["upstream timeout talking to payments", "unhandled exception in /api/orders",
             "db connection refused", "certificate verify failed for internal CA"]

    def make(total, errors):
        kinds = ["ERROR"] * errors + ["WARN"] * 3 + ["INFO"] * (total - errors - 3)
        rng.shuffle(kinds)
        t = 8 * 3600
        out = []
        for k in kinds:
            t += rng.randint(5, 400)
            pool = {"INFO": info, "WARN": warn, "ERROR": error}[k]
            msg = rng.choice(pool).format(n=rng.randint(2, 2500))
            out.append(f"2026-11-26 {_hms(t)} {k} {msg}")
        return "\n".join(out) + "\n"

    return {
        "logs/db.log": make(12, 0),
        "logs/web1.log": make(20, 4),
        "logs/web2.log": make(25, 7),
        "logs/notes.txt": "ERROR budget review moved to Friday\nERROR rates looked fine last week\nERROR dashboard needs a new owner\n",
    }


DUMP_TXT = """\
INCIDENT 2026-1126-A   (triage notes, @soc-team please review)

08:42  Alert from IDS: brute force against sshd, source 203.0.113.50.
08:44  Successful login as deploy right after. Paged on call (alice@corp.example).
08:51  ALICE@Corp.Example confirmed she did not create that session.
09:05  Found a phishing email in bob's inbox from payroll-update@corp-hr.example
       with subject "Action required: update direct deposit". Link pointed to
       hxxp://corp-hr.example/login (defanged).
09:07  Bob forwarded it to <it-help@corp.example> before clicking, nice.
09:20  Vendor contact for the WAF: j.doe@partner.example.org, reply to was
       noreply@notifications.example.net.
09:31  Bob also set up a filter address: bob.smith+alerts@corp.example.
09:40  Hash of the attachment: 44d88612fea8a8f36de82e1278abb02f
10:02  Reminder: the shared mailbox is just "security@" on the internal
       domain, do not post the full address in public channels.
10:15  Social handle of the reporter: @r3d_t34m_lead.
"""
EMAIL_TRUTH = [
    "alice@corp.example",
    "bob.smith+alerts@corp.example",
    "it-help@corp.example",
    "j.doe@partner.example.org",
    "noreply@notifications.example.net",
    "payroll-update@corp-hr.example",
]

REPO_FILES = {
    "repo/app.py": """\
import os
from flask import Flask

app = Flask(__name__)

# TODO: move to env vars before release
AWS_ACCESS_KEY_ID = "AKIAJ7Q2EXAMPLEKEY01"
AWS_REGION = "us-west-2"


@app.route("/health")
def health():
    return {"ok": True}
""",
    "repo/config/settings.py": """\
DEBUG = False
DATABASE_HOST = "db.internal"
DATABASE_USER = "app"
DATABASE_PASSWORD = "Summer2026!"
SECRET_KEY_PATH = "/etc/app/secret"
""",
    "repo/config/logging.yaml": """\
version: 1
handlers:
  console:
    class: logging.StreamHandler
    level: INFO
""",
    "repo/deploy/.env": """\
APP_ENV=production
AWS_ACCESS_KEY_ID=AKIAQX4ZEXAMPLEKEY02
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
SMTP_PASSWORD=hunter2
""",
    "repo/deploy/id_rsa": """\
-----BEGIN RSA PRIVATE KEY-----
this0is0not0a0real0key0this0is0not0a0real0key0this0is0not0a0real0key00
practice0data0only0practice0data0only0practice0data0only0practice0data0
-----END RSA PRIVATE KEY-----
""",
    "repo/docker-compose.yml": """\
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: devpass123
      POSTGRES_DB: shop
""",
    "repo/tests/test_login.py": """\
def test_login_rejects_bad_password(client):
    resp = client.post("/login", data={"user": "alice", "password": "wrong"})
    assert resp.status_code == 401
""",
    "repo/README.md": """\
# shop-api

Internal API for the storefront.

## Setup
Copy .env.example to .env and fill in your own values.
AWS keys start with AKIA, and must never be committed.
Ask the platform team for the staging password over Slack.
""",
}

TARGETS_CSV = """\
# host,port
app.example.com,443
api.example.com,8080

legacy.example.com,80
# decommissioned
# old.example.com,80
admin.example.com,443
metrics.example.com,9090
"""

USERS_CSV = """\
username,display_name,email,role,mfa_enabled
alice,Alice Park,alice@corp.example,admin,true
bob,Bob Smith,bob.smith@corp.example,developer,false
carol,Carol Diaz,carol@corp.example,admin,false
dave,"Nguyen, Dave",dave@corp.example,admin,FALSE
erin,Erin Walsh,erin@corp.example,Admin,True
frank,Frank Ito,frank@corp.example,viewer,false
grace,"Lee, Grace",grace@corp.example,developer,true
svc_backup,Backup Service,backup@corp.example,ADMIN,false
heidi,Heidi Ruiz,heidi@corp.example,admin,TRUE
"""

VPN_ALLOWLIST = """\
10.0.0.15
10.0.0.4
172.16.5.9
10.0.0.22
10.0.0.31
10.0.0.4
"""

SCAN = {
    "scanner": "practice-scanner 2.14",
    "target": "shop.example.com",
    "generated": "2026-11-26T07:00:00Z",
    "findings": [
        {"id": "F-104", "title": "Stored XSS in product reviews", "severity": "high", "cwe": 79, "host": "app.example.com", "cvss": 8.2},
        {"id": "F-101", "title": "SQL injection in /search q parameter", "severity": "critical", "cwe": 89, "host": "app.example.com", "cvss": 9.8},
        {"id": "F-110", "title": "Missing CSRF token on /account/email", "severity": "medium", "cwe": 352, "host": "app.example.com", "cvss": 6.5},
        {"id": "F-115", "title": "Missing Content-Security-Policy header", "severity": "low", "cwe": 693, "host": "app.example.com", "cvss": 3.1},
        {"id": "F-105", "title": "IDOR on /api/orders/{id}", "severity": "high", "cwe": 639, "host": "api.example.com", "cvss": 8.1},
        {"id": "F-111", "title": "Session cookie without Secure flag", "severity": "medium", "cwe": 614, "host": "app.example.com", "cvss": 5.3},
        {"id": "F-102", "title": "Remote code execution via unsafe YAML load in /import", "severity": "critical", "cwe": 502, "host": "api.example.com", "cvss": 9.8},
        {"id": "F-116", "title": "Server version disclosed in headers", "severity": "low", "cwe": 200, "host": "api.example.com", "cvss": 2.6},
        {"id": "F-112", "title": "Verbose stack traces in error pages", "severity": "medium", "cwe": 209, "host": "api.example.com", "cvss": 5.3},
        {"id": "F-106", "title": "Path traversal in /download", "severity": "high", "cwe": 22, "host": "app.example.com", "cvss": 7.5},
        {"id": "F-113", "title": "Open redirect via next parameter on /login", "severity": "medium", "cwe": 601, "host": "app.example.com", "cvss": 6.1},
        {"id": "F-103", "title": "Authentication bypass on /admin via X-Original-URL header", "severity": "critical", "cwe": 287, "host": "app.example.com", "cvss": 9.1},
        {"id": "F-107", "title": "Server side request forgery in webhook tester", "severity": "high", "cwe": 918, "host": "api.example.com", "cvss": 8.6},
        {"id": "F-117", "title": "Autocomplete enabled on password field", "severity": "low", "cwe": 525, "host": "app.example.com", "cvss": 2.1},
        {"id": "F-114", "title": "Weak password policy", "severity": "medium", "cwe": 521, "host": "app.example.com", "cvss": 5.0},
    ],
}

REQUIREMENTS_TXT = """\
# runtime
flask==2.2.2
requests==2.31.0
Jinja2==3.1.2
urllib3==1.26.5
PyYAML==6.0.1
Django==4.2.7
cryptography==42.0.5
idna==3.7

# dev
pytest==7.4.0
"""

ADVISORIES = {
    "source": "practice feed (advisory IDs are made up for this drill)",
    "advisories": [
        {"id": "DEMO-2026-0001", "package": "flask", "fixed_in": "2.2.5", "summary": "Session cookie may be cached by proxies"},
        {"id": "DEMO-2026-0002", "package": "requests", "fixed_in": "2.32.0", "summary": "verify=False persists across a session"},
        {"id": "DEMO-2026-0003", "package": "jinja2", "fixed_in": "3.1.3", "summary": "XSS via the xmlattr filter"},
        {"id": "DEMO-2026-0004", "package": "urllib3", "fixed_in": "1.26.18", "summary": "Request body not stripped on redirect"},
        {"id": "DEMO-2026-0005", "package": "pyyaml", "fixed_in": "5.4", "summary": "Code execution in full_load"},
        {"id": "DEMO-2026-0006", "package": "django", "fixed_in": "4.2.10", "summary": "Denial of service in intcomma filter"},
        {"id": "DEMO-2026-0007", "package": "cryptography", "fixed_in": "42.0.4", "summary": "NULL dereference in PKCS12 parsing"},
        {"id": "DEMO-2026-0008", "package": "idna", "fixed_in": "3.7", "summary": "Denial of service via crafted input"},
        {"id": "DEMO-2026-0009", "package": "numpy", "fixed_in": "1.22.0", "summary": "Buffer overflow in sort"},
    ],
}


def build_data():
    if DATA.exists():
        shutil.rmtree(DATA)
    DATA.mkdir(parents=True)
    rng = random.Random(1126)

    def put(rel, text):
        p = DATA / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    put("access.log", build_access_log(rng))
    put("auth.log", build_auth_log(rng))
    for rel, text in build_logs(rng).items():
        put(rel, text)
    put("dump.txt", DUMP_TXT)
    for rel, text in REPO_FILES.items():
        put(rel, text)
    put("targets.csv", TARGETS_CSV)
    put("users.csv", USERS_CSV)
    put("vpn_allowlist.txt", VPN_ALLOWLIST)
    put("scan.json", json.dumps(SCAN, indent=2) + "\n")
    put("requirements.txt", REQUIREMENTS_TXT)
    put("advisories.json", json.dumps(ADVISORIES, indent=2) + "\n")
    put(".version", DATA_VERSION + "\n")


def ensure_ready():
    WORK.mkdir(parents=True, exist_ok=True)
    marker = DATA / ".version"
    if not marker.exists() or marker.read_text().strip() != DATA_VERSION:
        build_data()


# ----------------------------------------------------------------------------
# Answer keys (computed straight from the data files)
# ----------------------------------------------------------------------------

def _lines(name):
    return (DATA / name).read_text().splitlines()


def _access():
    return [l.split() for l in _lines("access.log")]


def _top(counter, n):
    items = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
    return [f"{v} {k}" for k, v in items]


FAIL_RE = re.compile(r"Failed password for (?:invalid user )?\S+ from (\S+) port")
OK_RE = re.compile(r"Accepted \S+ for (\S+) from (\S+) port")


def _failed_ips():
    return [m.group(1) for m in (FAIL_RE.search(l) for l in _lines("auth.log")) if m]


def _accepted():
    return [m.groups() for m in (OK_RE.search(l) for l in _lines("auth.log")) if m]


def _repo_files():
    out = []
    for dirpath, _dirs, files in os.walk(DATA / "repo"):
        for name in files:
            full = Path(dirpath) / name
            out.append((os.path.relpath(full, DATA), full.read_text()))
    return out


def ans_request_count():
    return [str(len(_lines("access.log")))]


def ans_failed_count():
    return [str(sum("Failed password" in l for l in _lines("auth.log")))]


def ans_unique_ips():
    return sorted({p[0] for p in _access()})


def ans_status_counts():
    c = Counter(p[8] for p in _access())
    return [f"{k} {c[k]}" for k in sorted(c)]


def ans_top_ips():
    return _top(Counter(p[0] for p in _access()), 5)


def ans_scanner_ips():
    return sorted({l.split()[0] for l in _lines("access.log") if re.search("sqlmap|nikto", l, re.I)})


def ans_top_attackers(n=3):
    return _top(Counter(_failed_ips()), n)


def ans_emails():
    return sorted(EMAIL_TRUTH)


def ans_probes():
    out = []
    for p in _access():
        path = p[6]
        low = path.lower()
        if "../" in low or "..%2f" in low or "%2e%2e" in low or path == "/.env":
            out.append(f"{p[0]} {path}")
    return out


def ans_aws_keys():
    out = []
    for rel, text in _repo_files():
        for i, line in enumerate(text.splitlines(), 1):
            for m in re.finditer(r"AKIA[0-9A-Z]{16}", line):
                out.append(f"{rel}:{i}:{m.group(0)}")
    return sorted(out)


def ans_targets():
    out = []
    for line in _lines("targets.csv"):
        if not line.strip() or line.startswith("#"):
            continue
        host, port = line.split(",")
        out.append(f"WARN {host} plaintext port {port}" if port in ("80", "8080") else f"OK {host}")
    return out


def ans_error_report():
    out, total = [], 0
    for f in sorted((DATA / "logs").glob("*.log")):
        n = sum("ERROR" in l for l in f.read_text().splitlines())
        total += n
        out.append(f"{f.name} {n}")
    out.append(f"total {total}")
    return out


def ans_admins_no_mfa():
    with open(DATA / "users.csv", newline="") as f:
        rows = list(csv.DictReader(f))
    return sorted(r["username"] for r in rows
                  if r["role"].strip().lower() == "admin" and r["mfa_enabled"].strip().lower() != "true")


def ans_outside_vpn():
    accepted = {ip for _user, ip in _accepted()}
    allow = {l.strip() for l in _lines("vpn_allowlist.txt") if l.strip()}
    return sorted(accepted - allow)


def _findings():
    return json.loads((DATA / "scan.json").read_text())["findings"]


def ans_critical_titles():
    return [f["title"] for f in _findings() if f["severity"] == "critical"]


def ans_severity():
    c = Counter(f["severity"] for f in _findings())
    out = [f"{s} {c[s]}" for s in ["critical", "high", "medium", "low", "info"]]
    hosts = sorted({f["host"] for f in _findings() if f["severity"] == "critical"})
    out.append("critical hosts: " + ", ".join(hosts))
    return out


def ans_subprocess():
    return [f"failed logins: {ans_failed_count()[0]}"]


SECRET_RULES = {
    "AWS_KEY": re.compile(r"AKIA[0-9A-Z]{16}"),
    "PRIVATE_KEY": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "PASSWORD": re.compile(r"password\s*[=:]\s*\S+", re.IGNORECASE),
}


def ans_secrets():
    out = []
    for rel, text in _repo_files():
        for i, line in enumerate(text.splitlines(), 1):
            for name, pat in SECRET_RULES.items():
                if pat.search(line):
                    out.append(f"{rel}:{i}:{name}")
    return sorted(out)


def _vt(v):
    return tuple(int(x) for x in v.split("."))


def ans_deps():
    adv = json.loads((DATA / "advisories.json").read_text())["advisories"]
    fixed = {a["package"].lower(): a["fixed_in"] for a in adv}
    out = []
    for line in _lines("requirements.txt"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, ver = line.split("==")
        fix = fixed.get(name.lower())
        if fix and _vt(ver) < _vt(fix):
            out.append(f"VULNERABLE {name} {ver} (fixed in {fix})")
    return out


def ans_final(threshold=5):
    fails = Counter(_failed_ips())
    first_user = {}
    for user, ip in _accepted():
        first_user.setdefault(ip, user)
    return [f"ALERT {ip} had {fails[ip]} failed logins then logged in as {first_user[ip]}"
            for ip in sorted(first_user) if fails[ip] >= threshold]


# ----------------------------------------------------------------------------
# Blanks: answers are marked «like this» inside each solution
# ----------------------------------------------------------------------------

MARK = re.compile("«(.*?)»")


def strip_marks(src):
    return MARK.sub(lambda m: m.group(1), src)


def fill(template, answers):
    it = iter(answers)
    return MARK.sub(lambda m: next(it), template)


def B(q, why, hint=None, alts=(), strict=False, wrong=None):
    """One blank: the question, why the answer is right, a hint, other
    accepted answers, whether only listed answers count (strict), and
    feedback for common wrong answers."""
    return dict(q=q, why=why, hint=hint, alts=list(alts), strict=strict, wrong=wrong or {})


# ----------------------------------------------------------------------------
# The scripting drills
# ----------------------------------------------------------------------------

SH = "#!/usr/bin/env bash\n"

LEVELS = {
    1: "Warmups",
    2: "Fields and counting",
    3: "Regex and pattern hunting",
    4: "Loops and control flow",
    5: "Sets, CSV and JSON",
    6: "Real scripts",
    7: "Secure code review (Python and Bash)",
    8: "Secure code review (Java)",
    9: "Secure code review (JavaScript, Node)",
    10: "More code review: mass assignment, randomness, JWT, argon2",
}

DRILLS = [
    dict(
        id=1, slug="count_requests", lang="bash", level=1, title="Count the requests",
        files=["access.log"],
        toolkit=[
            (r"wc -l other.log", "Prints the line count AND the filename, like `58 other.log`."),
            (r"wc -l < other.log", "Prints only the number. The < feeds the file in on stdin, so wc has no filename to show."),
            (r'n=$(wc -l < other.log)', 'Captures the output into a variable as a string. `echo "$n"` prints it. No spaces around = in bash assignments.'),
        ],
        task="access.log is a web server log with one request per line. Print the total number of requests.",
        shape="<number>",
        hint="Redirect the file into wc with < so only the number prints.",
        solution=SH + "wc «-l» «<» access.log\n",
        blanks=[
            B("Which wc flag counts lines?",
              "`wc -l` counts newline characters, which is one per line. On its own, wc prints lines, words and bytes all together.",
              hint="l for lines."),
            B("What symbol feeds access.log in on stdin, so wc prints only the number?",
              "With `wc -l access.log`, wc opens the file itself and prints the name next to the count. With `wc -l < access.log`, the shell opens the file and wc just reads stdin, so there is no name to print. You get a bare number, ready to capture with `n=$(wc -l < access.log)`.",
              hint="The redirect symbol that points INTO the command."),
        ],
        note="macOS pads the number with spaces. The checker ignores spacing, and so should you when reading output.",
        expect=ans_request_count,
    ),
    dict(
        id=2, slug="count_failed_passwords", lang="bash", level=1, title="Count failed SSH passwords",
        files=["auth.log"],
        toolkit=[
            (r'grep "some text" file', "Prints every line containing the text. Case sensitive. Exit code is 0 if anything matched, 1 if nothing did."),
            (r'grep -c "some text" file', "Prints how many lines matched instead of the lines themselves."),
            (r"grep -i / grep -v", "-i ignores case. -v inverts, printing lines that do NOT match."),
            (r'grep "a b" file', "Quote patterns that contain spaces, or the shell splits them into two arguments."),
        ],
        task="auth.log is an SSH server log. Print how many failed password attempts it records. Careful: not every line with the word Failed is a password failure.",
        shape="<number>",
        hint='Match the whole phrase "Failed password", in quotes.',
        solution=SH + 'grep «-c» «"Failed password"» auth.log\n',
        blanks=[
            B("Which grep flag prints a count of matching lines instead of the lines?",
              "`grep -c` prints one number: how many lines matched. It counts lines, not matches, so a line with two hits still counts once.",
              hint="c for count."),
            B("What pattern matches only password failures? Include the quotes.",
              "The log also has a `Failed publickey` line, so `Failed` alone would overcount. The quotes keep the two words together as one argument. Without them, grep would search for Failed inside a file named password.",
              hint="Two words, so it needs quotes. Look for the exact phrase in the log.",
              alts=["'Failed password'"],
              wrong={'"Failed"': "Failed alone also matches the Failed publickey line, so the count comes out one too high.",
                     "Failed password": "Without quotes the shell splits it into two arguments, and grep looks for a file called password."}),
        ],
        note="There is a Failed publickey line too. Precise patterns matter in detection work, because a sloppy match inflates every number downstream.",
        expect=ans_failed_count,
    ),
    dict(
        id=3, slug="count_failed_python", lang="python", level=1, title="Same count, in Python",
        files=["auth.log"],
        toolkit=[
            (r'with open("auth.log") as f:', "Opens the file and closes it automatically when the block ends. `f` is a file object you can loop over."),
            (r"for line in f:", "Each `line` is a str, with its trailing newline still attached."),
            (r'"Failed password" in line', "Returns a bool. Substring checks need no regex."),
            (r"count = 0  /  count += 1", "Create the int first, then increment it. Python has no count++."),
            (r'count = sum(1 for line in f if "x" in line)', "One line version. The generator yields 1 per matching line and sum returns an int."),
        ],
        task="Print the number of failed password attempts in auth.log, this time in Python.",
        shape="<number>",
        hint="Start count at 0, loop over the lines, add 1 when the phrase is in the line, print at the end.",
        solution="""\
count = 0
with «open»("auth.log") as f:
    for line in «f»:
        if "Failed password" «in» line:
            count «+= 1»
print(count)
""",
        blanks=[
            B("Which built in function opens a file?",
              "`open(path)` returns a file object. Using it in a `with` block closes the file for you when the block ends, even if an error happens inside."),
            B("What do you loop over to get one line at a time?",
              "Looping over the file object `f` yields one str per line, with the newline still on the end. It reads lazily, so a 10 GB log does not need 10 GB of memory. `f.readlines()` also works but loads everything at once.",
              hint="The name the with statement gave the file object."),
            B("Which keyword checks whether one string appears inside another?",
              "`a in b` returns a bool and does a plain substring search. No regex needed when you are matching fixed text."),
            B("How do you add 1 to count? (Python has no ++)",
              "`count += 1` rebinds count to a new int. Python ints are immutable, so this is shorthand for `count = count + 1`.",
              alts=["= count + 1"],
              wrong={"++": "Python has no ++ operator. Use the augmented assignment that adds 1."}),
        ],
        note="Looping over the file object reads one line at a time, so memory stays flat even on a 10 GB log. f.read() would load it all.",
        expect=ans_failed_count,
    ),
    dict(
        id=4, slug="unique_ips", lang="bash", level=2, title="Unique client IPs",
        files=["access.log"],
        toolkit=[
            (r"awk '{print $1}' file", "Prints the first whitespace separated field of every line. `$NF` is the last field and `$(NF-1)` the one before it."),
            (r"sort  /  sort -u", "sort orders lines. sort -u sorts and drops duplicates in one step."),
            (r"uniq", "Only removes duplicates that sit next to each other, which is why it always comes after sort."),
            (r"cmd1 | cmd2", "The pipe feeds cmd1's output into cmd2's input."),
            (r"field map for this log", "Field 1 is the client IP, 7 is the path, 9 is the status code."),
        ],
        task="Print every distinct client IP in access.log, one per line, sorted.",
        shape="<ip>\n<ip>\n...",
        hint="Pull out field 1, then sort with duplicates removed.",
        solution=SH + "awk '{print «$1»}' access.log | «sort -u»\n",
        blanks=[
            B("Which awk field holds the client IP?",
              "awk splits each line on whitespace and numbers the pieces `$1`, `$2` and so on. `$0` is the whole line, so `$1` is the first field: the IP.",
              hint="It is the very first thing on each line. Fields start at $1."),
            B("What command sorts the IPs and drops duplicates in one step?",
              "`sort -u` sorts and removes duplicate lines together. `sort | uniq` does the same in two steps. `uniq` alone would not work here, because it only removes duplicates that sit next to each other.",
              alts=["sort | uniq"],
              wrong={"uniq": "uniq only collapses duplicates that are next to each other, and these IPs are scattered. Sort first."}),
        ],
        expect=ans_unique_ips,
    ),
    dict(
        id=5, slug="status_breakdown", lang="python", level=2, title="Status code breakdown",
        files=["access.log"],
        toolkit=[
            (r"parts = line.split()", "Returns a list[str], splitting on any run of whitespace. The original line is unchanged, so assign the result."),
            (r"parts[8]", "The 9th field (lists are zero indexed). In this log that is the status code."),
            (r"counts = {}", "An empty dict."),
            (r"counts.get(key, 0)", "Returns the stored value, or 0 if the key is missing. Never raises KeyError."),
            (r"counts[key] = counts.get(key, 0) + 1", "The classic counting line."),
            (r"for key in sorted(counts):", "sorted() on a dict returns a new list of its keys in order."),
            (r'print(f"{a} {b}")', "f-strings drop values straight into text."),
        ],
        task="For access.log, print each HTTP status code and how many requests got it, sorted by status code, lowest first.",
        shape="<code> <count>",
        hint="Split each line, take index 8, count with a dict, then loop over sorted keys.",
        solution="""\
counts = {}
with open("access.log") as f:
    for line in f:
        parts = line.«split()»
        status = parts[«8»]
        counts[status] = counts.«get(status, 0)» + 1
for code in «sorted(counts)»:
    print(f"{code} {counts[code]}")
""",
        blanks=[
            B("Which str method breaks the line into a list on whitespace?",
              "`line.split()` with no argument splits on any run of whitespace and returns a new list[str]. Strings never change in place, so you assign the result to parts."),
            B("Which index holds the status code? (counting from 0)",
              "`parts[8]` is the 9th item because lists start at 0. Count it out: IP, -, -, [date, zone], \"GET, path, HTTP/1.1\", then the status.",
              hint="awk calls it field 9. Python counts from 0.",
              wrong={"9": "That is awk's numbering, which starts at 1. Python lists start at 0."}),
            B("Which dict method returns the current count, or 0 if the code has not been seen yet?",
              "`counts.get(status, 0)` returns the stored int, or 0 when the key is missing, so the first sighting does not raise KeyError. `counts[status]` on a missing key would crash.",
              hint="It takes the key and a default value."),
            B("What do you loop over to get the codes lowest first?",
              "`sorted(counts)` returns a new list of the dict's keys in order. The keys are strings, but every status code is 3 digits, so text order and number order agree here.",
              alts=["sorted(counts.keys())"],
              wrong={"counts": "That loops in insertion order, which is whatever order the log happened to be in. Sort the keys."}),
        ],
        note="Status spikes are a signal. A burst of 401s suggests password spraying; a burst of 500s from one client usually means someone is fuzzing inputs.",
        expect=ans_status_counts,
    ),
    dict(
        id=6, slug="top_ips", lang="bash", level=2, title="Top 5 noisiest IPs",
        files=["access.log"],
        toolkit=[
            (r"uniq -c", "Prefixes each line with how many times it appeared in a row. Needs sorted input."),
            (r"sort -nr", "-n sorts as numbers (without it 9 lands after 42), -r reverses so the biggest is first."),
            (r"head -n 5", "Keeps the first 5 lines."),
            (r"<extract> | sort | uniq -c | sort -nr | head -n N", "The ranking pipeline. Extract the field, group identical lines, count them, rank, trim. Learn this one cold."),
        ],
        task="Print the 5 IPs that made the most requests in access.log, busiest first.",
        shape="<count> <ip>",
        hint="Field 1, then the ranking pipeline from the toolkit.",
        solution=SH + "awk '{print $1}' access.log | «sort» | «uniq -c» | «sort -nr» | head -n 5\n",
        blanks=[
            B("uniq only collapses neighbors. What has to happen first?",
              "`sort` puts identical IPs next to each other, so the next step can count each group. Without it, `uniq -c` would count runs, and the same IP would show up many times with small counts."),
            B("What command collapses each group and prefixes it with its count?",
              "`uniq -c` prints each distinct line once, with how many times it appeared in a row, like `42 203.0.113.50`."),
            B("What sort command ranks those counts as numbers, biggest first?",
              "`-n` compares as numbers and `-r` reverses, so the biggest count is on top and head keeps the right five. Fun fact: uniq -c pads its counts with spaces, so a plain text `sort -r` often works by accident. Use -n anyway; it says what you mean, and it keeps working on counts that are not padded, where text order puts 9 after 42.",
              alts=["sort -rn", "sort -n -r", "sort -r -n"],
              wrong={"sort -n": "Close. That ranks smallest first, so head would keep the five quietest IPs. Reverse it."}),
        ],
        note="This is the most reused idiom in log triage. Narrate it while you type in an interview: extract, sort, count, rank, trim.",
        expect=ans_top_ips,
    ),
    dict(
        id=7, slug="top_ips_counter", lang="python", level=2, title="Top 5 with Counter",
        files=["access.log"],
        toolkit=[
            (r"from collections import Counter", "Counter is a dict subclass built for counting."),
            (r"c = Counter(iterable)", "Returns a Counter mapping each item to how many times it appeared."),
            (r"Counter(line.split()[0] for line in f)", "Feed it a generator so you never build a big list."),
            (r"c.most_common(5)", "Returns list[tuple[item, int]], biggest count first."),
            (r"for ip, n in c.most_common(5):", "Unpack each tuple straight into two names."),
            (r"c[key]", "A missing key returns 0 instead of raising."),
        ],
        task="Same as drill 6, in Python: the 5 busiest IPs in access.log, busiest first.",
        shape="<count> <ip>",
        hint="Build the Counter inside the with block, loop over most_common(5) after it.",
        solution="""\
from collections import «Counter»

with open("access.log") as f:
    c = Counter(line.split()«[0]» for line in f)
for ip, n in c.«most_common(5)»:
    print(f"{n} {ip}")
""",
        blanks=[
            B("What class from collections counts things for you?",
              "`Counter` is a dict subclass. Give it any iterable and it returns a mapping of each item to how many times it appeared."),
            B("How do you take the first field from the split list?",
              "`line.split()[0]` grabs index 0, the IP. Wrapping it in `Counter(... for line in f)` feeds Counter a generator, so no big list is built in memory.",
              hint="Square brackets with the index of the first item."),
            B("Which Counter method returns the 5 biggest counts?",
              "`c.most_common(5)` returns a list[tuple[str, int]] sorted biggest first, like `[('203.0.113.50', 42), ...]`. The for loop unpacks each tuple into ip and n.",
              hint="Its name describes exactly what you want: the most common ones. Pass it 5."),
        ],
        note="Counter is the Python twin of sort | uniq -c | sort -nr.",
        expect=ans_top_ips,
    ),
    dict(
        id=8, slug="scanner_ips", lang="bash", level=3, title="Who ran a scanner?",
        files=["access.log"],
        toolkit=[
            (r"grep -E 'cat|dog' file", "-E turns on extended regex, where | means OR."),
            (r"grep -iE '...'", "Flags combine. -i makes the match case insensitive."),
            (r"'single quotes'", "Stop the shell from touching special characters like | $ and *. Use them around every regex."),
        ],
        task="Some clients used automated attack tools, and their user agent mentions sqlmap or Nikto (any letter case). Print the distinct IPs of those clients, sorted.",
        shape="<ip>\n...",
        hint="Filter lines with one case insensitive grep, then reuse your answer from drill 4.",
        solution=SH + "grep «-iE» '«sqlmap|nikto»' access.log | awk '{print $1}' | sort -u\n",
        blanks=[
            B("Which two grep flags give you case insensitive extended regex? (combine them)",
              "`-E` turns on extended regex, where `|` means OR without a backslash. `-i` ignores case, which matters because the Nikto user agent is capitalized.",
              alts=["-Ei", "-i -E", "-E -i"],
              wrong={"-E": "Close, but Nikto is capitalized in the log, so a case sensitive match on nikto misses it. Add the ignore case flag."}),
            B("What regex matches either tool name?",
              "`sqlmap|nikto` matches lines containing either word. The single quotes around it stop the shell from treating `|` as a pipe.",
              hint="Two words joined by the OR symbol.",
              alts=["nikto|sqlmap"]),
        ],
        note="User agents are attacker controlled, so they are a weak signal on their own. Real tools can pretend to be a browser, which is why you also look at behavior: request rate, paths and status codes.",
        expect=ans_scanner_ips,
    ),
    dict(
        id=9, slug="top_attackers", lang="bash", level=3, title="Top SSH attackers",
        files=["auth.log"],
        toolkit=[
            (r"Failed password for root from <ip> port <p> ssh2", "Shape one of a failed line."),
            (r"Failed password for invalid user admin from <ip> port <p> ssh2", "Shape two. Two extra words, so the IP is at a different field number than in shape one."),
            (r"awk '{print $(NF-3)}'", "Count from the end instead. In both shapes the IP is 4th from last."),
            (r"grep -oE 'from [0-9.]+'", "Or anchor on the word before it. -o prints only the matched part, giving `from 1.2.3.4`. Then `awk '{print $2}'`."),
        ],
        task="Print the 3 IPs with the most failed password attempts in auth.log, most first.",
        shape="<count> <ip>",
        hint="grep the failed lines, pull the IP with either toolkit trick, then the ranking pipeline.",
        solution=SH + "grep \"Failed password\" auth.log | awk '{print «$(NF-3)»}' | «sort | uniq -c | sort -nr» | head -n 3\n",
        blanks=[
            B("Failed lines come in two shapes with different word counts. Which awk expression grabs the IP by counting from the end?",
              "`$NF` is the last field and `$(NF-3)` is three before it. Both line shapes end with `<ip> port <port> ssh2`, so counting from the end lands on the IP every time. A fixed number like `$11` is only right for one of the shapes.",
              hint="NF is the number of fields. The IP is 4th from last: <ip> port <port> ssh2."),
            B("Fill in the ranking pipeline from drill 6 (three commands joined by pipes).",
              "Same idiom as drill 6: group identical IPs, count each group, rank by count. Once this is muscle memory, every 'top N' question is just a different extract step in front of it.",
              hint="Group, count, rank.",
              alts=["sort | uniq -c | sort -rn", "sort|uniq -c|sort -nr"]),
        ],
        note="Counting from the end with $NF is the trick for any log whose middle varies but whose tail is fixed.",
        expect=lambda: ans_top_attackers(3),
    ),
    dict(
        id=10, slug="harvest_emails", lang="python", level=3, title="Harvest emails from incident notes",
        files=["dump.txt"],
        toolkit=[
            (r"import re", "Python's regex module."),
            (r"text = f.read()", "Returns the whole file as one str."),
            (r"re.findall(pattern, text)", "Returns list[str] of every match. If the pattern has one capture group, you get the group's text instead of the whole match."),
            (r'r"..."', "Raw strings keep backslashes literal. Always use them for regex."),
            (r'r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"', "A practical email pattern: a local part, @, a domain, a dot, at least two letters."),
            (r"{e.lower() for e in matches}", "A set comprehension. Returns set[str], duplicates gone."),
            (r"sorted(s)", "Sets have no order, so sort before printing. Returns a new list."),
        ],
        task="dump.txt is messy incident notes. Print every distinct email address in it, lowercased, sorted, one per line. Some things look a little like emails but are not.",
        shape="<email>\n...",
        hint="Read the whole file, findall with the toolkit pattern, lowercase into a set, print sorted.",
        solution="""\
import re

with open("dump.txt") as f:
    text = f.«read()»

pattern = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]«{2,}»"
emails = {m.«lower()» for m in re.«findall»(pattern, text)}
for e in «sorted(emails)»:
    print(e)
""",
        blanks=[
            B("Which file method returns the whole file as one str?",
              "`f.read()` returns everything as a single str. You want that here so the regex can scan the whole text at once. For big logs, looping line by line is better."),
            B("What regex quantifier means 'at least 2' of the thing before it?",
              "`{2,}` means 2 or more. Top level domains are at least two letters, so this keeps a match from ending on one stray letter. `+` (one or more) also works on this file.",
              hint="Curly braces with a number and a comma."),
            B("Which str method normalizes ALICE@Corp.Example so it matches alice@corp.example?",
              "`m.lower()` returns a lowercased copy. Email domains are case insensitive, so without it the same address would appear twice."),
            B("Which re function returns a list of every match in the text?",
              "`re.findall(pattern, text)` returns list[str] of every non overlapping match. `re.search` returns only the first Match object (or None), so it is for yes or no questions.",
              wrong={"search": "search only returns the first match, as a Match object. You want every match as a list."}),
            B("Sets have no order. What do you loop over to print them alphabetically?",
              "`sorted(emails)` returns a new list in order. Sets give you fast dedup and membership checks, but their iteration order is arbitrary."),
        ],
        note="Emails pulled from incident notes feed phishing response: block the sender domain, then search other inboxes for the same sender.",
        expect=ans_emails,
    ),
    dict(
        id=11, slug="attack_probes", lang="bash", level=3, title="Spot directory traversal probes",
        files=["access.log"],
        toolkit=[
            (r"awk '$9 == 404 {print $1}'", "awk can filter. This prints field 1 only on lines where field 9 equals 404."),
            (r"awk '$7 ~ /admin/ {print $7}'", "~ means matches regex. Inside /.../ escape dots and slashes: `\\.` and `\\/`."),
            (r"tolower($7) ~ /abc/", "tolower() returns the field lowercased, so the match ignores case."),
            (r"/a|b/  and  cond1 || cond2", "| is OR inside a regex; || is OR between whole conditions."),
            (r"print $1, $7", "A comma prints the fields with a single space between them."),
        ],
        task="Print the IP and path of every request that tries directory traversal or env file theft: the path contains ../ or ..%2f or %2e%2e in any letter case, or the path is exactly /.env. Keep the original file order.",
        shape="<ip> <path>",
        hint="One awk program: a lowercase regex test on $7 OR an exact equality test on $7, then print $1, $7.",
        solution=SH + "awk '«tolower($7)» ~ /\\.\\.\\/|\\.\\.%2f|%2e%2e/ «||» $7 «==» \"/.env\" {print «$1, $7»}' access.log\n",
        blanks=[
            B("Encoded traversal can be upper or lower case (%2E%2E). What expression gives you the path lowercased?",
              "`tolower($7)` returns the path in lowercase, so one lowercase regex catches `..%2F`, `..%2f` and `%2E%2E`. Attackers vary case on purpose to slip past filters that only check one spelling.",
              wrong={"$7": "That matches the raw path, so the uppercase encodings ..%2F and %2E%2E slip through. Lowercase it first."}),
            B("What operator joins the two conditions with OR?",
              "`||` is OR between whole conditions. Inside the regex, `|` is OR between alternatives. Two different jobs, two different symbols.",
              wrong={"|": "A single | is OR inside a regex. Between two whole conditions awk uses the double version."}),
            B("What operator tests that the path is exactly /.env?",
              "`==` is an exact string comparison. `~` would treat \"/.env\" as a regex where the dot matches any character, which is looser than you want."),
            B("What goes after print to output the IP and path separated by a space?",
              "The comma makes awk insert its output separator, a single space. `print $1 $7` with no comma glues them together with nothing in between.",
              hint="Two fields with a comma between them.",
              alts=["$1,$7"],
              wrong={"$1 $7": "Without a comma awk concatenates them with no space. Separate them with a comma."}),
        ],
        note="Attackers encode traversal (%2e%2e, ..%2F) to slip past naive filters. Detection should lowercase or decode first, and the real fix is canonicalizing the path on the server before checking it (drill 30 shows how).",
        expect=ans_probes,
    ),
    dict(
        id=12, slug="aws_keys", lang="bash", level=3, title="Hunt for leaked AWS keys",
        files=["repo"],
        toolkit=[
            (r"grep -r pattern dir", "Searches every file under dir, recursively, hidden files included."),
            (r"-n  -o  -E", "-n adds line numbers, -o prints only the matched text, -E is extended regex. Together the output is `path:line:match`."),
            (r"[0-9A-Z]{16}", "Exactly 16 characters from that set."),
            (r"AKIA + 16 more", "AWS access key IDs start with AKIA followed by 16 uppercase letters or digits."),
            (r"... | sort", "grep -r walks folders in whatever order the disk returns, so sort for stable output."),
        ],
        task="Search the repo folder for AWS access key IDs. Print path, line number and key for each one, sorted.",
        shape="repo/<file>:<line>:<key>",
        hint="One grep with four flags (r, n, o, E), then sort.",
        solution=SH + "grep «-rnoE» '«AKIA[0-9A-Z]{16}»' repo | «sort»\n",
        blanks=[
            B("Which grep flags give recursive search, line numbers, only the match, and extended regex? (combine them)",
              "`-r` walks the folder, `-n` adds the line number, `-o` prints only the matched text instead of the whole line, and `-E` enables `{16}`. Together the output shape is `path:line:match`.",
              hint="r, n, o and E, in one dash."),
            B("What regex matches an AWS access key ID?",
              "`AKIA[0-9A-Z]{16}` is the literal prefix plus exactly 16 characters from the class. Anchoring on a known prefix keeps false positives low, which is why real secret scanners have a rule per provider.",
              hint="AKIA, then exactly 16 uppercase letters or digits.",
              alts=["AKIA[A-Z0-9]{16}"]),
            B("grep -r visits files in disk order. What makes the output stable?",
              "`sort` gives the same order every run, which matters when you diff results over time or when a checker compares output."),
        ],
        note="Deleting the line is not enough, the key lives on in git history. The answer is: rotate the key first, then scrub history, then add a pre-commit secret scanner so it cannot happen again.",
        expect=ans_aws_keys,
        norm_paths=True,
    ),
    dict(
        id=13, slug="port_policy", lang="bash", level=4, title="Port policy check (while read)",
        files=["targets.csv"],
        toolkit=[
            (r"while IFS=, read -r host port; do ... done < targets.csv", "Reads the file line by line. IFS=, splits each line on commas into the names listed. -r keeps backslashes literal."),
            (r'[[ -z "$host" ]]', "True when the string is empty."),
            (r'[[ "$host" == "#"* ]]', "True when it starts with #. The quoted part is literal and the * is a wildcard. An unquoted # would start a comment."),
            (r"continue", "Skips to the next loop iteration."),
            (r'if [[ "$a" == "x" || "$a" == "y" ]]; then ... else ... fi', "|| inside [[ ]] means OR. Spaces inside the brackets are required."),
            (r'"$host"', "Always quote variables."),
        ],
        task="targets.csv lists host,port pairs with blank lines and # comments mixed in. For each real entry print a WARN line if the port is 80 or 8080, otherwise an OK line. Keep file order.",
        shape="WARN <host> plaintext port <port>\nOK <host>",
        hint="Skip a line when host is empty or starts with #. Then a single if/else on the port.",
        solution=SH + """\
while IFS=«,» read «-r» host port; do
  if [[ «-z» "$host" || "$host" == «"#"*» ]]; then
    «continue»
  fi
  if [[ "$port" == "80" «||» "$port" == "8080" ]]; then
    echo "WARN $host plaintext port $port"
  else
    echo "OK $host"
  fi
done < targets.csv
""",
        blanks=[
            B("IFS sets what read splits on. What character separates the fields in this file?",
              "`IFS=,` applies only to this one read command, so each line splits on commas into host and port. Leaving IFS alone would split on spaces and tabs instead."),
            B("Which read flag stops backslashes from being treated as escapes?",
              "`read -r` keeps each line exactly as written. Without it, a backslash in the input silently disappears. ShellCheck warns about every read without -r, so it is a good habit to show in an interview.",
              hint="r for raw.",
              strict=True),
            B("Which test is true when the string is empty?",
              "`-z \"$host\"` is true for an empty string, which is what a blank line gives you. Its opposite is `-n`, true for a non empty string.",
              hint="z for zero length."),
            B("What pattern means 'starts with #'? Quote the # part.",
              "Inside `[[ ]]`, the right side of `==` is a glob pattern. Quoted parts are literal and the bare `*` is a wildcard, so `\"#\"*` means a literal # followed by anything. An unquoted # could start a comment.",
              hint="The # in quotes, then a wildcard.",
              alts=["'#'*", "\\#*"],
              wrong={'"#*"': "With the * inside the quotes it becomes a literal asterisk, so it only matches the exact text #*. Move the * outside the quotes."}),
            B("What keyword skips to the next line of the file?",
              "`continue` jumps straight to the next loop iteration. Skipping junk up front keeps the real logic below it simple.",
              wrong={"break": "break leaves the loop entirely, so nothing after the first comment would be checked. You want to skip just this line."}),
            B("What joins the two port tests with OR inside [[ ]]?",
              "Inside `[[ ]]`, `||` is OR and `&&` is AND. With the older single bracket `[ ]` you would need two separate tests, which is one reason to prefer `[[ ]]` in bash."),
        ],
        note="IFS=, read -r is fine for simple CSV in bash. Once fields can contain quoted commas, switch to Python's csv module (drill 15).",
        expect=ans_targets,
    ),
    dict(
        id=14, slug="error_report", lang="bash", level=4, title="Error report across log files (for loop)",
        files=["logs"],
        toolkit=[
            (r'for f in logs/*.log; do ... done', "Loops over matching files in sorted order. Files that do not end in .log are skipped."),
            (r'n=$(grep -c "ERROR" "$f")', "Captures a count. grep -c still prints 0 when nothing matches (its exit code is 1 then, which is fine here)."),
            (r'basename "$f"', "Prints the name without the folder: logs/web1.log gives web1.log."),
            (r"total=0  /  total=$((total + n))", "Integer math. Inside $(( )) you do not need $ on names."),
        ],
        task="For each .log file in the logs folder, print its filename and how many lines contain ERROR. After the loop, print the total.",
        shape="<file> <count>\n...\ntotal <sum>",
        hint="Start total at 0 before the loop, add inside it, echo the total after done.",
        solution=SH + """\
total=0
for f in «logs/*.log»; do
  n=$(grep «-c» "ERROR" «"$f"»)
  echo "$(«basename» "$f") $n"
  total=«$((total + n))»
done
echo "total $total"
""",
        blanks=[
            B("What glob matches every .log file in the logs folder?",
              "`logs/*.log` expands to the matching filenames, sorted. notes.txt is skipped because it does not end in .log, which matters here since it also contains the word ERROR.",
              wrong={"logs/*": "That also picks up notes.txt, which has three ERROR lines of its own and is not a log."}),
            B("Which grep flag prints the count?",
              "`grep -c` prints just the number. Inside `$( )` that number is captured as a string into n."),
            B("How do you pass the loop variable to grep safely?",
              "Quoting `\"$f\"` keeps a filename with spaces as one argument. Unquoted, `my app.log` would become two arguments and grep would look for files named my and app.log. This data works either way, which is exactly why the habit matters.",
              hint="The variable, in double quotes.",
              alts=['"${f}"'], strict=True,
              wrong={"$f": "That runs fine on these filenames, but a name with a space would split into two arguments. Quote it."}),
            B("Which command strips the folder from a path?",
              "`basename \"$f\"` prints just the filename, so logs/web1.log becomes web1.log. Its partner `dirname` prints the folder part."),
            B("How do you add n to total using bash integer math?",
              "`$(( ))` does integer arithmetic and returns the result as text. Inside it, names do not need `$`. Without it, `total=total+n` would store the literal text total+n.",
              hint="Dollar sign, double parentheses, then the math inside.",
              alts=["$((total+n))", "$(($total + $n))", "$(($total+$n))"],
              wrong={"total + n": "Bash variables are strings, and spaces around + break the assignment. Wrap the math in $(( ))."}),
        ],
        note='Quoting "$f" protects you from filenames with spaces, a classic source of bugs in security tooling.',
        expect=ans_error_report,
    ),
    dict(
        id=15, slug="admins_without_mfa", lang="python", level=5, title="Admins without MFA (csv)",
        files=["users.csv"],
        toolkit=[
            (r"import csv", "Standard library CSV parser."),
            (r'open("users.csv", newline="")', "The recommended way to open a CSV file."),
            (r"for row in csv.DictReader(f):", "Each row is a dict keyed by the header line. Every value is a str."),
            (r'row["role"]', "Returns a str for that column."),
            (r"s.strip().lower()", "Returns a cleaned copy (strings never change in place). Use it before comparing hand entered data."),
            (r'line.split(",")  # why not', 'A quoted field like "Nguyen, Dave" contains a comma, so split shifts every column after it. csv handles quotes.'),
        ],
        task="users.csv lists accounts. Print the username of every admin who does not have MFA enabled, sorted. The data was typed by hand, so expect inconsistent capitalization.",
        shape="<username>\n...",
        hint="Lowercase role and mfa_enabled before comparing. Collect names in a list, print sorted.",
        solution="""\
import csv

risky = []
with open("users.csv", «newline=""») as f:
    for row in csv.«DictReader»(f):
        role = row["role"].«strip().lower()»
        mfa = row["mfa_enabled"].strip().lower()
        if role == "admin" and mfa «!=» "true":
            risky.«append»(row["username"])

for name in sorted(risky):
    print(name)
""",
        blanks=[
            B("What extra argument does the csv documentation tell you to pass to open()?",
              "`newline=\"\"` lets the csv module handle line endings itself, including newlines inside quoted fields. Output looks the same on this file, but it is the documented way, and it prevents doubled blank lines when writing CSV on Windows.",
              hint="newline, set to an empty string.",
              alts=["newline=''"], strict=True),
            B("Which csv reader gives each row as a dict keyed by the header?",
              "`csv.DictReader(f)` reads the first line as headers and yields one dict per row, so you write `row[\"role\"]` instead of remembering that role is index 3. It also handles the quoted \"Nguyen, Dave\" field correctly.",
              wrong={"reader": "csv.reader gives each row as a list, so row[\"role\"] would fail. You want the reader that keys rows by the header."}),
            B("Chain two str methods: trim whitespace, then lowercase.",
              "`strip()` returns a copy without surrounding whitespace and `lower()` returns a lowercased copy, so Admin, ADMIN and \" admin \" all become admin. Hand entered data is never consistent, so normalize before you compare.",
              alts=["lower().strip()"]),
            B("Which comparison operator means 'not equal'?",
              "`mfa != \"true\"` treats anything other than an explicit true as no MFA, including blanks and typos. Failing closed like this is the safe default in security checks."),
            B("Which list method adds an item to the end?",
              "`risky.append(name)` adds in place and returns None, so you never write `risky = risky.append(...)`."),
        ],
        note="Admins without MFA is a top finding in any access review. Say out loud that you normalized the data because hand entered fields are inconsistent; graders like hearing that.",
        expect=ans_admins_no_mfa,
    ),
    dict(
        id=16, slug="outside_vpn", lang="bash", level=5, title="Logins from outside the VPN (sets)",
        files=["auth.log", "vpn_allowlist.txt"],
        toolkit=[
            (r"comm -23 a b", "Compares two SORTED inputs and prints lines only in a. (-12 prints lines in both, -13 lines only in b.)"),
            (r"comm -23 <(sort a.txt) <(sort b.txt)", "Process substitution <(cmd) hands a command's output to something that expects a filename. Bash only, not fish or sh."),
            (r"grep -vxFf allow.txt list.txt", "Another way: -f reads patterns from a file, -F fixed strings, -x whole line only, -v invert."),
            (r"Accepted publickey ... ssh2: ED25519 SHA256:...", "Watch out: key based lines have extra words at the end, so $(NF-3) lands on the wrong field there. Anchor on `from` instead."),
        ],
        task="Print every IP that logged in successfully over SSH (an Accepted line in auth.log) but is not on vpn_allowlist.txt. Unique and sorted.",
        shape="<ip>\n...",
        hint="Left side: Accepted lines, pull the IP after from, sort -u. Right side: the allowlist, sort -u. comm -23 the two.",
        solution=SH + "comm «-23» <(grep \"Accepted\" auth.log | grep «-oE» '«from [0-9.]+»' | awk '{print $2}' | sort -u) «<(sort -u vpn_allowlist.txt)»\n",
        blanks=[
            B("Which comm flags print only the lines unique to the first input?",
              "comm prints three columns: lines only in the first input, lines only in the second, and lines in both. `-23` suppresses columns 2 and 3, leaving 'observed but not allowed'. Both inputs must be sorted, or comm gives wrong answers.",
              hint="comm has three columns. Suppress the two you do not want."),
            B("Which grep flags print only the matched part, with extended regex?",
              "`-o` prints just the match instead of the whole line, and `-E` lets you use `+`. Each match lands on its own line, ready for awk.",
              alts=["-Eo", "-o -E", "-E -o"]),
            B("What regex anchors on the word before the IP and grabs the IP?",
              "Anchoring on `from` works for both password and publickey lines, even though publickey lines have extra words at the end. `[0-9.]+` is one or more digits or dots.",
              hint="The word from, a space, then one or more digits or dots."),
            B("Now the right side: the allowlist, sorted and unique, as a process substitution.",
              "`<(cmd)` runs cmd and hands its output to comm as if it were a file. comm needs sorted input, and the allowlist is out of order and lists 10.0.0.4 twice.",
              hint="Same shape as the left side: <( ... ) around a sort command.",
              alts=["<(sort vpn_allowlist.txt)"],
              wrong={"vpn_allowlist.txt": "comm needs sorted input, and the allowlist is not sorted. Wrap a sort in <( )."}),
        ],
        note="Set difference is the heart of every allowlist check: what we observed minus what we expected.",
        expect=ans_outside_vpn,
    ),
    dict(
        id=17, slug="critical_titles_jq", lang="bash", level=5, title="Critical findings with jq",
        files=["scan.json"],
        toolkit=[
            (r"jq '.key' file.json", "Reads a field. Add -r for raw strings without the quotes."),
            (r".findings[]", "Iterates an array, emitting each element."),
            (r'select(.severity == "high")', "Keeps only elements where the condition is true."),
            (r"jq -r '.items[] | select(.x == 1) | .name' f.json", "Pipes inside jq chain steps together."),
            (r"jq . scan.json", "Pretty prints the whole file. Do this first to see its shape."),
        ],
        task="scan.json is output from a web scanner. Print the title of every critical finding, in file order. If jq is missing: brew install jq (newer macOS versions include it).",
        shape="<title>\n...",
        hint="Three jq steps joined by pipes: iterate findings, select critical, take .title. Remember -r.",
        solution=SH + "jq «-r» '«.findings[]» | «select(.severity == \"critical\")» | «.title»' scan.json\n",
        blanks=[
            B("Which jq flag prints strings without their JSON quotes?",
              "`-r` means raw output. Without it, jq prints valid JSON, so every title arrives wrapped in double quotes."),
            B("How do you iterate over every element of the findings array?",
              "`.findings[]` outputs each element separately, and every step after the pipe runs once per finding. `.findings` without the brackets would pass the whole array along as one value.",
              wrong={".findings": "Without [] that is the whole array as one value, so select would run once on the array. Add [] to iterate."}),
            B("Which jq filter keeps only the critical findings?",
              "`select(cond)` passes an element through when cond is true and drops it otherwise. It is jq's version of an if inside a loop.",
              hint="select( ... ) with a comparison on .severity inside.",
              alts=['select(.severity=="critical")']),
            B("How do you take just the title field?",
              "`.title` reads one key from each surviving finding. The whole program reads left to right: iterate, filter, project."),
        ],
        note="jq is the fastest way to triage scanner output during an engagement, and most security tools can emit JSON.",
        expect=ans_critical_titles,
        needs="jq",
    ),
    dict(
        id=18, slug="severity_summary", lang="python", level=5, title="Severity summary (json)",
        files=["scan.json"],
        toolkit=[
            (r"import json", "Standard library JSON."),
            (r"data = json.load(f)", "Takes a file object and returns a dict or list, matching the JSON. `json.loads(s)` does the same from a str; `json.dumps(obj, indent=2)` returns a str."),
            (r'data["findings"]', "Here that is a list[dict]."),
            (r'Counter(x["severity"] for x in findings)', "Counts by severity. A missing key returns 0."),
            (r'for sev in ["critical", "high", ...]:', "Loop over your own list when the output order is fixed."),
            (r'", ".join(items)', "Returns one str with the items separated by comma and space."),
        ],
        task="Print how many findings scan.json has per severity, in the order critical, high, medium, low, info (print 0 if a severity has none). Then print one more line listing the hosts that have at least one critical finding, sorted and unique.",
        shape="critical <n>\nhigh <n>\nmedium <n>\nlow <n>\ninfo <n>\ncritical hosts: <host>, <host>",
        hint="Counter for the counts, a set comprehension for the hosts, then join.",
        solution="""\
import json
from collections import Counter

with open("scan.json") as f:
    data = json.«load»(f)

findings = data["findings"]
counts = Counter(item[«"severity"»] for item in findings)
for sev in ["critical", "high", "medium", "low", "info"]:
    print(f"{sev} {«counts[sev]»}")

hosts = «sorted»({item["host"] for item in findings if item["severity"] == "critical"})
print("critical hosts: " + «", ".join(hosts)»)
""",
        blanks=[
            B("Which json function reads from a file object? (load or loads)",
              "`json.load(f)` takes a file object; `json.loads(s)` takes a str. The s stands for string. Both return dicts and lists that mirror the JSON.",
              wrong={"loads": "loads takes a str. You have a file object here, so use the one without the s."}),
            B("Which key holds each finding's severity? (include the quotes)",
              "Each finding is a dict, so `item[\"severity\"]` returns its str value. Counter then tallies them in one pass.",
              alts=["'severity'"]),
            B("How do you look up the count for sev, getting 0 when there are none?",
              "A Counter returns 0 for a missing key instead of raising KeyError, so `counts[sev]` prints info 0 safely. A plain dict would crash there unless you used .get(sev, 0).",
              alts=["counts.get(sev, 0)"]),
            B("The set comprehension removes duplicate hosts. What puts them in order?",
              "`sorted(...)` returns a new list in order. The `{... for ...}` braces build a set, which dedups but has no order: Python can iterate it differently from one run to the next, so output that looks sorted today can flip tomorrow.",
              strict=True),
            B("How do you turn the list of hosts into one comma separated str?",
              "`\", \".join(hosts)` returns one str with the separator between items. It is called on the separator, not on the list, which trips everyone up at least once.",
              hint="Call join on the separator string.",
              alts=["', '.join(hosts)"],
              wrong={'hosts.join(", ")': "Lists have no join method. In Python you call join on the separator: separator.join(list)."}),
        ],
        expect=ans_severity,
    ),
    dict(
        id=19, slug="safe_subprocess", lang="python", level=6, title="Run a command safely (subprocess)",
        files=["auth.log"],
        toolkit=[
            (r"import subprocess", "Runs other programs from Python."),
            (r'result = subprocess.run(["wc", "-l", "access.log"], capture_output=True, text=True)', "Returns a CompletedProcess. The command is a list: program first, then one item per argument."),
            (r"result.stdout  /  result.stderr", "Each is a str because of text=True. Without it you get bytes."),
            (r"result.returncode", "An int. 0 means success."),
            (r"int(result.stdout.strip())", "Turns the output into a number."),
            (r"shell=True  # never with outside input", "With a shell, a value like `x; rm -rf ~` becomes two commands. In list form each item goes straight to the program as one argument, so there is nothing to inject into."),
        ],
        task="From Python, use subprocess with a list of arguments (no shell) to run grep and count the Failed password lines in auth.log. Then print the result in the shape below.",
        shape="failed logins: <n>",
        hint="The list is the program name, the -c flag, the phrase, the filename: four items.",
        solution="""\
import subprocess

result = subprocess.«run»(
    «["grep", "-c", "Failed password", "auth.log"]»,
    capture_output=True,
    «text=True»,
)
count = «int(result.stdout.strip())»
print(f"failed logins: {count}")
""",
        blanks=[
            B("Which subprocess function runs a command and waits for it?",
              "`subprocess.run(...)` runs the program, waits, and returns a CompletedProcess with stdout, stderr and returncode. It replaced older calls like os.system and subprocess.call."),
            B("Write the command as a list: program, flag, pattern, file.",
              "Each list item becomes exactly one argument, so `Failed password` reaches grep intact, space and all. No shell ever parses it, which means characters like ; | and $( ) inside a value are just characters. That is the command injection fix.",
              hint='Four strings in square brackets: "grep", then the flag, the phrase, and the file.',
              alts=["['grep', '-c', 'Failed password', 'auth.log']"],
              wrong={'"grep -c \'Failed password\' auth.log"': "As one string with no shell, Python looks for a program literally named that whole string. Split it into a list."}),
            B("Which argument makes stdout a str instead of bytes?",
              "`text=True` decodes the output to str. Without it you get bytes like b'54\\n'. int() happens to accept bytes, so this output would still work, but string methods and comparisons would not.",
              alts=["universal_newlines=True"], strict=True),
            B("Turn result.stdout into an int.",
              "`result.stdout` is a str like '54\\n'. `.strip()` removes the newline and `int()` converts it. int() actually tolerates surrounding whitespace, but stripping first makes the intent obvious.",
              alts=["int(result.stdout)"]),
        ],
        note="This is the command injection fix in one line, and a great thing to say out loud: list arguments, no shell=True, so user input can never become a second command. Skip check=True here because grep exits 1 when nothing matches.",
        expect=ans_subprocess,
        require=["subprocess"],
        forbid=["shell=True", "os.system"],
    ),
    dict(
        id=20, slug="secrets_scanner", lang="python", level=6, title="Build a secrets scanner",
        files=["repo"],
        toolkit=[
            (r'for dirpath, dirnames, filenames in os.walk("repo"):', "Yields one tuple per folder: a str and two list[str]. Needs `import os`."),
            (r"path = os.path.join(dirpath, name)", "Builds a full path like repo/config/settings.py."),
            (r"for lineno, line in enumerate(f, start=1):", "Gives you the line number and the line together."),
            (r'rules = {"NAME": re.compile(r"..."), ...}', "re.compile returns a Pattern object. Keeping rules in a dict lets you loop over them."),
            (r"pattern.search(line)", "Returns a Match object or None, so `if pattern.search(line):` works."),
            (r're.compile(r"password", re.IGNORECASE)', "Flag for case insensitive matching."),
            (r"hits.append(...) then sorted(hits)", "os.walk order is not guaranteed, so collect then sort."),
        ],
        task="""\
Scan every file under repo and print one line per (line, rule) match, sorted. Rules:

  AWS_KEY      AKIA followed by 16 uppercase letters or digits
  PRIVATE_KEY  a header like -----BEGIN RSA PRIVATE KEY----- (any key type)
  PASSWORD     the word password in any case, optional spaces, then = or :, then a value

Paths start with repo/ (os.path.join does that for you).""",
        shape="repo/<file>:<line>:<RULE>",
        hint="Three nested loops: files, lines, rules. For the PASSWORD rule try password\\s*[=:]\\s*\\S+ with IGNORECASE.",
        solution="""\
import os
import re

rules = {
    "AWS_KEY": re.compile(r"AKIA[0-9A-Z]{16}"),
    "PRIVATE_KEY": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "PASSWORD": re.compile(r"password\\s*[=:]\\s*\\S+", «re.IGNORECASE»),
}

hits = []
for dirpath, dirnames, filenames in os.«walk»("repo"):
    for name in filenames:
        path = os.path.«join»(dirpath, name)
        with open(path, errors="ignore") as f:
            for lineno, line in «enumerate(f, start=1)»:
                for rule, pattern in rules.«items()»:
                    if pattern.«search»(line):
                        hits.append(f"{path}:{lineno}:{rule}")

for hit in sorted(hits):
    print(hit)
""",
        blanks=[
            B("Which flag makes the PASSWORD rule also match PASSWORD and Password?",
              "`re.IGNORECASE` (short form `re.I`) makes the pattern case insensitive. Config files write DATABASE_PASSWORD in caps and docker-compose writes POSTGRES_PASSWORD, so a lowercase only rule misses both.",
              alts=["re.I"]),
            B("Which os function walks a folder tree?",
              "`os.walk(\"repo\")` yields one tuple per folder: (dirpath, dirnames, filenames), a str and two list[str]. It visits every subfolder, and it includes hidden files like deploy/.env."),
            B("Which os.path function builds a full path from the folder and the filename?",
              "`os.path.join(dirpath, name)` returns a str with the right separator for the OS, like repo/config/settings.py. Gluing strings together with '/' works on Mac and Linux, but join is the habit worth having."),
            B("How do you get the line number and the line together, counting from 1?",
              "`enumerate(f, start=1)` yields (number, line) tuples. Editors and grep count lines from 1, so start=1 makes your output match theirs.",
              alts=["enumerate(f, 1)"],
              wrong={"enumerate(f)": "Close, but enumerate counts from 0 by default, so every line number would be one too low. Start it at 1."}),
            B("Which dict method gives you (key, value) pairs to loop over?",
              "`rules.items()` yields (name, pattern) tuples. Looping over the dict itself would only give you the names."),
            B("Which Pattern method finds a match anywhere in the line, not just at the start?",
              "`pattern.search(line)` scans the whole line and returns a Match or None. `pattern.match(line)` only checks the very start, so it would miss `AWS_ACCESS_KEY_ID = \"AKIA...\"` because the key is not at position 0.",
              wrong={"match": "match only looks at the very start of the line, so a key in the middle of a line is missed. You want the method that scans the whole line."}),
        ],
        note="Real tools like gitleaks and trufflehog work exactly like this: a set of named regex rules, plus entropy checks and allowlists to cut false positives. Notice the test file with a password in a dict did not match; whether it should is a judgment call worth discussing.",
        expect=ans_secrets,
        norm_paths=True,
    ),
    dict(
        id=21, slug="dependency_check", lang="python", level=6, title="Vulnerable dependency check",
        files=["requirements.txt", "advisories.json"],
        toolkit=[
            (r'name, version = line.split("==")', 'split returns ["flask", "2.2.2"], and the two names unpack it.'),
            (r'"1.26.5" < "1.26.18"', "Is False. Strings compare character by character and 5 beats 1. Never compare versions as strings."),
            (r'tuple(int(p) for p in v.split("."))', "Returns a tuple like (1, 26, 5). Tuples compare item by item, so (1, 26, 5) < (1, 26, 18) is True."),
            (r'fixed = {a["package"].lower(): a["fixed_in"] for a in advisories}', "A dict comprehension. Returns dict[str, str] for fast lookups."),
            (r"fixed.get(name.lower())", "Returns the fixed version or None. Package names are case insensitive."),
            (r'line = line.strip(); if not line or line.startswith("#"): continue', "Skip blanks and comments."),
        ],
        task="requirements.txt pins packages as name==version. advisories.json lists the first fixed version for some packages (look at its shape first with jq . or cat). For every pinned package older than its fixed version, print a line in the shape below, in requirements.txt order, using the name as written in requirements.txt.",
        shape="VULNERABLE <name> <version> (fixed in <fixed>)",
        hint="Write a small helper that turns a version string into a tuple of ints, and compare tuples.",
        solution="""\
import json


def vtuple(v):
    return «tuple»(int(p) for p in v.«split(".")»)


with open("advisories.json") as f:
    advisories = json.load(f)["advisories"]
fixed = {a["package"].«lower()»: a["fixed_in"] for a in advisories}

with open("requirements.txt") as f:
    for line in f:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, version = line.«split("==")»
        fix = fixed.«get(name.lower())»
        if fix and «vtuple(version) < vtuple(fix)»:
            print(f"VULNERABLE {name} {version} (fixed in {fix})")
""",
        blanks=[
            B("Which built in turns the generator of ints into something that compares item by item?",
              "`tuple(...)` returns something like (1, 26, 5). Tuples compare element by element, left to right, so (1, 26, 5) < (1, 26, 18) is True. A list compares the same way; a tuple is the usual choice because a version never changes."),
            B("How do you split the version string on dots?",
              "`v.split(\".\")` returns ['1', '26', '5'], a list of str. The generator converts each piece with int(), so 18 compares as eighteen instead of as the text 18.",
              alts=["split('.')"]),
            B("Package names are case insensitive. Which str method normalizes the dict keys?",
              "`.lower()` returns a lowercase copy, so Jinja2 in requirements.txt finds jinja2 in the advisories. Normalize both sides: the keys here, and the lookup with name.lower() below."),
            B("How do you split flask==2.2.2 into name and version?",
              "`line.split(\"==\")` returns ['flask', '2.2.2'], and the two names on the left unpack it. A line without == would raise ValueError on the unpack, which is a fair failure for a malformed pin.",
              alts=["split('==')"]),
            B("Look up the fixed version, getting None when there is no advisory.",
              "`fixed.get(key)` returns the value or None, never KeyError. Most packages have no advisory, so None is the common case, and the `if fix and ...` skips it.",
              hint="dict.get with the lowercased name.",
              alts=["get(name.lower(), None)"],
              wrong={"get(name)": "Close, but the keys are lowercase and requirements.txt says Jinja2 and Django. Lowercase the name for the lookup."}),
            B("Write the comparison that says the pinned version is older than the fix.",
              "Compare tuples, never strings: \"1.26.5\" < \"1.26.18\" is False because the character 5 beats 1, so a string compare silently misses urllib3. And use <, not <=: idna is pinned at exactly its fixed version, so it is safe.",
              hint="Run both versions through vtuple, then compare.",
              alts=["vtuple(fix) > vtuple(version)"],
              wrong={"version < fix": "That compares strings, so 1.26.5 looks newer than 1.26.18 and urllib3 is missed. Compare vtuple() of both.",
                     "vtuple(version) <= vtuple(fix)": "<= also flags idna, which is pinned at exactly its fixed version and is safe. Use strictly less than."}),
        ],
        note="This is what pip-audit and Dependabot do under the hood. The string comparison bug is real and nasty: it would silently miss urllib3 and Django here. Equal versions (idna) are already fixed, so the test is <, not <=.",
        expect=ans_deps,
    ),
    dict(
        id=22, slug="ssh_report", lang="bash", level=6, title="A real script: arguments, usage, defaults",
        files=["auth.log"],
        toolkit=[
            (r"$1  $2  $#  $0", "The first and second arguments, how many arguments there are, and the script's own name."),
            (r'n="${2:-3}"', "Uses $2 if it was given, otherwise 3."),
            (r'if [[ $# -lt 1 ]]; then ... fi', "-lt is less than for numbers (also -eq -gt -ge -le)."),
            (r'[[ -f "$file" ]]  /  [[ ! -f "$file" ]]', "True if the file exists. ! negates."),
            (r'echo "message" >&2', "Sends the message to stderr, where errors belong."),
            (r"exit 1", "Ends the script with a failure code. Run `echo $?` after a command to see its exit code."),
            (r'head -n "$n"', "Variables work anywhere a value goes."),
        ],
        task="""\
Write a script you would actually hand to a teammate. Usage: ssh_report.sh LOGFILE [N]

It prints the top N attacker IPs by failed password count (N defaults to 3).
With no arguments, print a message containing the word usage and exit 1.
If LOGFILE does not exist, print a message containing not found and exit 1.

The checker runs it four ways: no arguments, missing.log, auth.log, and auth.log 2.""",
        shape="<count> <ip>",
        hint="Check $# first, then assign logfile and n, then check the file exists, then reuse drill 9 with $logfile and $n.",
        solution=SH + """\
if [[ «$#» «-lt» 1 ]]; then
  echo "usage: $0 LOGFILE [N]" «>&2»
  «exit 1»
fi

logfile="$1"
n=«"${2:-3}"»

if [[ «! -f» "$logfile" ]]; then
  echo "error: $logfile not found" >&2
  exit 1
fi

grep "Failed password" "$logfile" | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr | head -n "$n"
""",
        blanks=[
            B("Which special variable holds the number of arguments?",
              "`$#` is the argument count. `$1` and `$2` are the arguments themselves, and `$0` is the script's own name.",
              hint="A dollar sign and the symbol people call pound or hash."),
            B("Which numeric test operator means 'less than'?",
              "`-lt` compares numbers. Inside `[[ ]]`, `<` compares strings alphabetically, so use the letter operators for numbers: -eq -ne -lt -le -gt -ge.",
              hint="Two letters after a dash: l and t."),
            B("How do you send this echo to stderr instead of stdout?",
              "`>&2` redirects stdout to file descriptor 2, which is stderr. Errors on stderr keep stdout clean, so `./ssh_report.sh x | other_tool` never feeds an error message into the next command.",
              hint="Redirect to file descriptor 2.",
              alts=["1>&2"], strict=True,
              wrong={">2": "That writes to a file literally named 2. You need the & to mean file descriptor 2."}),
            B("What ends the script with a failure code?",
              "`exit 1` stops the script and reports failure. Any nonzero code means failure, and callers check it with `$?`, `if`, or `set -e`. Without it the script would keep going with an empty logfile.",
              alts=["exit 2", "exit 64"], strict=True,
              wrong={"exit 0": "exit 0 means success, so a caller would think the script worked. Use a nonzero code.",
                     "return 1": "return is for functions. At the top level of a script you want exit."}),
            B("Set n to $2, defaulting to 3 when it is missing.",
              "`${2:-3}` expands to $2 when it is set and not empty, otherwise to 3. It is the cleanest way to give an argument a default.",
              hint="A dollar sign and curly braces: the argument number, then :- and the default.",
              alts=["${2:-3}"]),
            B("Which test is true when the file does NOT exist?",
              "`-f` is true for an existing regular file and `!` negates it. Checking up front gives the user a clear message instead of a confusing grep error halfway through.",
              alts=["! -e"]),
        ],
        note="Usage checks, defaults and nonzero exit codes are what separate a script from a one liner. Graders look for them, and so do the teammates who run your script at 2am.",
        cases=[
            {"args": [], "fail": "usage"},
            {"args": ["missing.log"], "fail": "not found"},
            {"args": ["auth.log"], "expect": lambda: ans_top_attackers(3)},
            {"args": ["auth.log", "2"], "expect": lambda: ans_top_attackers(2)},
        ],
    ),
    dict(
        id=23, slug="brute_force_then_success", lang="python", level=6, title="Final: brute force, then a successful login",
        files=["auth.log"],
        toolkit=[
            (r"import sys; sys.argv", "A list[str]. sys.argv[0] is the script, sys.argv[1] the first argument."),
            (r"threshold = int(sys.argv[2]) if len(sys.argv) > 2 else 5", "An optional argument with a default. Arguments always arrive as str, so convert."),
            (r'm = re.search(r"Accepted \S+ for (\S+) from (\S+)", line)', "Returns a Match or None. \\S+ means one or more non whitespace characters."),
            (r"user, ip = m.groups()", "groups() returns a tuple of every captured group. m.group(1) returns just the first, as a str."),
            (r"(?:invalid user )?", "A non capturing group made optional with ?. Handles both shapes of failed line without adding a group to groups()."),
            (r"fails = Counter()  /  fails[ip] += 1", "Track state across lines. A Counter starts every key at 0."),
            (r"d.setdefault(key, value)", "Stores value only if key is missing, so it keeps the first one seen."),
        ],
        task="""\
Usage: python3 solution.py LOGFILE [THRESHOLD]   (THRESHOLD defaults to 5)

Find IPs that had at least THRESHOLD failed password attempts AND also logged in successfully (any Accepted line). For each one, sorted by IP, print an ALERT line in the shape below, using the username from that IP's FIRST Accepted line.

The checker runs it with auth.log, auth.log 9, and auth.log 10.""",
        shape="ALERT <ip> had <n> failed logins then logged in as <user>",
        hint="Two compiled regexes (failed and accepted), a Counter for failures, a dict for first user per IP. Loop over the accepted IPs at the end and apply the threshold.",
        solution="""\
import re
import sys
from collections import Counter

if len(sys.argv) < 2:
    print("usage: solution.py LOGFILE [THRESHOLD]", file=sys.stderr)
    sys.exit(1)

logfile = sys.argv[1]
threshold = int(sys.argv[2]) if «len(sys.argv) > 2» else 5

fail_re = re.compile(r"Failed password for «(?:invalid user )?»\\S+ from (\\S+)")
ok_re = re.compile(r"Accepted \\S+ for (\\S+) from (\\S+)")

fails = «Counter()»
first_user = {}
with open(logfile) as f:
    for line in f:
        m = fail_re.search(line)
        if m:
            fails[m.«group(1)»] += 1
            continue
        m = ok_re.search(line)
        if m:
            user, ip = m.«groups()»
            first_user.«setdefault(ip, user)»

for ip in sorted(first_user):
    if fails[ip] «>=» threshold:
        print(f"ALERT {ip} had {fails[ip]} failed logins then logged in as {first_user[ip]}")
""",
        blanks=[
            B("Write the condition that is true when a THRESHOLD argument was given.",
              "`sys.argv` is a list[str]: the script name, then each argument. With LOGFILE and THRESHOLD it has 3 items, so `len(sys.argv) > 2` means THRESHOLD was passed. Reading sys.argv[2] without checking would raise IndexError.",
              hint="Compare the length of sys.argv to 2.",
              alts=["len(sys.argv) >= 3"]),
            B("Write an optional, non capturing group for the words 'invalid user ' (with the trailing space).",
              "`(?:...)` groups without capturing, and the `?` after it makes the whole group optional. That one pattern handles both failed line shapes, and the IP stays group 1 because the new group does not count.",
              hint="(?: then the two words and a space, then ) and a ? to make it optional.",
              wrong={"(invalid user )?": "Close, and it would match, but a plain ( ) captures, so the IP becomes group 2 and group(1) returns 'invalid user ' or None. Use (?: ) for a group that does not capture."}),
            B("What do you start fails as, so every IP starts at 0?",
              "A `Counter()` returns 0 for keys it has not seen, so `fails[ip] += 1` works on the very first failure, and `fails[ip]` is 0 for IPs that never failed. A plain dict would raise KeyError in both places.",
              wrong={"{}": "A plain dict raises KeyError the first time fails[ip] += 1 runs on a new IP. Use the class that starts every key at 0."}),
            B("Which Match method returns the text of the first capture group?",
              "`m.group(1)` returns a str, the IP captured by `(\\S+)`. `m.group(0)` would be the whole matched text.",
              wrong={"group(0)": "group(0) is the entire match, not the IP. The IP is the first capture group."}),
            B("Which Match method returns every capture group as a tuple?",
              "`m.groups()` returns a tuple like ('deploy', '203.0.113.50'), and `user, ip = ...` unpacks it in one line."),
            B("Store user for ip only if ip is not already in the dict.",
              "`first_user.setdefault(ip, user)` sets the value only when the key is missing, so the first login wins. 192.0.2.200 logs in as admin and later as backup, an account it planted; plain assignment would report backup, the last one.",
              hint="A dict method whose name means 'set this as the default'."),
            B("Which comparison means 'at least threshold'?",
              "`>=` includes the threshold itself. The checker runs with threshold 9, and 192.0.2.200 has exactly 9 failures, so `>` would miss it. Off by one errors in alert thresholds are a classic detection bug.",
              wrong={">": "That leaves out an IP sitting exactly at the threshold. 'At least' includes it."}),
        ],
        note="Many failures then a success from the same IP is the classic compromised account signal. Next steps to mention: disable the account, kill its sessions, reset the credential, then review everything it did after login (here, it created a second account called backup).",
        cases=[
            {"args": ["auth.log"], "expect": lambda: ans_final(5)},
            {"args": ["auth.log", "9"], "expect": lambda: ans_final(9)},
            {"args": ["auth.log", "10"], "expect": lambda: ans_final(10)},
        ],
    ),
]

# ----------------------------------------------------------------------------
# The secure code review drills
# ----------------------------------------------------------------------------

PY_PRELUDE = '''\
import os
import sys


def expect(cond, ok, fail):
    if cond:
        print("ok   " + ok)
    else:
        print("FAIL " + fail)
        sys.exit(1)


def raises(fn, *kinds):
    try:
        fn()
    except kinds:
        return True
    except Exception:
        return False
    return False

'''

SH_PRELUDE = '''\
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; exit 1; }
'''

SQL_SETUP = """\
import sqlite3
conn = sqlite3.connect(":memory:")
conn.execute("CREATE TABLE users (id INTEGER, username TEXT, role TEXT)")
conn.executemany("INSERT INTO users VALUES (?, ?, ?)",
                 [(1, "alice", "admin"), (2, "bob", "developer"), (3, "carol", "viewer")])
"""

ORDERS_BLOCK = """\
ORDERS = {
    1001: {"owner": "alice", "item": "keyboard", "total": 89.00},
    1002: {"owner": "bob", "item": "monitor", "total": 219.00},
}
"""

REVIEWS = [
    dict(
        id=24, slug="hardcoded_secret", title="Hardcoded API key", cwe="CWE-798",
        name="Hardcoded credentials",
        context="A billing client sends an API key with every request. This file lives in the company's git repo.",
        code='''\
BILLING_API_KEY = "sk_live_EXAMPLEnotarealkey0000"


def auth_headers():
    return {"Authorization": "Bearer " + BILLING_API_KEY}
''',
        lines=[1],
        spot_hint="Which line would you hate to see in a public repo?",
        names=["hardcod", "hard-cod", "hard cod", "secret", "credential", "api key", "key in", "cwe-798", "cwe 798", "798", "embedded", "leak", "plaintext key", "plain text key"],
        explain="The live key is part of the source code, so everyone who can read the code can use it: every developer, every fork, the CI system, and anyone who gets the repo later. Deleting the line does not undo it, because the key stays in git history, where `git log -p` finds it in seconds.",
        attack="An attacker who gets read access to the repo (a stolen laptop, a public fork, a compromised CI job) runs a secret scanner like the one you built in drill 20, finds sk_live_, and starts making charges on your account.",
        fix='''\
import os


def auth_headers():
    api_key = os.«environ.get»("BILLING_API_KEY")
    if «not api_key»:
        raise RuntimeError("BILLING_API_KEY is not set")
    return {"Authorization": "Bearer " + api_key}
''',
        blanks=[
            B("Read the BILLING_API_KEY environment variable, getting None if it is unset. (os.____)",
              "`os.environ.get(name)` returns the value as a str, or None when it is unset. `os.environ[name]` raises KeyError instead, which is also fine. Either way the key now lives outside the code, set at deploy time.",
              hint="environ is a dict like object. Use its get method.",
              alts=["getenv"]),
            B("Write the condition that catches a missing OR empty key.",
              "`not api_key` is True for both None and an empty string. Failing loudly at startup beats quietly sending requests with no key, or worse, falling back to a hardcoded default.",
              alts=['api_key is None or api_key == ""', 'api_key in (None, "")'],
              wrong={"api_key is None": "That misses an empty string. A variable set to nothing would slip through. not api_key catches both."}),
        ],
        harness='''\
os.environ["BILLING_API_KEY"] = "test-key-123"
h = auth_headers()
expect(h == {"Authorization": "Bearer test-key-123"}, "the key now comes from the environment", "the header should use the env var, got %r" % (h,))
os.environ["BILLING_API_KEY"] = ""
expect(raises(auth_headers, RuntimeError), "an empty key raises RuntimeError", "an empty key should raise RuntimeError")
del os.environ["BILLING_API_KEY"]
expect(raises(auth_headers, RuntimeError), "a missing key raises RuntimeError", "a missing key should raise RuntimeError")
''',
        forbid=["sk_live"],
        note="Rotate first, because the key is already exposed. Then move it out of the code: environment variables set at deploy time, or better a secrets manager such as AWS Secrets Manager or Vault. Fail loudly when the key is missing instead of falling back to a default. Then stop the next one: gitleaks or trufflehog as a pre-commit hook and in CI.",
    ),
    dict(
        id=25, slug="sql_injection", title="SQL injection", cwe="CWE-89",
        name="SQL injection",
        context="This helper looks up a user for the login page. username is whatever was typed into the form.",
        code='''\
import sqlite3


def find_user(conn, username):
    cur = conn.cursor()
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    cur.execute(query)
    return cur.fetchall()
''',
        lines=[6, 7],
        spot_hint="Find the line where user input meets the SQL text.",
        names=["sql", "cwe-89", "cwe 89", "89"],
        explain="The f-string pastes the username into the SQL text before the database parses it, so the database cannot tell which parts you wrote and which parts the user typed. A quote in the input ends the string early, and whatever follows becomes part of the query.",
        attack="An attacker types ' OR '1'='1 as the username. Here is your function running for real against a small users table:",
        setup=SQL_SETUP,
        demo='''\
print("find_user(conn, 'bob') returns:")
print("    " + repr(find_user(conn, "bob")))
payload = "' OR '1'='1"
print("find_user(conn, " + repr(payload) + ") returns:")
print("    " + repr(find_user(conn, payload)))
print("The query the database actually ran:")
print("    SELECT id, username, role FROM users WHERE username = '' OR '1'='1'")
''',
        fix='''\
import sqlite3


def find_user(conn, username):
    cur = conn.cursor()
    query = "SELECT id, username, role FROM users WHERE username = «?»"
    cur.execute(query, «(username,)»)
    return cur.fetchall()
''',
        blanks=[
            B("What placeholder does sqlite3 use for a value? (no quotes around it)",
              "`?` marks a slot that the database fills with data after it has parsed the SQL. Because the structure is fixed before the value arrives, the value can never become SQL. There are no quotes around it; the driver handles that.",
              hint="A single punctuation mark that asks a question.",
              wrong={"'?'": "Drop the quotes. With quotes it is just a string containing a question mark, not a placeholder.",
                     "%s": "%s is the placeholder for psycopg2 and MySQL drivers. sqlite3 uses a different symbol."}),
            B("Pass the value as the second argument to execute. It has to be a tuple, even with one item.",
              "`(username,)` is a one item tuple; the trailing comma is what makes it a tuple. `(username)` is just the string in parentheses, and sqlite3 would treat each character as a separate value and raise an error.",
              hint="Parentheses, the variable, and a trailing comma.",
              alts=["[username]"],
              wrong={"(username)": "So close. Without a trailing comma, (username) is just a string in parentheses. Add the comma to make it a tuple.",
                     "username": "execute wants a sequence of values. A bare string would be read one character per placeholder."}),
        ],
        harness='''\
rows = find_user(conn, "bob")
expect(rows == [(2, "bob", "developer")], "find_user(conn, 'bob') still returns bob's row", "a normal lookup should return bob's row, got %r" % (rows,))
rows = find_user(conn, "' OR '1'='1")
expect(rows == [], "the payload returns no rows: it is treated as an odd username, not as SQL", "the payload still returned rows: %r" % (rows,))
rows = find_user(conn, "o'brien")
expect(rows == [], "a name with an apostrophe no longer breaks the query", "o'brien should simply return no rows")
''',
        note="Parameterized queries are the fix, not escaping and not input filtering. Say why in one sentence: the query and the data travel separately, so the database never parses user input as SQL. ORMs parameterize for you until someone reaches for raw SQL or string formatting, so that is where to look in code review. One catch worth mentioning: table and column names cannot be parameters, so those need an allowlist.",
    ),
    dict(
        id=26, slug="reflected_xss", title="Reflected XSS", cwe="CWE-79",
        name="Reflected cross-site scripting (XSS)",
        context="A search page echoes the search term back to the user. q comes straight from the URL: /search?q=red+shoes. count comes from the database as an int.",
        code='''\
def render_search(q, count):
    heading = f"<h1>Results for {q}</h1>"
    box = f'<input name="q" value="{q}">'
    summary = f"<p>{count} products matched.</p>"
    return heading + box + summary
''',
        lines=[2, 3],
        spot_hint="count is an int from the database. Follow q, which comes from the URL.",
        names=["xss", "cross site script", "cross-site script", "cross site", "cross-site", "cwe-79", "cwe 79", "79", "script injection", "html injection"],
        explain="The search term goes into the HTML without encoding, so the browser cannot tell your markup from the attacker's. A term containing <script> becomes a real script running on your domain, with access to the page and any cookies not marked HttpOnly. The value attribute is a second injection point: a double quote closes the attribute early.",
        attack="The attacker sends a victim a link like /search?q=<script>...</script>. Here is the page your function builds:",
        demo='''\
attack = "<script>alert(document.cookie)</script>"
print("render_search(" + repr(attack) + ", 0) returns:")
print("    " + render_search(attack, 0))
attack2 = '" autofocus onfocus="alert(1)'
print("render_search(" + repr(attack2) + ", 0) returns:")
print("    " + render_search(attack2, 0))
''',
        fix='''\
import html


def render_search(q, count):
    heading = f"<h1>Results for {«html.escape(q)»}</h1>"
    box = f'<input name="q" value="{«html.escape(q)»}">'
    summary = f"<p>{count} products matched.</p>"
    return heading + box + summary
''',
        blanks=[
            B("Encode q for the HTML body, using the html module.",
              "`html.escape(q)` returns a str with & < > \" and ' replaced by entities like &lt;, so the browser shows those characters as text instead of parsing them as tags.",
              hint="The html module has a function that escapes text.",
              wrong={"escape(q)": "Close. The function lives in the html module, so call it as html.escape(q).",
                     "q": "That is the original bug: q goes in raw."}),
            B("Now the attribute. Which call makes q safe inside value=\"...\"?",
              "The same `html.escape(q)` works, because quote=True is the default, and that turns \" into &quot;. That is what stops an attacker from closing the value attribute and adding an event handler like onfocus.",
              alts=["html.escape(q, quote=True)"],
              wrong={"html.escape(q, quote=False)": "quote=False leaves double quotes alone, so the attacker can still close the attribute. The default is what you want here."}),
        ],
        harness='''\
out = render_search("red shoes", 3)
expect("Results for red shoes" in out and 'value="red shoes"' in out, "normal searches render unchanged", "normal output changed: %r" % out)
out = render_search("<script>alert(1)</script>", 0)
expect("<script>" not in out, "<script> now shows as text instead of running", "the raw <script> tag is still in the page: %r" % out)
out = render_search('" autofocus onfocus="alert(1)', 0)
expect('" autofocus' not in out, "a double quote can no longer break out of value=\\"...\\"", "the attribute is still injectable: %r" % out)
out = render_search("Tom & Jerry", 1)
expect("Tom &amp; Jerry" in out, "& is encoded as &amp;", "expected & to be encoded as &amp;")
''',
        note="Encode on output, for the context you are writing into: HTML body and attributes get HTML encoding, while JavaScript strings and URLs each need their own encoding. Real apps use a template engine that autoescapes, like Jinja2, so in code review the finding is usually the spot that turned it off: |safe, Markup(), innerHTML or dangerouslySetInnerHTML. Mention Content-Security-Policy and HttpOnly cookies as defense in depth, not as the fix.",
    ),
    dict(
        id=27, slug="command_injection", title="Command injection (Python)", cwe="CWE-78",
        name="OS command injection",
        context="An internal support tool counts the lines in a log file. The filename comes from a form field.",
        code='''\
import subprocess


def count_lines(filename):
    result = subprocess.run(f"wc -l {filename}", shell=True, capture_output=True, text=True)
    return int(result.stdout.split()[0])
''',
        lines=[5],
        spot_hint="Look for a shell.",
        names=["command", "os command", "shell", "cwe-78", "cwe 78", "78", "rce", "remote code", "code execution"],
        explain="With shell=True, the whole string goes to /bin/sh, and the shell treats ; && | $( ) and backticks as instructions. The filename is pasted into that string, so a filename can smuggle in a second command, which then runs with the app's permissions.",
        attack="The attacker submits app.log; touch pwned.txt as the filename. Here is your function running for real (touch just creates an empty file, standing in for anything worse):",
        setup='''\
with open("app.log", "w") as f:
    f.write("one\\ntwo\\nthree\\n")
''',
        demo='''\
print("count_lines('app.log') returns:", count_lines("app.log"))
payload = "app.log; touch pwned.txt"
print("count_lines(" + repr(payload) + ") returns:", count_lines(payload))
print("Does pwned.txt exist now?", os.path.exists("pwned.txt"))
''',
        fix='''\
import subprocess


def count_lines(filename):
    result = subprocess.run(«["wc", "-l", filename]», capture_output=True, text=True)
    if result.«returncode» != 0:
        return None
    return int(result.stdout.split()[0])
''',
        blanks=[
            B("Write the command as a list, so no shell is involved.",
              "In list form, Python runs wc directly with exactly these arguments, and there is no shell to interpret ; or $( ). The whole payload reaches wc as one strange filename, wc says no such file, and nothing else runs. Bonus point in an interview: put \"--\" before the filename so a name like --help cannot be read as an option.",
              hint='Square brackets: "wc", then "-l", then the variable.',
              alts=['["wc", "-l", "--", filename]', "['wc', '-l', filename]", "['wc', '-l', '--', filename]"],
              wrong={'f"wc -l {filename}"': "Without shell=True that string would be treated as the program name, so it fails. Split it into a list: program first, then each argument."}),
            B("Which CompletedProcess attribute holds the exit code?",
              "`result.returncode` is an int, 0 for success. wc exits nonzero when the file does not exist, so checking it lets you return None instead of crashing on empty output."),
        ],
        harness='''\
expect(count_lines("app.log") == 3, "count_lines('app.log') still returns 3", "a normal file should return 3")
try:
    count_lines("app.log; touch pwned.txt")
except Exception:
    pass
expect(not os.path.exists("pwned.txt"), "the ; payload no longer runs a second command", "pwned.txt was created, so the injected command ran")
try:
    count_lines("$(touch pwned2.txt)")
except Exception:
    pass
expect(not os.path.exists("pwned2.txt"), "$( ) is just characters in a filename now", "pwned2.txt was created, so command substitution ran")
r = count_lines("does_not_exist.log")
expect(r is None, "a missing file returns None instead of crashing", "expected None for a missing file, got %r" % (r,))
''',
        forbid=["shell=True", "os.system", "os.popen"],
        note="Say it plainly: with a list of arguments there is no shell, so shell metacharacters are just characters. If you truly need shell features, quote each value with shlex.quote, but the list form is the default answer. Also mention least privilege: the tool should run as a user that cannot do much even if something slips through.",
    ),
    dict(
        id=28, slug="bash_eval", title="Command injection (Bash)", cwe="CWE-78", lang="bash",
        name="Command injection through eval",
        context="A teammate's helper script counts matches in a file. A web hook runs it, with PATTERN taken from the request.",
        code='''\
#!/usr/bin/env bash
# usage: count.sh PATTERN FILE
pattern=$1
file=$2
eval "grep -c $pattern $file"
''',
        lines=[5],
        spot_hint="Which line hands text to the shell to run as code?",
        names=["eval", "command", "injection", "shell", "cwe-78", "78", "quot", "word split", "argument"],
        explain="eval takes a string and runs it as bash code. pattern is pasted into that string unquoted, so anything in it that looks like bash, such as ; or $( ), runs as a command. Even without eval, the unquoted variables would split a two word pattern into two separate arguments.",
        attack="Here is the script running for real, first with a normal two word pattern, then with a pattern that carries its own command:",
        demo=r'''
printf 'Failed password for root\nAccepted password for bob\nFailed password for admin\n' > auth.log
echo 'bash count.sh "Failed password" auth.log prints:'
bash subject.sh "Failed password" auth.log 2>&1 | sed 's/^/    /'
echo "bash count.sh 'x auth.log; touch pwned.txt; echo' auth.log prints:"
bash subject.sh 'x auth.log; touch pwned.txt; echo' auth.log 2>&1 | sed 's/^/    /'
if [[ -e pwned.txt ]]; then echo "Does pwned.txt exist now? yes"; else echo "Does pwned.txt exist now? no"; fi
''',
        fix='''\
#!/usr/bin/env bash
# usage: count.sh PATTERN FILE
pattern="$1"
file="$2"
grep -c «--» «"$pattern" "$file"»
''',
        blanks=[
            B("What marks the end of options, so a pattern starting with - is not read as a flag?",
              "`--` tells grep that everything after it is a pattern or a filename, never an option. Without it, a PATTERN like --version or -f/etc/passwd would change what grep does. That is called argument injection.",
              hint="Two dashes."),
            B("Pass the pattern and the file to grep, each as exactly one argument.",
              "Double quotes keep each value as a single argument with no word splitting and no glob expansion, so Failed password stays one pattern, and a ; is just a character to search for. With eval gone, nothing in the values is ever run as code.",
              hint="Both variables, each in double quotes.",
              alts=['"${pattern}" "${file}"'],
              wrong={"$pattern $file": "Unquoted, Failed password splits into two arguments. Wrap each variable in double quotes.",
                     "'$pattern' '$file'": "Single quotes stop expansion completely, so grep would search for the literal text $pattern. Use double quotes."}),
        ],
        harness=r'''
printf 'Failed password for root\nAccepted password for bob\nFailed password for admin\n' > auth.log
out=$(bash subject.sh "Failed password" auth.log 2>&1)
if [[ "$out" == "2" ]]; then pass "a two word pattern stays one argument (count is 2)"; else fail "expected 2 for \"Failed password\", got: $out"; fi
bash subject.sh 'x auth.log; touch pwned.txt; echo' auth.log >/dev/null 2>&1
if [[ ! -e pwned.txt ]]; then pass "the ; payload no longer runs a command"; else fail "pwned.txt was created, so the injected command ran"; fi
bash subject.sh '$(touch pwned2.txt)' auth.log >/dev/null 2>&1
if [[ ! -e pwned2.txt ]]; then pass "\$( ) in the pattern is just text"; else fail "pwned2.txt was created, so command substitution ran"; fi
out=$(bash subject.sh --version auth.log 2>&1)
if [[ "$out" == "0" ]]; then pass "a pattern like --version is searched for, not run as an option"; else fail "--version was treated as an option: $out"; fi
''',
        forbid=["eval"],
        note="Treat eval as a red flag in any code review. Quote every variable expansion unless you have a specific reason not to, put -- before user supplied arguments, and validate input against an allowlist when you can. ShellCheck catches unquoted variables automatically, so suggest running it in CI.",
    ),
    dict(
        id=29, slug="idor", title="IDOR on an orders API", cwe="CWE-639",
        name="Insecure direct object reference (IDOR)",
        context="GET /api/orders/<order_id> returns one order. current_user comes from the logged in session; order_id comes from the URL.",
        code=ORDERS_BLOCK + '''\


def get_order(current_user, order_id):
    order = ORDERS.get(order_id)
    if order is None:
        raise LookupError("no such order")
    return order
''',
        lines=[11, 7, 8, 9, 10],
        spot_hint="current_user is passed in. Where is it ever used?",
        spot_note="Any line in the function counts here, because the bug is something missing: nothing between fetching the order (line 8) and returning it (line 11) asks whether it belongs to current_user.",
        names=["idor", "insecure direct", "direct object", "authoriz", "access control", "bola", "broken object", "cwe-639", "639", "cwe-862", "862", "cwe-284", "284", "horizontal", "privilege"],
        explain="The function never uses current_user, so any logged in user can read any order just by changing the number in the URL. That is broken authorization: the app checks who you are, but never checks whether this object is yours. OWASP ranks broken access control as the top web risk, and IDOR is its most common form.",
        attack="alice is logged in and asks for her order, then changes the URL from 1001 to 1002:",
        demo='''\
print("get_order('alice', 1001) returns:", get_order("alice", 1001))
print("get_order('alice', 1002) returns:", get_order("alice", 1002))
print("Order 1002 belongs to bob.")
''',
        fix=ORDERS_BLOCK + '''\


def get_order(current_user, order_id):
    order = ORDERS.get(order_id)
    if order is None «or» order[«"owner"»] «!=» current_user:
        raise LookupError("no such order")
    return order
''',
        blanks=[
            B("Combine the two conditions: the order is missing OR it is not yours.",
              "`or` short circuits: when order is None, Python never evaluates the second half, so order[\"owner\"] cannot crash on None. Order matters here, so the None check goes first.",
              wrong={"and": "With and, a real order that belongs to someone else makes the first half False, so the whole condition is False and the order is returned. Either problem should raise."}),
            B("Which key says who owns the order? (include the quotes)",
              "`order[\"owner\"]` returns the str username stored with the order. In a real app this is the owner_id column.",
              alts=["'owner'"]),
            B("Which operator means 'is not the same user'?",
              "`!=` compares values. Avoid `is not` here: `is` checks whether two names point to the very same object in memory, which is not the same as two strings being equal.",
              strict=True,
              wrong={"is not": "is not checks object identity, not equality. Two equal strings can be different objects. Use the not equal operator."}),
        ],
        harness='''\
o = get_order("alice", 1001)
expect(o["item"] == "keyboard", "alice can still read her own order", "alice should get order 1001")
expect(raises(lambda: get_order("alice", 1002), LookupError), "alice asking for bob's order gets 'no such order'", "alice could still read bob's order 1002")
expect(raises(lambda: get_order("bob", 9999), LookupError), "a missing order still raises LookupError", "order 9999 should raise LookupError")
expect(get_order("bob", 1002)["item"] == "monitor", "bob can read his own order", "bob should get order 1002")
''',
        note="Raising the same not found error for both cases is deliberate: a 404 for someone else's order means an attacker cannot even learn which IDs exist. In a real app, scope the query itself (SELECT ... WHERE id = ? AND owner_id = ?) so there is no code path that forgets the check. Random UUIDs make IDs harder to guess, but they are not access control. To test for IDOR, log in as two users and swap object IDs between their requests; Burp's Autorize extension automates exactly that.",
    ),
    dict(
        id=30, slug="path_traversal", title="Path traversal", cwe="CWE-22",
        name="Path traversal",
        context="A download endpoint serves files from the reports folder: /download?name=q3.txt. name comes from the URL.",
        code='''\
import os

REPORTS = os.path.realpath("reports")


def read_report(name):
    path = os.path.join(REPORTS, name)
    with open(path) as f:
        return f.read()
''',
        lines=[7, 8],
        spot_hint="Follow name from the URL to the filesystem. What stops it from leaving the folder?",
        names=["traversal", "path", "directory", "lfi", "local file", "cwe-22", "cwe 22", "dot dot", "../"],
        explain="Nothing stops name from climbing out of the folder with ../, so ../../etc/passwd reads files the app never meant to serve. There is a second, sneakier hole: if name is an absolute path like /etc/passwd, os.path.join throws REPORTS away completely and returns name as is.",
        attack="The attacker asks for ../secret.txt, then for an absolute path. Here is your function running for real:",
        setup='''\
os.makedirs("reports", exist_ok=True)
os.makedirs("reports_old", exist_ok=True)
with open("reports/q3.txt", "w") as f:
    f.write("Q3 revenue: up 4 percent")
with open("secret.txt", "w") as f:
    f.write("DB_PASSWORD=Summer2026!")
with open("reports_old/notes.txt", "w") as f:
    f.write("old notes, not for download")
''',
        demo='''\
print("read_report('q3.txt') returns:", repr(read_report("q3.txt")))
print("read_report('../secret.txt') returns:", repr(read_report("../secret.txt")))
print("read_report(<absolute path to secret.txt>) returns:", repr(read_report(os.path.abspath("secret.txt"))))
''',
        fix='''\
import os

REPORTS = os.path.realpath("reports")


def read_report(name):
    path = os.path.«realpath»(os.path.join(REPORTS, name))
    if not path.«startswith»(REPORTS + «os.sep»):
        raise ValueError("path escapes the reports folder")
    with open(path) as f:
        return f.read()
''',
        blanks=[
            B("Which os.path function resolves .. and symlinks into the real absolute path?",
              "`os.path.realpath(p)` returns the canonical path: .. segments collapsed and symlinks followed. You must canonicalize before checking, otherwise reports/../secret.txt still starts with reports/. abspath collapses .. too, but it does not follow symlinks, so a symlink inside reports could still point outside.",
              hint="REPORTS on line 3 already uses it."),
            B("Which str method checks the beginning of the path?",
              "`path.startswith(prefix)` returns a bool. After canonicalizing, any path inside the folder has to begin with the folder's own path."),
            B("What goes on the end of REPORTS, so a sibling folder like reports_old cannot pass? (an attribute of the os module)",
              "Without a trailing separator, /srv/reports_old/notes.txt starts with /srv/reports and passes the check. Adding `os.sep` (the / on Mac and Linux) means only paths inside the folder match.",
              hint="The path separator, from the os module.",
              alts=['"/"', "'/'"],
              wrong={'""': "With nothing on the end, reports_old/notes.txt still starts with .../reports and gets through. Add the path separator."}),
        ],
        harness='''\
expect(read_report("q3.txt").startswith("Q3"), "read_report('q3.txt') still works", "the normal report should still be readable")
expect(raises(lambda: read_report("../secret.txt"), ValueError, PermissionError), "../secret.txt is refused", "../secret.txt was not refused with ValueError")
expect(raises(lambda: read_report(os.path.abspath("secret.txt")), ValueError, PermissionError), "an absolute path is refused", "an absolute path to secret.txt was not refused")
expect(raises(lambda: read_report("../reports_old/notes.txt"), ValueError, PermissionError), "the sibling folder reports_old is refused", "../reports_old/notes.txt got through: check the end of your prefix")
''',
        note="Canonicalize, then check, then open. Filtering the raw string for ../ fails against encodings like ..%2f, against absolute paths, and against symlinks. In Python 3.9+, Path(...).resolve().is_relative_to(base) does the same job. Best of all, do not take paths from users at all: look files up by an ID, or map allowed names to files.",
    ),
    dict(
        id=31, slug="insecure_deserialization", title="Insecure deserialization", cwe="CWE-502",
        name="Insecure deserialization",
        context="The app keeps user preferences in a cookie and loads them on every request. The cookie comes straight from the browser, so the user controls every byte of it.",
        code='''\
import base64
import pickle


def load_prefs(cookie_value):
    raw = base64.b64decode(cookie_value)
    return pickle.loads(raw)


def save_prefs(prefs):
    return base64.b64encode(pickle.dumps(prefs)).decode()
''',
        lines=[7],
        spot_hint="Which line turns attacker controlled bytes back into Python objects?",
        names=["deserial", "pickle", "cwe-502", "502", "rce", "remote code", "code execution", "unsafe load", "untrusted data"],
        explain="pickle does not just store data; it stores instructions for rebuilding objects, and those instructions can call any importable function while loading. Whoever controls the bytes handed to pickle.loads controls what code runs. A cookie is fully attacker controlled, so this is remote code execution.",
        attack="The attacker builds their own pickle whose rebuild step calls os.system with a command of their choice, base64 encodes it, and sets it as their cookie. The server runs the command the moment it calls load_prefs. Nothing else in your code has to be wrong.",
        fix='''\
import base64
import json


def load_prefs(cookie_value):
    raw = base64.b64decode(cookie_value)
    prefs = json.«loads»(raw)
    if not «isinstance(prefs, dict)»:
        raise ValueError("prefs must be a JSON object")
    return prefs


def save_prefs(prefs):
    return base64.b64encode(json.«dumps»(prefs).encode()).decode()
''',
        blanks=[
            B("Which json function parses a str or bytes? (load or loads)",
              "`json.loads(raw)` returns only dicts, lists, strings, numbers, booleans and None. JSON has no way to describe code or arbitrary objects, so parsing it cannot run anything.",
              wrong={"load": "load expects a file object. raw is bytes in memory, so use the one ending in s, for string."}),
            B("Write a check that prefs is a dict.",
              "`isinstance(prefs, dict)` returns a bool. Safe parsing is step one; step two is checking the shape you got, because valid JSON can still be a list, a number, or a dict full of surprise keys.",
              hint="isinstance(value, type)",
              alts=["type(prefs) is dict", "type(prefs) == dict"]),
            B("Which json function turns prefs into a str?",
              "`json.dumps(prefs)` returns a str, and `.encode()` turns it into bytes for base64. dumps and loads are a pair, just like pickle's."),
        ],
        harness='''\
import base64 as _b64
import pickle as _pk
c = save_prefs({"theme": "dark", "lang": "en"})
expect(load_prefs(c) == {"theme": "dark", "lang": "en"}, "preferences still round trip", "save then load should give the same dict back")
expect(raises(lambda: load_prefs(_b64.b64encode(b"[1, 2, 3]").decode()), ValueError), "valid JSON with the wrong shape is rejected", "a JSON list should raise ValueError")
blob = _b64.b64encode(_pk.dumps({"theme": "dark"})).decode()
expect(raises(lambda: load_prefs(blob), ValueError), "a pickle blob is rejected instead of being loaded", "a pickle cookie was accepted")
''',
        forbid=["pickle", "yaml.load("],
        note="Never deserialize untrusted data with a format that can rebuild arbitrary objects: Python pickle, yaml.load without SafeLoader, Java ObjectInputStream, PHP unserialize, .NET BinaryFormatter. Use a data only format like JSON and validate the shape after parsing. If the client must carry state, sign it (an HMAC, or itsdangerous in Flask) so tampering is detected.",
    ),
    dict(
        id=32, slug="password_hashing", title="Weak password hashing", cwe="CWE-916",
        name="Weak password hashing",
        context="Signup stores a hash of the user's password, and login checks it.",
        code='''\
import hashlib


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def check_password(password, stored):
    return hash_password(password) == stored
''',
        lines=[5, 9],
        spot_hint="Which hash algorithm is it, and what would make two users' hashes differ?",
        spot_note="Both lines count. Line 5 is the big one: fast, unsalted MD5. Line 9 compares secrets with ==, which can leak timing.",
        names=["md5", "weak hash", "weak", "unsalted", "salt", "fast hash", "password stor", "cwe-916", "916", "cwe-328", "328", "cwe-759", "759", "rainbow", "crack", "brute", "timing"],
        explain="Three problems. MD5 is fast, so a GPU can try billions of guesses per second. There is no salt, so every user with the same password gets the same hash, and one precomputed table cracks them all at once. And == on secrets can leak timing information, because it stops at the first character that differs.",
        attack="The attacker steals the users table. Here is how your function behaves:",
        demo='''\
import time
print("hash_password('Summer2026!') for user 1:", hash_password("Summer2026!"))
print("hash_password('Summer2026!') for user 2:", hash_password("Summer2026!"))
start = time.time()
for i in range(200000):
    hash_password("guess%d" % i)
print("200,000 guesses took %.2f seconds on this machine, in plain Python." % (time.time() - start))
''',
        fix='''\
import hashlib
import hmac
import os
import secrets

ITERATIONS = 600000


def hash_password(password):
    salt = «os.urandom(16)»
    digest = hashlib.«pbkdf2_hmac»("sha256", password.encode(), salt, ITERATIONS)
    return salt.hex() + ":" + digest.hex()


def check_password(password, stored):
    salt_hex, digest_hex = stored.split(":")
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), ITERATIONS)
    return hmac.«compare_digest»(digest.hex(), digest_hex)
''',
        blanks=[
            B("Generate 16 random bytes for the salt, using the os module.",
              "`os.urandom(16)` returns 16 bytes from the operating system's secure random source. A fresh salt per user means identical passwords get different hashes, so precomputed tables are useless. The salt is not a secret; it is stored right next to the hash.",
              hint="The os function that reads bytes from the operating system's random source. Pass it 16.",
              alts=["secrets.token_bytes(16)"],
              wrong={'b"salt"': "A fixed salt is the same for every user, so it does not stop precomputed tables. Use random bytes."}),
            B("Which hashlib function is the slow, salted, standard library password hash?",
              "`hashlib.pbkdf2_hmac(name, password, salt, iterations)` returns bytes. It runs the hash hundreds of thousands of times, so each guess costs an attacker real time. OWASP recommends 600,000 iterations for SHA-256. argon2id or bcrypt are better still if you can install packages.",
              hint="PBKDF2, with HMAC.",
              wrong={"sha256": "SHA-256 is still fast, and speed is the problem. You want the function that repeats a hash many times with a salt."}),
            B("Which hmac function compares two secrets in constant time?",
              "`hmac.compare_digest(a, b)` returns a bool, and it takes the same time no matter where the inputs differ, so response timing leaks nothing. Use it for passwords, tokens and signatures.",
              hint="compare, then the word for a hash output."),
        ],
        harness='''\
h1 = hash_password("Summer2026!")
h2 = hash_password("Summer2026!")
expect(h1 != h2, "the same password now hashes differently each time (salted)", "two hashes of the same password were identical, so there is no random salt")
expect(len(h1) > 40, "the stored value is no longer a bare 32 character MD5", "the stored value still looks like MD5")
expect(check_password("Summer2026!", h1) is True, "the right password still logs in", "the right password was rejected")
expect(check_password("summer2026!", h1) is False, "a wrong password is rejected", "a wrong password was accepted")
''',
        note="Passwords need a slow, salted, purpose built hash: argon2id or bcrypt first, PBKDF2 when you only have the standard library. 'SHA-256 is secure' is the trap answer: it is a great hash, but it is fast, and fast is exactly what a password cracker wants. If you find an old MD5 table in an audit, the migration answer is to rehash each user at their next login, or wrap the old hashes right away (PBKDF2 of the MD5).",
    ),
    dict(
        id=33, slug="csrf_token", title="Broken CSRF protection", cwe="CWE-352",
        name="Broken CSRF protection (weak random and a missing token check)",
        context="The form that changes the account email is protected by a CSRF token stored in the user's session.",
        code='''\
import random


def new_csrf_token(session):
    session["csrf"] = str(random.randint(100000, 999999))
    return session["csrf"]


def verify_csrf(session, form):
    return form.get("csrf") == session.get("csrf")
''',
        lines=[5, 10],
        spot_hint="Look at where the token comes from, then at what happens when nobody sent one.",
        spot_note="Both lines count. Line 5 makes a guessable token; line 10 lets a request with no token at all pass.",
        names=["csrf", "xsrf", "cross site request", "cross-site request", "random", "predictable", "weak random", "insecure random", "cwe-352", "352", "cwe-330", "330", "cwe-338", "338", "none", "missing token", "timing"],
        explain="Two real bugs. The token comes from random, which is not built for security: its outputs can be predicted from earlier ones, and there are only 900,000 possible values anyway. Worse, if the session has no token yet and the forged form sends none, both sides are None, and None == None is True, so the check passes with no token at all.",
        attack="Here is what your functions do:",
        demo='''\
print("A token looks like:", new_csrf_token({}))
print("verify_csrf(session_with_no_token, form_with_no_token) returns:", verify_csrf({}, {}))
''',
        fix='''\
import hmac
import secrets


def new_csrf_token(session):
    session["csrf"] = secrets.«token_urlsafe(32)»
    return session["csrf"]


def verify_csrf(session, form):
    expected = session.get("csrf")
    supplied = form.get("csrf")
    if «not expected or not supplied»:
        return False
    return hmac.«compare_digest»(expected, supplied)
''',
        blanks=[
            B("Which secrets function returns a random, URL safe token string? Ask for 32 bytes.",
              "`secrets.token_urlsafe(32)` returns a str built from 32 random bytes, about 43 characters. The secrets module uses the operating system's secure random source; the random module is a predictable generator meant for simulations and games.",
              hint="token_ then a word meaning safe to put in a URL.",
              alts=["token_hex(32)", "token_urlsafe()"],
              wrong={"token_urlsafe(4)": "4 bytes is far too short to resist guessing. Use 32."}),
            B("Write the condition that fails closed when either token is missing or empty.",
              "`not expected or not supplied` is True for None and for empty strings on either side. Security checks should fail closed: when something is missing, the answer is no.",
              alts=["not supplied or not expected", "not (expected and supplied)"],
              wrong={"expected is None or supplied is None": "That misses empty strings. If both sides are \"\", the request still passes. not x catches None and \"\" together."}),
            B("Which hmac function compares the tokens in constant time?",
              "`hmac.compare_digest(a, b)` takes the same time however many characters match, so an attacker cannot recover the token one character at a time by timing responses."),
        ],
        harness='''\
s = {}
t1 = new_csrf_token(s)
t2 = new_csrf_token({})
expect(len(t1) >= 32 and t1 != t2, "tokens are long and unpredictable", "tokens should be at least 32 characters and differ each time, got %r" % (t1,))
expect(verify_csrf(s, {"csrf": t1}) is True, "a matching token passes", "a matching token was rejected")
expect(verify_csrf(s, {"csrf": "wrong"}) is False, "a wrong token fails", "a wrong token passed")
expect(verify_csrf({}, {}) is False, "no token on either side fails", "missing tokens on both sides still passed")
expect(verify_csrf({"csrf": ""}, {"csrf": ""}) is False, "empty tokens fail", "empty tokens passed")
expect(verify_csrf(s, {}) is False, "a form with no token fails", "a form with no token passed")
''',
        forbid=["import random", "random.randint", "random.choice"],
        note="In an interview, explain what CSRF actually is: the browser automatically attaches the victim's cookies to a request that another site triggered, so the server needs proof that the request came from its own page. That proof is an unpredictable token tied to the session (or a double submit cookie), with SameSite=Lax or Strict cookies as a second layer. Frameworks handle all of this, so in code review look for views that opted out, like Django's @csrf_exempt.",
    ),
    dict(
        id=34, slug="ssrf_allowlist", title="SSRF allowlist bypass", cwe="CWE-918",
        name="Server-side request forgery (SSRF) through a bypassable URL check",
        context="A webhook tester fetches any URL the user enters. To block SSRF, it is only supposed to allow the partner's API.",
        code='''\
def is_allowed(url):
    return url.startswith("https://api.partner.example")
''',
        lines=[2],
        spot_hint="What other URLs also start with that exact text?",
        names=["ssrf", "server side", "server-side", "cwe-918", "918", "allowlist", "allow list", "bypass", "url valid", "url pars", "validation"],
        explain="startswith checks text, not where the request will actually go. https://api.partner.example.evil.net starts with the allowed text but is a host the attacker owns. https://api.partner.example@169.254.169.254/ passes too: everything before the @ is treated as a username, so the real host is the cloud metadata address, which can hand out credentials.",
        attack="Here is your check against three URLs:",
        demo='''\
for u in ["https://api.partner.example/hooks",
          "https://api.partner.example.evil.net/hooks",
          "https://api.partner.example@169.254.169.254/latest/meta-data/"]:
    print("is_allowed(" + repr(u) + ") returns", is_allowed(u))
''',
        fix='''\
from urllib.parse import urlparse

ALLOWED_HOSTS = {"api.partner.example"}


def is_allowed(url):
    parts = «urlparse»(url)
    return parts.«scheme» == "https" and parts.«hostname» «in» ALLOWED_HOSTS
''',
        blanks=[
            B("Which urllib.parse function splits a URL into scheme, host, path and so on?",
              "`urlparse(url)` returns a ParseResult with attributes like scheme, hostname, port and path. Parsing first means you compare the host the request will really go to, instead of guessing from the text.",
              hint="It is imported on line 1."),
            B("Which attribute holds https or http?",
              "`parts.scheme` is the protocol as a lowercase str. Pinning it to https also blocks file:// and gopher://, two classic SSRF tricks."),
            B("Which attribute holds just the host, lowercased, with no port and no username?",
              "`parts.hostname` returns the host lowercased, with any user:password@ and :port stripped off. `parts.netloc` keeps those pieces, so the @ trick and an explicit :443 would confuse the check.",
              wrong={"netloc": "netloc keeps user@ and :port, so the comparison breaks on those. You want the attribute that is only the host."}),
            B("Which operator checks membership in the ALLOWED_HOSTS set?",
              "`in` on a set is an exact, fast membership test. Exact is the point: no prefix, suffix or substring matching on hosts, ever."),
        ],
        harness='''\
expect(is_allowed("https://api.partner.example/hooks") is True, "the real partner URL is allowed", "the partner URL should be allowed")
expect(is_allowed("https://API.Partner.example:443/hooks") is True, "uppercase and an explicit port are still allowed", "an uppercase host with :443 should be allowed")
expect(is_allowed("https://api.partner.example.evil.net/hooks") is False, "a lookalike domain is blocked", "api.partner.example.evil.net got through")
expect(is_allowed("https://api.partner.example@169.254.169.254/latest/meta-data/") is False, "the user@host trick is blocked", "the user@host trick got through")
expect(is_allowed("http://api.partner.example/hooks") is False, "plain http is blocked", "http should be blocked")
expect(is_allowed("https://evil.net/?next=https://api.partner.example") is False, "the allowed host hidden in a query string is blocked", "a query string trick got through")
''',
        note="Even a perfect host check is only layer one. DNS can point an allowed name at an internal IP, and a redirect can send the request somewhere else after the check. A full answer: resolve the host and block private, loopback and link local ranges (169.254.169.254 is the cloud metadata service), disable redirects or recheck every hop, and on AWS require IMDSv2 so a simple GET cannot pull credentials.",
    ),
]

# ----------------------------------------------------------------------------
# Code review in Java (drills 35 to 44)
# ----------------------------------------------------------------------------

JAVA_IMPORTS = """\
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.sql.*;
import java.util.*;
"""

JAVA_CHECK = """\
class Check {
    interface Body {
        void run() throws Exception;
    }

    static void expect(boolean cond, String ok, String fail) {
        if (cond) {
            System.out.println("ok   " + ok);
        } else {
            System.out.println("FAIL " + fail);
            System.exit(1);
        }
    }

    @SafeVarargs
    static boolean raises(Body body, Class<? extends Throwable>... kinds) {
        try {
            body.run();
        } catch (Throwable t) {
            for (Class<? extends Throwable> k : kinds) {
                if (k.isInstance(t)) {
                    return true;
                }
            }
            return false;
        }
        return false;
    }
}
"""

# A stand in database: it records exactly what JDBC hands it.
JAVA_FAKE_DB = r'''
class FakeDb {
    String lastSql = "";
    String lastParam = null;
    private final String[][] users = {{"1", "alice", "admin"}, {"2", "bob", "developer"}, {"3", "carol", "viewer"}};

    interface Handler {
        Object call(Object self, java.lang.reflect.Method m, Object[] a) throws Throwable;
    }

    @SuppressWarnings("unchecked")
    private <T> T proxy(Class<T> type, Handler h) {
        return (T) java.lang.reflect.Proxy.newProxyInstance(FakeDb.class.getClassLoader(), new Class<?>[] {type},
            (self, m, a) -> {
                if (m.getName().equals("toString") && a == null) return "FakeDb";
                if (m.getName().equals("hashCode") && a == null) return System.identityHashCode(self);
                if (m.getName().equals("equals") && a != null && a.length == 1) return self == a[0];
                return h.call(self, m, a);
            });
    }

    private static Object other(java.lang.reflect.Method m) {
        if (m.getName().equals("close")) return null;
        if (m.getName().equals("isClosed")) return false;
        throw new UnsupportedOperationException("the practice database does not support " + m.getName() + "()");
    }

    Connection connection() {
        return proxy(Connection.class, (self, m, a) -> {
            if (m.getName().equals("createStatement") && a == null) return statement();
            if (m.getName().equals("prepareStatement") && a != null && a.length == 1) return prepared((String) a[0]);
            return other(m);
        });
    }

    private ResultSet evaluate(String sql) {
        java.util.regex.Matcher match = java.util.regex.Pattern.compile("WHERE username = '([^']*)'$").matcher(sql);
        return results(match.find() ? match.group(1) : null);
    }

    private Statement statement() {
        return proxy(Statement.class, (self, m, a) -> {
            if (m.getName().equals("executeQuery") && a != null && a.length == 1) {
                lastSql = (String) a[0];
                lastParam = null;
                return evaluate(lastSql);
            }
            return other(m);
        });
    }

    private static int holes(String sql) {
        int n = 0;
        for (char c : sql.replaceAll("'[^']*'", "").toCharArray()) {
            if (c == '?') n++;
        }
        return n;
    }

    private PreparedStatement prepared(String sql) {
        lastSql = sql;
        int holes = holes(sql);
        Map<Integer, Object> params = new HashMap<>();
        return proxy(PreparedStatement.class, (self, m, a) -> {
            String name = m.getName();
            if (name.equals("setString") || name.equals("setObject")) {
                int index = (Integer) a[0];
                if (index < 1) throw new SQLException("parameter index " + index + " is out of range (JDBC counts from 1)");
                if (index > holes) throw new SQLException("parameter index " + index + " is out of range: the SQL has " + holes + " placeholder(s) outside quotes");
                params.put(index, a[1]);
                lastParam = String.valueOf(a[1]);
                return null;
            }
            if (name.equals("executeQuery")) {
                if (a != null && a.length > 0) throw new SQLException("on a PreparedStatement, call executeQuery() with no arguments");
                if (holes == 0) return evaluate(sql);
                if (!params.containsKey(1)) throw new SQLException("no value was bound for parameter 1");
                return results(String.valueOf(params.get(1)));
            }
            return other(m);
        });
    }

    private ResultSet results(String name) {
        List<String[]> rows = new ArrayList<>();
        for (String[] u : users) {
            if (name == null || u[1].equals(name)) rows.add(u);
        }
        int[] pos = {-1};
        return proxy(ResultSet.class, (self, m, a) -> {
            if (m.getName().equals("next")) {
                pos[0]++;
                return pos[0] < rows.size();
            }
            if (m.getName().equals("getString")) {
                String[] row = rows.get(pos[0]);
                if (a[0] instanceof Integer) return row[(Integer) a[0] - 1];
                String col = (String) a[0];
                if (col.equals("id")) return row[0];
                if (col.equals("username")) return row[1];
                if (col.equals("role")) return row[2];
                throw new SQLException("no column named " + col);
            }
            return other(m);
        });
    }
}
'''

JAVA_GADGET = r'''
class Gadget implements Serializable {
    private static final long serialVersionUID = 1L;

    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        Files.write(Paths.get("pwned.txt"), "gadget code ran".getBytes(StandardCharsets.UTF_8));
    }

    static String encode() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(new Gadget());
        }
        return Base64.getEncoder().encodeToString(bytes.toByteArray());
    }
}
'''

JAVA_ORDERS = r'''import java.util.*;

class OrderService {
    static class Order {
        final String owner;
        final String item;

        Order(String owner, String item) {
            this.owner = owner;
            this.item = item;
        }
    }

    static final Map<Integer, Order> ORDERS = Map.of(
        1001, new Order("alice", "keyboard"),
        1002, new Order("bob", "monitor"));

'''

JAVA_REVIEWS = [
    dict(
        id=35, slug="java_hardcoded_secret", title="Hardcoded API key (Java)", cwe="CWE-798",
        name="Hardcoded credentials",
        context="A Spring service sends an API key with every billing request. This class lives in the company's git repo.",
        code=r'''import java.util.Map;

class BillingClient {
    private static final String BILLING_API_KEY = "sk_live_EXAMPLEnotarealkey0000";

    static Map<String, String> authHeaders() {
        return Map.of("Authorization", "Bearer " + BILLING_API_KEY);
    }
}
''',
        lines=[4],
        spot_hint="Which line would you hate to see in a public repo?",
        names=["hardcod", "hard-cod", "hard cod", "secret", "credential", "api key", "key in", "cwe-798", "cwe 798", "798", "embedded", "leak"],
        explain="The live key is part of the source code, so everyone who can read the repo can use it, and deleting the line later does not remove it from git history. Compiling does not hide it either: string constants sit in the .class file as plain text, so anyone holding the jar can pull the key out with the strings command.",
        attack="An attacker who gets the repo or the jar runs a secret scanner, finds sk_live_, and starts making charges on your account. There is nothing to run here; reading the code is the whole attack.",
        fix=r'''import java.util.Map;

class BillingClient {
    static Map<String, String> authHeaders() {
        String apiKey = «System.getenv»("BILLING_API_KEY");
        if («apiKey == null || apiKey.isEmpty()») {
            throw new IllegalStateException("BILLING_API_KEY is not set");
        }
        return Map.of("Authorization", "Bearer " + apiKey);
    }
}
''',
        blanks=[
            B("Which System method reads an environment variable?",
              "`System.getenv(name)` returns the value as a String, or null when it is not set. In Spring you would usually inject it instead, with `@Value(\"${BILLING_API_KEY}\")` or a properties class, but either way the value comes from the environment at deploy time, not from the code.",
              hint="System.get... with env in the name."),
            B("Write the condition that catches a missing OR empty key.",
              "`apiKey == null || apiKey.isEmpty()` covers both. The order matters: `||` stops as soon as the left side is true, so isEmpty() is never called on null. Flip them and a missing key throws NullPointerException instead of your clear message.",
              hint="A null check first, then an empty check, joined with ||.",
              alts=["apiKey == null || apiKey.isBlank()", "apiKey == null || apiKey.length() == 0"],
              wrong={"apiKey == null": "That misses an empty string. A variable set to nothing would slip through. Add an isEmpty() check after the null check.",
                     "apiKey.isEmpty() || apiKey == null": "Order matters: calling isEmpty() on null throws NullPointerException before the null check runs. Check null first."}),
        ],
        runs=[{"BILLING_API_KEY": "test-key-123", "DRILL_CASE": "set"},
              {"BILLING_API_KEY": "", "DRILL_CASE": "empty"},
              {"DRILL_CASE": "missing"}],
        harness=r'''String drillCase = System.getenv("DRILL_CASE");
if (drillCase.equals("set")) {
    Map<String, String> h = BillingClient.authHeaders();
    Check.expect(h.equals(Map.of("Authorization", "Bearer test-key-123")), "the key now comes from the environment", "the header should use the env var, got " + h);
} else if (drillCase.equals("empty")) {
    Check.expect(Check.raises(BillingClient::authHeaders, IllegalStateException.class), "an empty key throws IllegalStateException", "an empty key should throw IllegalStateException");
} else {
    Check.expect(Check.raises(BillingClient::authHeaders, IllegalStateException.class), "a missing key throws IllegalStateException", "a missing key should throw IllegalStateException");
}
''',
        forbid=["sk_live"],
        note="Rotate first, because the key is already exposed. Then move it out of the code: environment variables or Spring config injected at deploy time, or better a secrets manager (AWS Secrets Manager, Vault, Spring Cloud Config with encryption). Watch application.properties and application.yml in code review too; they get committed with real passwords all the time. Then stop the next one with gitleaks or trufflehog in a pre-commit hook and in CI.",
    ),
    dict(
        id=36, slug="java_sql_injection", title="SQL injection (JDBC)", cwe="CWE-89",
        name="SQL injection",
        context="A repository method looks up a user for the login page. username is whatever was typed into the form.",
        code=r'''import java.sql.*;
import java.util.*;

class UserRepo {
    static List<String> findUser(Connection conn, String username) throws SQLException {
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT id, username, role FROM users WHERE username = '" + username + "'");
        List<String> rows = new ArrayList<>();
        while (rs.next()) {
            rows.add(rs.getString("username"));
        }
        return rows;
    }
}
''',
        lines=[7, 6],
        spot_hint="Find the line where user input meets the SQL text.",
        names=["sql", "cwe-89", "cwe 89", "89"],
        explain="String concatenation pastes the username into the SQL text before the database parses it, so the database cannot tell which parts you wrote and which parts the user typed. A quote in the input ends the string early, and whatever follows becomes part of the query.",
        attack="An attacker types ' OR '1'='1 as the username. Here is your method running for real against a small stand in database that records exactly what JDBC sends it:",
        demo=r'''FakeDb db = new FakeDb();
Connection conn = db.connection();
System.out.println("findUser(conn, \"bob\") returns " + UserRepo.findUser(conn, "bob"));
String payload = "' OR '1'='1";
System.out.println("findUser(conn, \"" + payload + "\") returns " + UserRepo.findUser(conn, payload));
System.out.println("The SQL your code sent to the database:");
System.out.println("    " + db.lastSql);
''',
        fix=r'''import java.sql.*;
import java.util.*;

class UserRepo {
    static List<String> findUser(Connection conn, String username) throws SQLException {
        PreparedStatement st = conn.«prepareStatement»("SELECT id, username, role FROM users WHERE username = «?»");
        st.«setString(1, username)»;
        ResultSet rs = st.executeQuery();
        List<String> rows = new ArrayList<>();
        while (rs.next()) {
            rows.add(rs.getString("username"));
        }
        return rows;
    }
}
''',
        blanks=[
            B("Which Connection method creates a statement that takes placeholders?",
              "`conn.prepareStatement(sql)` returns a PreparedStatement. The database gets the SQL with its placeholders first, and the values are bound afterward, so they can never change the structure of the query. Spring's JdbcTemplate and JPA do exactly this under the hood when you pass parameters.",
              hint="It prepares the statement before any values arrive.",
              wrong={"createStatement": "createStatement gives a plain Statement with no parameters, which is the bug. You want the one that takes the SQL with placeholders up front."}),
            B("What placeholder goes where the username was? (no quotes around it)",
              "`?` marks a slot for a value, with no quotes; the driver handles that. Every JDBC driver uses ?, whatever the database underneath.",
              hint="A single punctuation mark that asks a question.",
              wrong={"'?'": "Drop the quotes. With quotes it is just a string containing a question mark, not a placeholder."}),
            B("Bind username to the first placeholder.",
              "`st.setString(1, username)` binds the value to the first ?. JDBC positions count from 1, not 0, which is the classic JDBC gotcha.",
              hint="A setter for a String, with the placeholder's position first.",
              alts=["setObject(1, username)"],
              wrong={"setString(0, username)": "JDBC parameter positions count from 1, not 0.",
                     "setString(username)": "setString also needs the position of the ? it fills: setString(1, username)."}),
        ],
        harness=r'''FakeDb db = new FakeDb();
Connection conn = db.connection();
List<String> rows = UserRepo.findUser(conn, "bob");
Check.expect(rows.equals(List.of("bob")), "findUser(conn, \"bob\") still returns bob", "a normal lookup should return [bob], got " + rows);
String payload = "' OR '1'='1";
rows = UserRepo.findUser(conn, payload);
Check.expect(!db.lastSql.contains(payload), "the payload never reaches the SQL text", "the payload was pasted into the SQL: " + db.lastSql);
Check.expect(rows.isEmpty(), "the payload returns no rows: it is treated as an odd username", "the payload returned rows: " + rows);
Check.expect(payload.equals(db.lastParam), "the payload travels separately, as a bound parameter", "expected the input to be bound with setString");
''',
        java_extra=JAVA_FAKE_DB,
        note="Parameterize, do not escape. In Spring code review, look for concatenation inside JdbcTemplate.query, @Query strings built with + or ${}, and JPA createQuery or createNativeQuery calls with input glued in; JPQL injection is SQL injection with extra steps. Named parameters like :username are just as safe as ?. Column names and ORDER BY directions cannot be parameters, so map those through an allowlist.",
    ),
    dict(
        id=37, slug="java_reflected_xss", title="Reflected XSS (Java)", cwe="CWE-79",
        name="Reflected cross-site scripting (XSS)",
        context="A servlet builds the search results page by hand. q comes straight from the URL: /search?q=red+shoes. count comes from the database as an int.",
        code=r'''class SearchPage {
    static String render(String q, int count) {
        String heading = "<h1>Results for " + q + "</h1>";
        String box = "<input name=\"q\" value=\"" + q + "\">";
        String summary = "<p>" + count + " products matched.</p>";
        return heading + box + summary;
    }
}
''',
        lines=[3, 4],
        spot_hint="count is an int from the database. Follow q, which comes from the URL.",
        names=["xss", "cross site script", "cross-site script", "cross site", "cross-site", "cwe-79", "cwe 79", "79", "script injection", "html injection"],
        explain="The search term goes into the HTML without encoding, so the browser cannot tell your markup from the attacker's. A term containing <script> becomes a real script on your domain. The value attribute is a second injection point: a double quote closes the attribute early.",
        attack="The attacker sends a victim a link with a script in q. Here is the page your method builds:",
        demo=r'''String attack = "<script>alert(document.cookie)</script>";
System.out.println("With q = " + attack + " the page is:");
System.out.println("    " + SearchPage.render(attack, 0));
String attack2 = "\" autofocus onfocus=\"alert(1)";
System.out.println("With q = " + attack2 + " the page is:");
System.out.println("    " + SearchPage.render(attack2, 0));
''',
        fix=r'''class SearchPage {
    static String escapeHtml(String s) {
        return s.replace(«"&"», "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace(«"\""», "&quot;")
                .replace("'", "&#x27;");
    }

    static String render(String q, int count) {
        String heading = "<h1>Results for " + «escapeHtml(q)» + "</h1>";
        String box = "<input name=\"q\" value=\"" + escapeHtml(q) + "\">";
        String summary = "<p>" + count + " products matched.</p>";
        return heading + box + summary;
    }
}
''',
        blanks=[
            B("Which character has to be escaped FIRST? Write it as a Java string.",
              "`\"&\"` goes first because every replacement after it adds an &. If < became &lt; first, the & step would then turn it into &amp;lt;, and the page would show the literal text &lt;. In Java, String.replace swaps every occurrence (unlike JavaScript), so one call per character is enough.",
              hint="The character that starts every HTML entity.",
              wrong={'"<"': "If < goes first, the & step later turns its &lt; into &amp;lt;. And with & missing from the chain, a bare & is never encoded."}),
            B("Which character has to be escaped so q cannot break out of value=\"...\"? Write it as a Java string literal.",
              "`\"\\\"\"` is a double quote inside a Java string, escaped with a backslash. Encoding it as &quot; stops an attacker from closing the value attribute and adding an event handler like onfocus.",
              hint="A double quote, escaped with a backslash, inside double quotes."),
            B("Encode q before it goes into the heading.",
              "`escapeHtml(q)` returns the encoded copy. Every place untrusted text lands in HTML needs it, which is why real apps rely on a template engine that does it automatically.",
              wrong={"q": "That is the original bug: q goes in raw."}),
        ],
        harness=r'''String out = SearchPage.render("red shoes", 3);
Check.expect(out.contains("Results for red shoes") && out.contains("value=\"red shoes\""), "normal searches render unchanged", "normal output changed: " + out);
out = SearchPage.render("<script>alert(1)</script>", 0);
Check.expect(!out.contains("<script>"), "<script> now shows as text instead of running", "the raw <script> tag is still in the page: " + out);
out = SearchPage.render("\" autofocus onfocus=\"alert(1)", 0);
Check.expect(!out.contains("\" autofocus"), "a double quote can no longer break out of value=\"...\"", "the attribute is still injectable: " + out);
out = SearchPage.render("Tom & Jerry & Co", 1);
Check.expect(out.contains("Tom &amp; Jerry &amp; Co"), "every & is encoded as &amp;", "expected each & to become &amp;: " + out);
''',
        note="In real Java apps you do not hand roll this. Thymeleaf's th:text escapes for you, so the finding is th:utext; in JSP, <c:out> escapes and a bare ${param.q} does not. When you do need to encode by hand, the OWASP Java Encoder (Encode.forHtml, Encode.forHtmlAttribute, Encode.forJavaScript) picks the right encoding per context. Add a Content-Security-Policy as defense in depth, not as the fix.",
    ),
    dict(
        id=38, slug="java_command_injection", title="Command injection (Java)", cwe="CWE-78",
        name="OS command injection",
        context="An internal support tool counts the lines in a log file. The filename comes from a form field.",
        code=r'''import java.io.*;

class LineCounter {
    static int countLines(String filename) throws Exception {
        Process p = Runtime.getRuntime().exec(new String[] {"sh", "-c", "wc -l " + filename});
        String out = new String(p.getInputStream().readAllBytes()).trim();
        p.waitFor();
        return Integer.parseInt(out.split("\\s+")[0]);
    }
}
''',
        lines=[5],
        spot_hint="Look for a shell.",
        names=["command", "os command", "shell", "cwe-78", "cwe 78", "78", "rce", "remote code", "code execution"],
        explain="The command is handed to sh -c as one string, so the shell treats ; && | $( ) and backticks inside filename as instructions. Any second command smuggled in runs with the app's permissions.",
        attack="The attacker submits app.log; touch pwned.txt as the filename. Here is your method running for real (touch just creates an empty file, standing in for anything worse):",
        setup=r'''Files.write(Paths.get("app.log"), Arrays.asList("one", "two", "three"));
''',
        demo=r'''System.out.println("countLines(\"app.log\") returns " + LineCounter.countLines("app.log"));
String payload = "app.log; touch pwned.txt";
System.out.println("countLines(\"" + payload + "\") returns " + LineCounter.countLines(payload));
System.out.println("Does pwned.txt exist now? " + Files.exists(Paths.get("pwned.txt")));
''',
        fix=r'''import java.io.*;

class LineCounter {
    static Integer countLines(String filename) throws Exception {
        Process p = new «ProcessBuilder»(«"wc", "-l", filename»).start();
        String out = new String(p.getInputStream().readAllBytes()).trim();
        if (p.«waitFor()» != 0) {
            return null;
        }
        return Integer.parseInt(out.split("\\s+")[0]);
    }
}
''',
        blanks=[
            B("Which class builds a process from a program name and separate arguments?",
              "`new ProcessBuilder(...)` takes the program and each argument separately and starts the program directly, with no shell in between. It is the Java equivalent of Python's subprocess.run with a list.",
              hint="A builder for processes."),
            B("List the program and its arguments, one per string.",
              "Each string becomes exactly one argument, so the whole payload reaches wc as one strange filename, wc says no such file, and nothing else runs. Bonus point in an interview: put \"--\" before the filename so a name like --help cannot be read as an option.",
              hint='Three items: "wc", then "-l", then the variable.',
              alts=['"wc", "-l", "--", filename']),
            B("Which Process method waits for it to finish and returns the exit code?",
              "`p.waitFor()` blocks until the program exits, then returns its exit code as an int, 0 for success. wc exits nonzero when the file does not exist, so you return null instead of trying to parse empty output.",
              strict=True,
              wrong={"exitValue()": "exitValue() throws IllegalThreadStateException if the process has not finished yet. waitFor() waits first, then returns the code."}),
        ],
        harness=r'''Object r = null;
try { r = LineCounter.countLines("app.log"); } catch (Exception e) { r = e; }
Check.expect(Integer.valueOf(3).equals(r), "countLines(\"app.log\") still returns 3", "a normal file should return 3, got " + r);
try { LineCounter.countLines("app.log; touch pwned.txt"); } catch (Exception e) { }
Check.expect(!Files.exists(Paths.get("pwned.txt")), "the ; payload no longer runs a second command", "pwned.txt was created, so the injected command ran");
try { LineCounter.countLines("$(touch pwned2.txt)"); } catch (Exception e) { }
Check.expect(!Files.exists(Paths.get("pwned2.txt")), "$( ) is just characters in a filename now", "pwned2.txt was created, so command substitution ran");
try { r = LineCounter.countLines("does_not_exist.log"); } catch (Exception e) { r = e; }
Check.expect(r == null, "a missing file returns null instead of crashing", "expected null for a missing file, got " + r);
''',
        forbid=['"sh"', '"-c"', "bash", "Runtime.getRuntime"],
        note="Runtime.exec with a single string is a trap of its own: Java splits it on spaces without a shell, so it is not injectable through ; but it does mangle arguments with spaces. The real danger is any sh -c or cmd /c wrapper with input glued in. Prefer ProcessBuilder with separate arguments, put -- before user values, validate against an allowlist where you can, and run the service with least privilege.",
    ),
    dict(
        id=39, slug="java_idor", title="IDOR on an orders API (Java)", cwe="CWE-639",
        name="Insecure direct object reference (IDOR)",
        context="A Spring controller for GET /api/orders/{orderId} calls getOrder. currentUser comes from the authenticated session; orderId comes from the URL.",
        code=JAVA_ORDERS + r'''    static Order getOrder(String currentUser, int orderId) {
        Order order = ORDERS.get(orderId);
        if (order == null) {
            throw new NoSuchElementException("no such order");
        }
        return order;
    }
}
''',
        lines=[23, 18, 19, 20, 21, 22],
        spot_hint="currentUser is passed in. Where is it ever used?",
        spot_note="Any line in getOrder counts, because the bug is something missing: nothing between fetching the order (line 19) and returning it (line 23) checks that it belongs to currentUser.",
        names=["idor", "insecure direct", "direct object", "authoriz", "access control", "bola", "broken object", "cwe-639", "639", "cwe-862", "862", "cwe-284", "284", "horizontal", "privilege"],
        explain="The method never uses currentUser, so any logged in user can read any order just by changing the number in the URL. That is broken authorization: Spring Security checked who you are, but nothing checks whether this object is yours.",
        attack="alice is logged in and asks for her order, then changes the URL from 1001 to 1002:",
        demo=r'''System.out.println("getOrder(\"alice\", 1001) returns the " + OrderService.getOrder("alice", 1001).item);
System.out.println("getOrder(\"alice\", 1002) returns the " + OrderService.getOrder("alice", 1002).item + ", which is bob's order");
''',
        fix=JAVA_ORDERS + r'''    static Order getOrder(String currentUser, int orderId) {
        Order order = ORDERS.get(orderId);
        if (order == null «||» «!order.owner.equals(currentUser)») {
            throw new NoSuchElementException("no such order");
        }
        return order;
    }
}
''',
        blanks=[
            B("Join the two conditions: the order is missing OR it is not yours.",
              "`||` short circuits: when order is null, Java never evaluates the right side, so order.owner cannot throw NullPointerException. Put the null check first.",
              wrong={"&&": "With &&, a real order that belongs to someone else makes the left side false, so the whole condition is false and the order is returned. Either problem should throw.",
                     "|": "A single | evaluates both sides, so when order is null, order.owner throws NullPointerException. || stops as soon as the left side is true."}),
            B("Write the check that the order does NOT belong to currentUser.",
              "`!order.owner.equals(currentUser)` compares the text of the two strings. In Java, `!=` on objects compares references, so two equal usernames that arrived as different String objects (one from the database, one from the session) would look different, and real owners would be locked out, or worse, a check written the other way round would let strangers in.",
              hint="Strings in Java are compared with a method, not an operator.",
              alts=["!currentUser.equals(order.owner)", "!Objects.equals(order.owner, currentUser)"],
              wrong={"order.owner != currentUser": "In Java, != on Strings compares object references, not text. Equal usernames can be different objects. Use !order.owner.equals(currentUser)."}),
        ],
        harness=r'''String alice = new String("alice");
OrderService.Order o = null;
try { o = OrderService.getOrder(alice, 1001); } catch (Exception e) { }
Check.expect(o != null && o.item.equals("keyboard"), "alice can still read her own order", "alice should get order 1001");
Check.expect(Check.raises(() -> OrderService.getOrder(alice, 1002), NoSuchElementException.class), "alice asking for bob's order gets 'no such order'", "alice could still read bob's order 1002");
Check.expect(Check.raises(() -> OrderService.getOrder(new String("bob"), 9999), NoSuchElementException.class), "a missing order still throws NoSuchElementException", "order 9999 should throw NoSuchElementException");
o = null;
try { o = OrderService.getOrder(new String("bob"), 1002); } catch (Exception e) { }
Check.expect(o != null && o.item.equals("monitor"), "bob can read his own order", "bob should get order 1002");
''',
        note="Throwing the same not found error for both cases is deliberate: a 404 for someone else's order means an attacker cannot even learn which IDs exist. In Spring, scope the query itself (findByIdAndOwner, or WHERE id = ? AND owner_id = ?) so no code path forgets the check, or use @PostAuthorize(\"returnObject.owner == authentication.name\"). Random UUIDs make IDs harder to guess, but they are not access control. To test it, log in as two users and swap IDs; Burp's Autorize extension automates that.",
    ),
    dict(
        id=40, slug="java_path_traversal", title="Path traversal (Java)", cwe="CWE-22",
        name="Path traversal",
        context="A download endpoint serves files from the reports folder: /download?name=q3.txt. name comes from the URL.",
        code=r'''import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;

class Reports {
    static final Path REPORTS = Paths.get("reports").toAbsolutePath().normalize();

    static String readReport(String name) throws IOException {
        Path path = REPORTS.resolve(name);
        return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
    }
}
''',
        lines=[9, 10],
        spot_hint="Follow name from the URL to the filesystem. What stops it from leaving the folder?",
        names=["traversal", "path", "directory", "lfi", "local file", "cwe-22", "cwe 22", "dot dot", "../"],
        explain="Nothing stops name from climbing out with ../, so ../../etc/passwd reads files the app never meant to serve. And Path.resolve has the same sneaky behavior as Python's os.path.join: if name is absolute, resolve ignores REPORTS and returns name as is.",
        attack="The attacker asks for ../secret.txt, then for an absolute path. Here is your method running for real:",
        setup=r'''Files.createDirectories(Paths.get("reports"));
Files.createDirectories(Paths.get("reports_old"));
Files.write(Paths.get("reports/q3.txt"), "Q3 revenue: up 4 percent".getBytes(StandardCharsets.UTF_8));
Files.write(Paths.get("secret.txt"), "DB_PASSWORD=Summer2026!".getBytes(StandardCharsets.UTF_8));
Files.write(Paths.get("reports_old/notes.txt"), "old notes, not for download".getBytes(StandardCharsets.UTF_8));
''',
        demo=r'''System.out.println("readReport(\"q3.txt\") returns: " + Reports.readReport("q3.txt"));
System.out.println("readReport(\"../secret.txt\") returns: " + Reports.readReport("../secret.txt"));
String abs = Paths.get("secret.txt").toAbsolutePath().toString();
System.out.println("readReport(<absolute path to secret.txt>) returns: " + Reports.readReport(abs));
''',
        fix=r'''import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;

class Reports {
    static final Path REPORTS = Paths.get("reports").toAbsolutePath().normalize();

    static String readReport(String name) throws IOException {
        Path path = REPORTS.resolve(name).«normalize()»;
        if (!path.«startsWith»(REPORTS)) {
            throw new SecurityException("path escapes the reports folder");
        }
        return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
    }
}
''',
        blanks=[
            B("Which Path method collapses the .. segments?",
              "`normalize()` returns a new Path with . and .. segments resolved, so reports/../secret.txt becomes secret.txt. You must normalize before checking, or the raw path still starts with reports. toRealPath() goes further and follows symlinks, but it requires the file to exist.",
              hint="It makes the path normal."),
            B("Which Path method checks that the path is inside REPORTS?",
              "`path.startsWith(REPORTS)` on a Path compares whole name segments, not characters, so /srv/reports_old does NOT start with /srv/reports. That makes it safer than String.startsWith, which needs the trailing separator trick from the Python version of this drill.",
              hint="Same name as the String method, but called on the Path."),
        ],
        harness=r'''String first = null;
try { first = Reports.readReport("q3.txt"); } catch (Exception e) { }
Check.expect(first != null && first.startsWith("Q3"), "readReport(\"q3.txt\") still works", "the normal report should still be readable");
Check.expect(Check.raises(() -> Reports.readReport("../secret.txt"), SecurityException.class), "../secret.txt is refused", "../secret.txt was not refused with SecurityException");
String abs = Paths.get("secret.txt").toAbsolutePath().toString();
Check.expect(Check.raises(() -> Reports.readReport(abs), SecurityException.class), "an absolute path is refused", "an absolute path to secret.txt was not refused");
Check.expect(Check.raises(() -> Reports.readReport("../reports_old/notes.txt"), SecurityException.class), "the sibling folder reports_old is refused", "../reports_old/notes.txt got through");
''',
        note="Canonicalize, then check, then open. Filtering the raw string for ../ fails against encodings like ..%2f, absolute paths and symlinks. In Spring, watch for @PathVariable or @RequestParam values flowing into new File(...), Paths.get(...) or ResourceLoader. Best of all, do not take paths from users at all: look files up by an ID, or map allowed names to files.",
    ),
    dict(
        id=41, slug="java_deserialization", title="Insecure deserialization (Java)", cwe="CWE-502",
        name="Insecure deserialization",
        context="The app keeps user preferences in a cookie as a serialized Java object and loads it on every request. The cookie comes straight from the browser.",
        code=r'''import java.io.*;
import java.util.*;

class Prefs {
    @SuppressWarnings("unchecked")
    static Map<String, String> loadPrefs(String cookie) throws Exception {
        byte[] raw = Base64.getDecoder().decode(cookie);
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(raw))) {
            return (Map<String, String>) in.readObject();
        }
    }

    static String savePrefs(HashMap<String, String> prefs) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(prefs);
        }
        return Base64.getEncoder().encodeToString(bytes.toByteArray());
    }
}
''',
        lines=[9, 8],
        spot_hint="Which line turns attacker controlled bytes back into Java objects?",
        names=["deserial", "objectinputstream", "readobject", "cwe-502", "502", "rce", "remote code", "code execution", "gadget", "untrusted data"],
        explain="readObject rebuilds whatever class the bytes name, as long as it is on the classpath, and that class's own readObject code runs during the rebuild. The cast to Map only happens afterward, when it is too late. Libraries on a real classpath contain classes that can be chained into 'gadgets' which run commands, so this is remote code execution.",
        attack="Here a stand in Gadget class writes a file from its readObject method, the same way a real gadget chain would run a command. Watch the order of events:",
        demo=r'''HashMap<String, String> prefs = new HashMap<>();
prefs.put("theme", "dark");
System.out.println("loadPrefs(savePrefs({theme=dark})) returns " + Prefs.loadPrefs(Prefs.savePrefs(prefs)));
System.out.println("Now the attacker sends a serialized Gadget instead of a map.");
try {
    Prefs.loadPrefs(Gadget.encode());
} catch (Exception e) {
    System.out.println("loadPrefs threw " + e.getClass().getSimpleName() + " when it cast the result to Map...");
}
System.out.println("...but does pwned.txt exist now? " + Files.exists(Paths.get("pwned.txt")));
''',
        fix=r'''import java.io.*;
import java.util.*;

class Prefs {
    @SuppressWarnings("unchecked")
    static Map<String, String> loadPrefs(String cookie) throws Exception {
        byte[] raw = Base64.getDecoder().decode(cookie);
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(raw))) {
            in.«setObjectInputFilter»(ObjectInputFilter.Config.createFilter("java.util.HashMap;java.util.Map$Entry;java.lang.String;«!*»"));
            return (Map<String, String>) in.readObject();
        }
    }

    static String savePrefs(HashMap<String, String> prefs) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(prefs);
        }
        return Base64.getEncoder().encodeToString(bytes.toByteArray());
    }
}
''',
        blanks=[
            B("Which ObjectInputStream method installs a filter that runs before each class is loaded?",
              "`setObjectInputFilter(filter)` (Java 9+) makes the stream ask the filter about every class before creating it. A rejected class throws InvalidClassException before any of its code runs, which is the whole point.",
              hint="set, then the name of the filter type."),
            B("The pattern already allows the classes a map of strings needs. What goes at the end so EVERY other class is rejected?",
              "`!*` means 'reject anything not matched so far'. Patterns are checked left to right, so the allowed classes match first and everything else, including every gadget class, is rejected. Without it, unlisted classes are 'undecided', and undecided means allowed. Map$Entry is on the list because HashMap's own readObject checks an array of entries; in practice you find the exact list by running your tests with the filter on and reading the REJECTED messages.",
              hint="An exclamation mark means reject; an asterisk matches everything.",
              wrong={"*": "A bare * would ALLOW every class, which is the opposite of what you want. Put ! in front of it to reject."}),
        ],
        harness=r'''HashMap<String, String> prefs = new HashMap<>();
prefs.put("theme", "dark");
prefs.put("lang", "en");
Map<String, String> back = Prefs.loadPrefs(Prefs.savePrefs(prefs));
Check.expect(prefs.equals(back), "preferences still round trip", "save then load should give the same map back");
String gadget = Gadget.encode();
try { Prefs.loadPrefs(gadget); } catch (Exception e) { }
Check.expect(!Files.exists(Paths.get("pwned.txt")), "the gadget is rejected before any of its code runs", "pwned.txt was created, so the gadget's readObject ran");
Check.expect(Check.raises(() -> Prefs.loadPrefs(gadget), InvalidClassException.class), "the filter throws InvalidClassException for anything off the allowlist", "expected InvalidClassException from the filter");
''',
        java_extra=JAVA_GADGET,
        note="The best fix is not using Java serialization for anything a user can touch: send JSON and bind it to a typed DTO with Jackson, and never enable default typing or @JsonTypeInfo with class names. When you must keep serialization, an ObjectInputFilter allowlist is the standard mitigation, and jdk.serialFilter can set one for the whole JVM. Gadget chains in Apache Commons Collections turned this exact pattern into remote code execution in Jenkins, WebLogic and JBoss.",
    ),
    dict(
        id=42, slug="java_password_hashing", title="Weak password hashing (Java)", cwe="CWE-916",
        name="Weak password hashing",
        context="Signup stores a hash of the user's password, and login checks it.",
        code=r'''import java.math.BigInteger;
import java.security.MessageDigest;

class Passwords {
    static String hashPassword(String password) throws Exception {
        byte[] digest = MessageDigest.getInstance("MD5").digest(password.getBytes("UTF-8"));
        return String.format("%032x", new BigInteger(1, digest));
    }

    static boolean checkPassword(String password, String stored) throws Exception {
        return hashPassword(password).equals(stored);
    }
}
''',
        lines=[6, 11],
        spot_hint="Which hash algorithm is it, and what would make two users' hashes differ?",
        spot_note="Both lines count. Line 6 is the big one: fast, unsalted MD5. Line 11 compares secrets with String.equals, which stops at the first different character and can leak timing.",
        names=["md5", "weak hash", "weak", "unsalted", "salt", "fast hash", "password stor", "cwe-916", "916", "cwe-328", "328", "cwe-759", "759", "rainbow", "crack", "brute", "timing"],
        explain="Three problems. MD5 is fast, so a GPU can try billions of guesses per second. There is no salt, so every user with the same password gets the same hash, and one precomputed table cracks them all. And String.equals on secrets can leak timing information.",
        attack="The attacker steals the users table. Here is how your method behaves:",
        demo=r'''System.out.println("hashPassword(\"Summer2026!\") for user 1: " + Passwords.hashPassword("Summer2026!"));
System.out.println("hashPassword(\"Summer2026!\") for user 2: " + Passwords.hashPassword("Summer2026!"));
long start = System.nanoTime();
for (int i = 0; i < 200000; i++) {
    Passwords.hashPassword("guess" + i);
}
System.out.printf("200,000 guesses took %.2f seconds on this machine.%n", (System.nanoTime() - start) / 1e9);
''',
        fix=r'''import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

class Passwords {
    static final int ITERATIONS = 600000;

    static byte[] pbkdf2(String password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, 256);
        return SecretKeyFactory.getInstance(«"PBKDF2WithHmacSHA256"»).generateSecret(spec).getEncoded();
    }

    static String hashPassword(String password) throws Exception {
        byte[] salt = new byte[16];
        new «SecureRandom»().nextBytes(salt);
        Base64.Encoder b64 = Base64.getEncoder();
        return b64.encodeToString(salt) + ":" + b64.encodeToString(pbkdf2(password, salt));
    }

    static boolean checkPassword(String password, String stored) throws Exception {
        String[] parts = stored.split(":");
        byte[] salt = Base64.getDecoder().decode(parts[0]);
        byte[] expected = Base64.getDecoder().decode(parts[1]);
        return MessageDigest.«isEqual»(pbkdf2(password, salt), expected);
    }
}
''',
        blanks=[
            B("Which SecretKeyFactory algorithm name gives PBKDF2 with HMAC SHA-256? (as a Java string)",
              "`\"PBKDF2WithHmacSHA256\"` is the JDK's built in slow, salted password hash. It repeats HMAC-SHA256 600,000 times (the OWASP recommendation), so every guess costs an attacker real time. In a Spring app, BCryptPasswordEncoder or Argon2PasswordEncoder from Spring Security is the usual choice.",
              hint="PBKDF2, With, Hmac, SHA256, written as one word.",
              alts=['"PBKDF2WithHmacSHA512"']),
            B("Which class generates cryptographically secure random bytes?",
              "`new SecureRandom().nextBytes(salt)` fills the array from the operating system's secure source. java.util.Random is a predictable generator: two outputs are enough to work out its seed and every value that follows.",
              hint="Like Random, but secure.",
              wrong={"Random": "java.util.Random is predictable; anyone who sees a couple of its outputs can compute the rest. Use the secure version."}),
            B("Which MessageDigest method compares two byte arrays in constant time?",
              "`MessageDigest.isEqual(a, b)` returns a boolean and checks every byte instead of stopping at the first difference, so response timing leaks nothing. Use it for passwords, tokens and signatures; Arrays.equals and String.equals stop early.",
              hint="is, then the word for equal."),
        ],
        harness=r'''String h1 = Passwords.hashPassword("Summer2026!");
String h2 = Passwords.hashPassword("Summer2026!");
Check.expect(!h1.equals(h2), "the same password now hashes differently each time (salted)", "two hashes of the same password were identical, so there is no random salt");
Check.expect(h1.length() > 40, "the stored value is no longer a bare 32 character MD5", "the stored value still looks like MD5");
Check.expect(Passwords.checkPassword("Summer2026!", h1), "the right password still logs in", "the right password was rejected");
Check.expect(!Passwords.checkPassword("summer2026!", h1), "a wrong password is rejected", "a wrong password was accepted");
''',
        note="Passwords need a slow, salted, purpose built hash: argon2id or bcrypt first (Spring Security's PasswordEncoder implementations), PBKDF2 when you only have the JDK. 'SHA-256 is secure' is the trap answer: it is a great hash, but it is fast, and fast is exactly what a password cracker wants. For an old MD5 table, rehash each user at their next login, or wrap the old hashes right away.",
    ),
    dict(
        id=43, slug="java_csrf_token", title="Broken CSRF protection (Java)", cwe="CWE-352",
        name="Broken CSRF protection (weak random and a missing token check)",
        context="The form that changes the account email is protected by a CSRF token stored in the user's session.",
        code=r'''import java.util.*;

class Csrf {
    static String newToken(Map<String, String> session) {
        String token = String.valueOf(new Random().nextInt(900000) + 100000);
        session.put("csrf", token);
        return token;
    }

    static boolean verify(Map<String, String> session, Map<String, String> form) {
        return Objects.equals(form.get("csrf"), session.get("csrf"));
    }
}
''',
        lines=[5, 11],
        spot_hint="Look at where the token comes from, then at what happens when nobody sent one.",
        spot_note="Both lines count. Line 5 makes a guessable token; line 11 lets a request with no token at all pass, because Objects.equals(null, null) is true.",
        names=["csrf", "xsrf", "cross site request", "cross-site request", "random", "predictable", "weak random", "insecure random", "cwe-352", "352", "cwe-330", "330", "cwe-338", "338", "null", "missing token", "timing"],
        explain="Two real bugs. java.util.Random is a predictable generator, and there are only 900,000 possible tokens anyway. Worse, if the session has no token yet and the forged form sends none, Objects.equals(null, null) returns true, so the check passes with no token at all.",
        attack="Here is what your methods do:",
        demo=r'''System.out.println("A token looks like: " + Csrf.newToken(new HashMap<>()));
System.out.println("verify(session with no token, form with no token) returns " + Csrf.verify(new HashMap<>(), new HashMap<>()));
''',
        fix=r'''import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;

class Csrf {
    static String newToken(Map<String, String> session) {
        byte[] bytes = new byte[32];
        new «SecureRandom»().nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        session.put("csrf", token);
        return token;
    }

    static boolean verify(Map<String, String> session, Map<String, String> form) {
        String expected = session.get("csrf");
        String supplied = form.get("csrf");
        if («expected == null || supplied == null || expected.isEmpty()») {
            return false;
        }
        return MessageDigest.«isEqual»(expected.getBytes(StandardCharsets.UTF_8), supplied.getBytes(StandardCharsets.UTF_8));
    }
}
''',
        blanks=[
            B("Which class generates the random bytes for the token?",
              "`SecureRandom` draws from the operating system's secure source. 32 random bytes, base64url encoded, give a 43 character token nobody can guess.",
              hint="Like Random, but secure.",
              wrong={"Random": "java.util.Random is predictable; seeing a couple of tokens is enough to compute the next ones. Use the secure version."}),
            B("Write the condition that fails closed when a token is missing on either side, or empty.",
              "Null checks first, then the empty check, all joined with ||. Security checks should fail closed: when something is missing, the answer is no. And order matters, because calling isEmpty() on null throws.",
              hint="Two null checks, then expected.isEmpty(), joined with ||.",
              alts=["expected == null || expected.isEmpty() || supplied == null", "supplied == null || expected == null || expected.isEmpty()"],
              wrong={"expected == null || supplied == null": "That misses empty strings. If both sides are \"\", the request still passes. Add expected.isEmpty().",
                     "expected.isEmpty() || expected == null || supplied == null": "Order matters: expected.isEmpty() throws NullPointerException when expected is null. Put the null checks first."}),
            B("Which MessageDigest method compares the token bytes in constant time?",
              "`MessageDigest.isEqual(a, b)` checks every byte instead of stopping at the first difference, so an attacker cannot recover the token one character at a time by timing responses.",
              hint="is, then the word for equal."),
        ],
        harness=r'''Map<String, String> s = new HashMap<>();
String t1 = Csrf.newToken(s);
String t2 = Csrf.newToken(new HashMap<>());
Check.expect(t1.length() >= 32 && !t1.equals(t2), "tokens are long and unpredictable", "tokens should be at least 32 characters and differ each time, got " + t1);
Check.expect(Csrf.verify(s, Map.of("csrf", t1)), "a matching token passes", "a matching token was rejected");
Check.expect(!Csrf.verify(s, Map.of("csrf", "wrong")), "a wrong token fails", "a wrong token passed");
Check.expect(!Csrf.verify(new HashMap<>(), new HashMap<>()), "no token on either side fails", "missing tokens on both sides still passed");
Check.expect(!Csrf.verify(Map.of("csrf", ""), Map.of("csrf", "")), "empty tokens fail", "empty tokens passed");
Check.expect(!Csrf.verify(s, new HashMap<>()), "a form with no token fails", "a form with no token passed");
''',
        forbid=["new Random(", "Math.random"],
        note="In an interview, explain what CSRF is: the browser automatically attaches the victim's cookies to a request that another site triggered, so the server needs proof the request came from its own page. Spring Security does this for you (CsrfFilter with a session or cookie token repository), so in code review the finding is usually http.csrf().disable() on an app that uses cookie sessions. SameSite=Lax or Strict cookies are a strong second layer.",
    ),
    dict(
        id=44, slug="java_ssrf_allowlist", title="SSRF allowlist bypass (Java)", cwe="CWE-918",
        name="Server-side request forgery (SSRF) through a bypassable URL check",
        context="A webhook tester fetches any URL the user enters. To block SSRF, it is only supposed to allow the partner's API.",
        code=r'''class Webhooks {
    static boolean isAllowed(String url) {
        return url.startsWith("https://api.partner.example");
    }
}
''',
        lines=[3],
        spot_hint="What other URLs also start with that exact text?",
        names=["ssrf", "server side", "server-side", "cwe-918", "918", "allowlist", "allow list", "bypass", "url valid", "url pars", "validation"],
        explain="startsWith checks text, not where the request will go. https://api.partner.example.evil.net starts with the allowed text but is a host the attacker owns. https://api.partner.example@169.254.169.254/ passes too: everything before the @ is a username, so the real host is the cloud metadata address, which can hand out credentials.",
        attack="Here is your check against three URLs:",
        demo=r'''String[] urls = {"https://api.partner.example/hooks",
                 "https://api.partner.example.evil.net/hooks",
                 "https://api.partner.example@169.254.169.254/latest/meta-data/"};
for (String u : urls) {
    System.out.println("isAllowed(\"" + u + "\") returns " + Webhooks.isAllowed(u));
}
''',
        fix=r'''import java.net.URI;
import java.net.URISyntaxException;
import java.util.*;

class Webhooks {
    static final Set<String> ALLOWED_HOSTS = Set.of("api.partner.example");

    static boolean isAllowed(String url) {
        try {
            URI uri = new «URI»(url);
            String host = uri.«getHost()»;
            return "https".equals(uri.getScheme()) && host != null && ALLOWED_HOSTS.contains(host.«toLowerCase()»);
        } catch (URISyntaxException e) {
            return false;
        }
    }
}
''',
        blanks=[
            B("Which java.net class parses a URL string into its parts?",
              "`new URI(url)` parses without touching the network and throws URISyntaxException on garbage, which the catch turns into a no. Avoid java.net.URL for checks like this: its equals and hashCode do DNS lookups.",
              hint="Three letters, imported on line 1.",
              wrong={"URL": "new URL() throws MalformedURLException instead, and URL's equals and hashCode do DNS lookups. URI is the parsing class to reach for."}),
            B("Which URI method returns just the host, with no user@ and no :port?",
              "`uri.getHost()` returns only the host name, or null when there is none. getAuthority() would include user@ and :port, so the @ trick and an explicit port would confuse the check.",
              wrong={"getAuthority()": "getAuthority() includes user@ and :port, so the comparison breaks on those. You want only the host."}),
            B("Hosts are case insensitive, but URI keeps the case it was given. Normalize host before the lookup.",
              "`host.toLowerCase()` makes API.Partner.example match the allowlist. Strictly, toLowerCase(Locale.ROOT) is better, because in a Turkish locale I lowercases to a dotless i.",
              alts=["toLowerCase(Locale.ROOT)"]),
        ],
        harness=r'''Check.expect(Webhooks.isAllowed("https://api.partner.example/hooks"), "the real partner URL is allowed", "the partner URL should be allowed");
Check.expect(Webhooks.isAllowed("https://API.Partner.example:443/hooks"), "uppercase and an explicit port are still allowed", "an uppercase host with :443 should be allowed");
Check.expect(!Webhooks.isAllowed("https://api.partner.example.evil.net/hooks"), "a lookalike domain is blocked", "api.partner.example.evil.net got through");
Check.expect(!Webhooks.isAllowed("https://api.partner.example@169.254.169.254/latest/meta-data/"), "the user@host trick is blocked", "the user@host trick got through");
Check.expect(!Webhooks.isAllowed("http://api.partner.example/hooks"), "plain http is blocked", "http should be blocked");
Check.expect(!Webhooks.isAllowed("https://evil.net/?next=https://api.partner.example"), "the allowed host hidden in a query string is blocked", "a query string trick got through");
''',
        note="Even a perfect host check is only layer one. DNS can point an allowed name at an internal IP, and a redirect can send the request elsewhere after the check. A full answer: resolve the host and block private, loopback and link local ranges (169.254.169.254 is the cloud metadata service), turn off redirects in your HTTP client or recheck every hop, and on AWS require IMDSv2 so a simple GET cannot pull credentials.",
    ),
]

# ----------------------------------------------------------------------------
# Code review in JavaScript / Node (drills 45 to 54)
# ----------------------------------------------------------------------------

JS_PRELUDE = r'''const __fs = require("fs");
const __path = require("path");

function expect(cond, ok, fail) {
  if (cond) {
    __fs.writeSync(1, "ok   " + ok + "\n");
  } else {
    __fs.writeSync(1, "FAIL " + fail + "\n");
    process.exit(1);
  }
}

function raises(fn, ...kinds) {
  try {
    fn();
  } catch (err) {
    return kinds.length === 0 || kinds.some((k) => err instanceof k);
  }
  return false;
}
'''

JS_FAKE_DB = r'''function makeDb() {
  const users = [
    { id: 1, username: "alice", role: "admin" },
    { id: 2, username: "bob", role: "developer" },
    { id: 3, username: "carol", role: "viewer" },
  ];
  const fake = { lastSql: "", lastParams: undefined };
  fake.query = (sql, params) => {
    fake.lastSql = sql;
    fake.lastParams = params;
    const holes = (sql.replace(/'[^']*'/g, "").match(/\?/g) || []).length;
    if (holes === 0 && params !== undefined) {
      throw new Error("values were passed, but the SQL has no ? placeholders outside quotes");
    }
    if (holes > 0) {
      if (!Array.isArray(params) || params.length !== holes) {
        throw new Error("expected " + holes + " value(s) in an array, got " + JSON.stringify(params));
      }
      return users.filter((u) => u.username === params[0]);
    }
    const m = sql.match(/WHERE username = '([^']*)'$/);
    return m ? users.filter((u) => u.username === m[1]) : users.slice();
  };
  return fake;
}
const db = makeDb();
'''

JS_ORDERS = r'''const ORDERS = {
  1001: { owner: "alice", item: "keyboard" },
  1002: { owner: "bob", item: "monitor" },
};

'''

JS_REVIEWS = [
    dict(
        id=45, slug="js_hardcoded_secret", title="Hardcoded API key (Node)", cwe="CWE-798",
        name="Hardcoded credentials",
        context="An Express service sends an API key with every billing request. This file lives in the company's git repo.",
        code=r'''const BILLING_API_KEY = "sk_live_EXAMPLEnotarealkey0000";

function authHeaders() {
  return { Authorization: `Bearer ${BILLING_API_KEY}` };
}
''',
        lines=[1],
        spot_hint="Which line would you hate to see in a public repo?",
        names=["hardcod", "hard-cod", "hard cod", "secret", "credential", "api key", "key in", "cwe-798", "cwe 798", "798", "embedded", "leak"],
        explain="The live key is part of the source code, so everyone who can read the repo can use it, and deleting the line later does not remove it from git history. In JavaScript there is an extra trap: if this file is ever bundled into front end code, the key ships to every visitor's browser.",
        attack="An attacker who gets the repo, or just opens the browser's dev tools on a bundled build, finds sk_live_ and starts making charges on your account. Reading the code is the whole attack.",
        fix=r'''function authHeaders() {
  const apiKey = «process.env».BILLING_API_KEY;
  if («!apiKey») {
    throw new Error("BILLING_API_KEY is not set");
  }
  return { Authorization: `Bearer ${apiKey}` };
}
''',
        blanks=[
            B("Which Node object holds the environment variables?",
              "`process.env` is an object whose values are all strings, and a variable that is not set is undefined. Locally people load them from a .env file with dotenv, and that .env file must itself be in .gitignore.",
              hint="process dot something short for environment."),
            B("Write the condition that catches a missing OR empty key.",
              "`!apiKey` is true for undefined and for an empty string, because both are falsy. Failing loudly at startup beats quietly sending requests with no key.",
              alts=['apiKey === undefined || apiKey === ""', '!apiKey || apiKey.length === 0'],
              wrong={"apiKey === undefined": "That misses an empty string. A variable set to nothing would slip through. !apiKey catches both."}),
        ],
        harness=r'''process.env.BILLING_API_KEY = "test-key-123";
const h = authHeaders();
expect(h.Authorization === "Bearer test-key-123", "the key now comes from the environment", "the header should use the env var, got " + JSON.stringify(h));
process.env.BILLING_API_KEY = "";
expect(raises(authHeaders), "an empty key throws", "an empty key should throw");
delete process.env.BILLING_API_KEY;
expect(raises(authHeaders), "a missing key throws", "a missing key should throw");
''',
        forbid=["sk_live"],
        note="Rotate first, because the key is already exposed. Then move it to environment variables or a secrets manager. The JavaScript specific point to make: anything with a public prefix (REACT_APP_, NEXT_PUBLIC_, VITE_) is compiled into the browser bundle, so secrets belong only on the server side. Then stop the next one with gitleaks or trufflehog in a pre-commit hook and in CI.",
    ),
    dict(
        id=46, slug="js_sql_injection", title="SQL injection (Node)", cwe="CWE-89",
        name="SQL injection",
        context="An Express login route calls findUser(db, req.body.username). db is a mysql2 style connection with a query(sql, values) method.",
        code=r'''function findUser(db, username) {
  const sql = `SELECT id, username, role FROM users WHERE username = '${username}'`;
  return db.query(sql);
}
''',
        lines=[2, 3],
        spot_hint="Find the line where user input meets the SQL text.",
        names=["sql", "cwe-89", "cwe 89", "89"],
        explain="The template literal pastes the username into the SQL text before the database parses it, so the database cannot tell which parts you wrote and which parts the user typed. Backticks make this look tidy, which is exactly why it slips through review.",
        attack="An attacker types ' OR '1'='1 as the username. Here is your function running for real against a small stand in database that records exactly what it receives:",
        setup=JS_FAKE_DB,
        demo=r'''console.log("findUser(db, 'bob') returns " + JSON.stringify(findUser(db, "bob").map((u) => u.username)));
const payload = "' OR '1'='1";
console.log("findUser(db, \"" + payload + "\") returns " + JSON.stringify(findUser(db, payload).map((u) => u.username)));
console.log("The SQL your code sent to the database:");
console.log("    " + db.lastSql);
''',
        fix=r'''function findUser(db, username) {
  const sql = "SELECT id, username, role FROM users WHERE username = «?»";
  return db.query(sql, «[username]»);
}
''',
        blanks=[
            B("What placeholder does mysql2 use for a value? (no quotes around it)",
              "`?` marks a slot that the driver fills after the SQL is fixed, so the value can never become SQL. Note the string is a plain string now, not a template literal; nothing gets interpolated. The pg driver for Postgres uses $1, $2 instead of ?.",
              hint="A single punctuation mark that asks a question.",
              wrong={"'?'": "Drop the quotes. With quotes it is just a string containing a question mark, not a placeholder.",
                     "${username}": "That is the original bug: interpolating the value into the SQL text."}),
            B("Pass the values as the second argument to query.",
              "`[username]` is an array of values, one per ?, in order. The driver sends them separately from the SQL text.",
              hint="Square brackets around the variable.",
              wrong={"username": "query expects the values in an array, one per placeholder: [username]."}),
        ],
        harness=r'''let rows = findUser(db, "bob");
expect(rows.length === 1 && rows[0].username === "bob", "findUser(db, 'bob') still returns bob", "a normal lookup should return bob, got " + JSON.stringify(rows));
const payload = "' OR '1'='1";
rows = findUser(db, payload);
expect(!db.lastSql.includes(payload), "the payload never reaches the SQL text", "the payload was pasted into the SQL: " + db.lastSql);
expect(rows.length === 0, "the payload returns no rows: it is treated as an odd username", "the payload returned rows: " + JSON.stringify(rows));
expect(Array.isArray(db.lastParams) && db.lastParams[0] === payload, "the payload travels separately, as a bound value", "expected the input to be passed in the values array");
''',
        note="Parameterize, do not escape. In Node code review, look for template literals or + inside query() calls, and for ORM escape hatches: Sequelize's sequelize.query with replacements built by hand, Knex's knex.raw with interpolation, Prisma's $queryRawUnsafe. The tagged forms (Prisma's $queryRaw`...`, sql`...` helpers) are safe because the tag sees values separately. Also watch NoSQL: passing req.body straight into a MongoDB query lets {\"$ne\": null} log in as anyone.",
    ),
    dict(
        id=47, slug="js_reflected_xss", title="Reflected XSS (Node)", cwe="CWE-79",
        name="Reflected cross-site scripting (XSS)",
        context="An Express route does res.send(renderSearch(req.query.q, count)). q comes straight from the URL; count comes from the database.",
        code=r'''function renderSearch(q, count) {
  const heading = `<h1>Results for ${q}</h1>`;
  const box = `<input name="q" value="${q}">`;
  const summary = `<p>${count} products matched.</p>`;
  return heading + box + summary;
}
''',
        lines=[2, 3],
        spot_hint="count is a number from the database. Follow q, which comes from the URL.",
        names=["xss", "cross site script", "cross-site script", "cross site", "cross-site", "cwe-79", "cwe 79", "79", "script injection", "html injection"],
        explain="The search term goes into the HTML without encoding, so the browser cannot tell your markup from the attacker's. A term containing <script> becomes a real script on your domain. The value attribute is a second injection point: a double quote closes the attribute early.",
        attack="The attacker sends a victim a link with a script in q. Here is the page your function builds:",
        demo=r'''const attack = "<script>alert(document.cookie)</script>";
console.log("With q = " + attack + " the page is:");
console.log("    " + renderSearch(attack, 0));
const attack2 = '" autofocus onfocus="alert(1)';
console.log("With q = " + attack2 + " the page is:");
console.log("    " + renderSearch(attack2, 0));
''',
        fix=r'''function escapeHtml(s) {
  return String(s)
    .replace(«/&/g», "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(«/"/g», "&quot;")
    .replace(/'/g, "&#x27;");
}

function renderSearch(q, count) {
  const heading = `<h1>Results for ${«escapeHtml(q)»}</h1>`;
  const box = `<input name="q" value="${escapeHtml(q)}">`;
  const summary = `<p>${count} products matched.</p>`;
  return heading + box + summary;
}
''',
        blanks=[
            B("Write the regex for the first replacement: every &, globally.",
              "`/&/g` goes first, because every later replacement adds an & that must not be encoded again. And the g flag matters: in JavaScript, .replace with a plain string, or a regex without g, replaces only the FIRST match. replaceAll(\"&\", ...) also works.",
              hint="A regex literal for & with the global flag.",
              wrong={'"&"': "In JavaScript, replace with a string swaps only the first match, so 'Tom & Jerry & Co' keeps its second &. Use a regex with the g flag.",
                     "/&/": "Without the g flag only the first & is replaced. Add g."}),
            B("Which regex covers the character that would break out of value=\"...\"?",
              "`/\"/g` replaces every double quote with &quot;, so an attacker cannot close the value attribute and add an event handler like onfocus.",
              hint="A regex literal for a double quote, with the global flag."),
            B("Encode q before it goes into the heading.",
              "`escapeHtml(q)` returns the encoded copy. Every place untrusted text lands in HTML needs it, which is why template engines that escape by default exist.",
              wrong={"q": "That is the original bug: q goes in raw."}),
        ],
        harness=r'''let out = renderSearch("red shoes", 3);
expect(out.includes("Results for red shoes") && out.includes('value="red shoes"'), "normal searches render unchanged", "normal output changed: " + out);
out = renderSearch("<script>alert(1)</script>", 0);
expect(!out.includes("<script>"), "<script> now shows as text instead of running", "the raw <script> tag is still in the page: " + out);
out = renderSearch('" autofocus onfocus="alert(1)', 0);
expect(!out.includes('" autofocus'), 'a double quote can no longer break out of value="..."', "the attribute is still injectable: " + out);
out = renderSearch("Tom & Jerry & Co", 1);
expect(out.includes("Tom &amp; Jerry &amp; Co"), "every & is encoded, not just the first", "expected each & to become &amp;: " + out);
''',
        note="On the front end the same bug is el.innerHTML = q, and the fix is el.textContent = q. React escapes {q} for you, so the React finding is dangerouslySetInnerHTML (or an href that accepts javascript: URLs). In Express templates, EJS <%= %> escapes and <%- %> does not; Handlebars {{ }} escapes and {{{ }}} does not. Add a Content-Security-Policy (helmet sets one) as defense in depth, not as the fix.",
    ),
    dict(
        id=48, slug="js_command_injection", title="Command injection (Node)", cwe="CWE-78",
        name="OS command injection",
        context="An internal support tool counts the lines in a log file. The filename comes from a form field.",
        code=r'''const { execSync } = require("child_process");

function countLines(filename) {
  const out = execSync(`wc -l ${filename}`, { encoding: "utf8" });
  return parseInt(out.trim().split(/\s+/)[0], 10);
}
''',
        lines=[4],
        spot_hint="Which child_process function runs its argument through a shell?",
        names=["command", "os command", "shell", "cwe-78", "cwe 78", "78", "rce", "remote code", "code execution"],
        explain="exec and execSync hand the whole string to /bin/sh, and the shell treats ; && | $( ) and backticks as instructions. The filename is interpolated into that string, so a filename can smuggle in a second command, which runs with the app's permissions.",
        attack="The attacker submits app.log; touch pwned.txt as the filename. Here is your function running for real (touch just creates an empty file, standing in for anything worse):",
        setup=r'''__fs.writeFileSync("app.log", "one\ntwo\nthree\n");
''',
        demo=r'''console.log("countLines('app.log') returns " + countLines("app.log"));
const payload = "app.log; touch pwned.txt";
console.log("countLines('" + payload + "') returns " + countLines(payload));
console.log("Does pwned.txt exist now? " + __fs.existsSync("pwned.txt"));
''',
        fix=r'''const childProcess = require("child_process");

function countLines(filename) {
  try {
    const out = childProcess.«execFileSync»("wc", «["-l", filename]», { encoding: "utf8" });
    return parseInt(out.trim().split(/\s+/)[0], 10);
  } catch (err) {
    return null;
  }
}
''',
        blanks=[
            B("Which child_process function runs a program directly, with an array of arguments and no shell?",
              "`execFileSync(file, args, options)` starts the program itself, so there is no shell to interpret ; or $( ). It throws when the program exits nonzero, which the catch turns into null. The async version is execFile, and spawn works the same way.",
              hint="exec, then File, then Sync.",
              wrong={"execSync": "execSync runs your string through /bin/sh, which is the bug. You want the function that runs a file directly with an argument array.",
                     "exec": "exec also runs its string through a shell. You want the function that runs a file directly with an argument array."}),
            B("Pass the arguments as an array.",
              "Each array item becomes exactly one argument, so the whole payload reaches wc as one strange filename, wc says no such file, and nothing else runs. Bonus point: put \"--\" before the filename so a name like --help cannot be read as an option.",
              hint='Square brackets: "-l" and the variable.',
              alts=['["-l", "--", filename]', "['-l', filename]", "['-l', '--', filename]"]),
        ],
        harness=r'''let r;
try { r = countLines("app.log"); } catch (e) { r = e; }
expect(r === 3, "countLines('app.log') still returns 3", "a normal file should return 3, got " + r);
try { countLines("app.log; touch pwned.txt"); } catch (e) {}
expect(!__fs.existsSync("pwned.txt"), "the ; payload no longer runs a second command", "pwned.txt was created, so the injected command ran");
try { countLines("$(touch pwned2.txt)"); } catch (e) {}
expect(!__fs.existsSync("pwned2.txt"), "$( ) is just characters in a filename now", "pwned2.txt was created, so command substitution ran");
try { r = countLines("does_not_exist.log"); } catch (e) { r = e; }
expect(r === null, "a missing file returns null instead of crashing", "expected null for a missing file, got " + r);
''',
        forbid=["execSync(", "exec(", "shell: true", "shell:true"],
        note="In Node code review, any exec or execSync with a template literal or + is the finding, and so is spawn or execFile with { shell: true }. execFile and spawn with an argument array are the fix. Also mention least privilege, and that packages which wrap shell commands (old versions of some image and git helpers) have shipped this same bug.",
    ),
    dict(
        id=49, slug="js_idor", title="IDOR on an orders API (Node)", cwe="CWE-639",
        name="Insecure direct object reference (IDOR)",
        context="GET /api/orders/:id calls getOrder(req). req.user is set by the session middleware after login; req.params.id comes from the URL.",
        code=JS_ORDERS + r'''function getOrder(req) {
  const order = ORDERS[req.params.id];
  if (!order) {
    throw new Error("no such order");
  }
  return order;
}
''',
        lines=[11, 6, 7, 8, 9, 10],
        spot_hint="The logged in user is on req.user. Where is it ever used?",
        spot_note="Any line in getOrder counts, because the bug is something missing: nothing between looking up the order (line 7) and returning it (line 11) checks that it belongs to req.user.",
        names=["idor", "insecure direct", "direct object", "authoriz", "access control", "bola", "broken object", "cwe-639", "639", "cwe-862", "862", "cwe-284", "284", "horizontal", "privilege"],
        explain="The function never looks at req.user, so any logged in user can read any order just by changing the number in the URL. That is broken authorization: the session middleware checked who you are, but nothing checks whether this object is yours.",
        attack="alice is logged in and asks for her order, then changes the URL from 1001 to 1002:",
        setup=r'''const asUser = (id, orderId) => ({ user: { id: id }, params: { id: String(orderId) } });
''',
        demo=r'''console.log("alice asks for /api/orders/1001 and gets " + JSON.stringify(getOrder(asUser("alice", 1001))));
console.log("alice asks for /api/orders/1002 and gets " + JSON.stringify(getOrder(asUser("alice", 1002))));
''',
        fix=JS_ORDERS + r'''function getOrder(req) {
  const order = ORDERS[req.params.id];
  if (!order «||» order.owner «!==» «req.user.id») {
    throw new Error("no such order");
  }
  return order;
}
''',
        blanks=[
            B("Join the two conditions: the order is missing OR it is not yours.",
              "`||` short circuits: when order is undefined, JavaScript never evaluates the right side, so order.owner cannot throw a TypeError. Put the missing check first.",
              wrong={"&&": "With &&, a real order that belongs to someone else makes the left side false, so the whole condition is false and the order is returned. Either problem should throw."}),
            B("Which comparison operator means 'not equal', with no type coercion?",
              "`!==` compares value and type. Loose != converts types first, so values like 0, \"\" and false can compare as equal in surprising ways. Strict comparison is the habit to show in security checks.",
              strict=True,
              wrong={"!=": "!= happens to work on this data, but it coerces types before comparing. Use the strict version in security checks."}),
            B("Where does the logged in user's id come from?",
              "`req.user.id` is set by your session middleware after login, so the attacker cannot choose it. Identity must never come from req.params, req.query or req.body, because the attacker controls all three.",
              hint="The session middleware puts the user on req.",
              wrong={"req.params.id": "That is the order ID from the URL, which the attacker controls. Identity has to come from the session: req.user.",
                     "req.body.userId": "The request body is attacker controlled too. Identity has to come from the session: req.user."}),
        ],
        harness=r'''let o = null;
try { o = getOrder(asUser("alice", 1001)); } catch (e) {}
expect(o !== null && o.item === "keyboard", "alice can still read her own order", "alice should get order 1001");
expect(raises(() => getOrder(asUser("alice", 1002))), "alice asking for bob's order gets 'no such order'", "alice could still read bob's order 1002");
expect(raises(() => getOrder(asUser("bob", 9999))), "a missing order still throws", "order 9999 should throw");
o = null;
try { o = getOrder(asUser("bob", 1002)); } catch (e) {}
expect(o !== null && o.item === "monitor", "bob can read his own order", "bob should get order 1002");
''',
        note="Throwing the same not found error for both cases is deliberate: a 404 for someone else's order means an attacker cannot even learn which IDs exist. In a real app, scope the query itself (findOne({ _id: id, owner: req.user.id }) or WHERE id = ? AND owner_id = ?) so no code path forgets the check. Random UUIDs make IDs harder to guess, but they are not access control. To test it, log in as two users and swap IDs; Burp's Autorize extension automates that.",
    ),
    dict(
        id=50, slug="js_path_traversal", title="Path traversal (Node)", cwe="CWE-22",
        name="Path traversal",
        context="A download route serves files from the reports folder: /download?name=q3.txt. name comes from req.query.",
        code=r'''const fs = require("fs");
const path = require("path");

const REPORTS = path.resolve("reports");

function readReport(name) {
  return fs.readFileSync(path.join(REPORTS, name), "utf8");
}
''',
        lines=[7],
        spot_hint="Follow name from the URL to the filesystem. What stops it from leaving the folder?",
        names=["traversal", "path", "directory", "lfi", "local file", "cwe-22", "cwe 22", "dot dot", "../"],
        explain="path.join collapses ../ segments as it joins, so join(REPORTS, \"../secret.txt\") quietly points outside the folder, and nothing checks where it landed. (Unlike Python's os.path.join, Node's join keeps an absolute name under the base, but ../ alone is enough.)",
        attack="The attacker asks for ../secret.txt and ../reports_old/notes.txt. Here is your function running for real:",
        setup=r'''__fs.mkdirSync("reports", { recursive: true });
__fs.mkdirSync("reports_old", { recursive: true });
__fs.writeFileSync("reports/q3.txt", "Q3 revenue: up 4 percent");
__fs.writeFileSync("secret.txt", "DB_PASSWORD=Summer2026!");
__fs.writeFileSync("reports_old/notes.txt", "old notes, not for download");
''',
        demo=r'''console.log("readReport('q3.txt') returns " + JSON.stringify(readReport("q3.txt")));
console.log("readReport('../secret.txt') returns " + JSON.stringify(readReport("../secret.txt")));
console.log("readReport('../reports_old/notes.txt') returns " + JSON.stringify(readReport("../reports_old/notes.txt")));
''',
        fix=r'''const fs = require("fs");
const path = require("path");

const REPORTS = path.resolve("reports");

function readReport(name) {
  const full = path.«resolve»(REPORTS, name);
  if (!full.«startsWith»(REPORTS + «path.sep»)) {
    throw new Error("path escapes the reports folder");
  }
  return fs.readFileSync(full, "utf8");
}
''',
        blanks=[
            B("Which path function turns REPORTS plus name into one absolute path with .. collapsed?",
              "`path.resolve(REPORTS, name)` returns an absolute, normalized path. Unlike join, resolve treats an absolute name as a fresh start, so /etc/passwd stays /etc/passwd, which the check below then rejects. To follow symlinks as well, run the result through fs.realpathSync.",
              hint="REPORTS on line 4 already uses it."),
            B("Which string method checks the beginning of the path?",
              "`full.startsWith(prefix)` returns a boolean. After resolving, any path inside the folder has to begin with the folder's own path."),
            B("What goes on the end of REPORTS so a sibling folder like reports_old cannot pass? (from the path module)",
              "Without a trailing separator, /srv/reports_old/notes.txt starts with /srv/reports and passes the check. `path.sep` is the separator for the OS, / on Mac and Linux.",
              hint="The path module's separator property.",
              alts=['"/"', "'/'"],
              wrong={'""': "With nothing on the end, reports_old/notes.txt still starts with .../reports and gets through. Add the separator."}),
        ],
        harness=r'''let first = null;
try { first = readReport("q3.txt"); } catch (e) {}
expect(first !== null && first.startsWith("Q3"), "readReport('q3.txt') still works", "the normal report should still be readable");
expect(raises(() => readReport("../secret.txt")), "../secret.txt is refused", "../secret.txt was not refused");
expect(raises(() => readReport(__path.resolve("secret.txt"))), "an absolute path is refused", "an absolute path to secret.txt was not refused");
expect(raises(() => readReport("../reports_old/notes.txt")), "the sibling folder reports_old is refused", "../reports_old/notes.txt got through: check the end of your prefix");
''',
        note="Canonicalize, then check, then open. Filtering the raw string for ../ fails against encodings like ..%2f and against backslashes on Windows servers. In Express, res.sendFile(name, { root: REPORTS }) and express.static already refuse to leave their root, so the finding is usually hand built paths with fs. Best of all, do not take paths from users: look files up by an ID.",
    ),
    dict(
        id=51, slug="js_prototype_pollution", title="Prototype pollution (Node)", cwe="CWE-1321",
        name="Prototype pollution",
        context="A settings route deep merges the JSON body of the request into the user's settings: merge(settings, req.body).",
        code=r'''function merge(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === "object") {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
''',
        lines=[2, 5, 4, 7],
        spot_hint="Which keys does the loop accept from the attacker's JSON? Are any of them special in JavaScript?",
        spot_note="The root cause is line 2: it accepts every key, including special ones. Line 5 is where the damage happens.",
        names=["prototype", "pollution", "__proto__", "proto", "cwe-1321", "1321", "mass assignment"],
        explain="JSON.parse turns a \"__proto__\" key into an ordinary property, but when merge reads target[\"__proto__\"] it gets Object.prototype, the object every plain object inherits from. Merging into it adds properties to every object in the process at once, so a check like if (user.isAdmin) suddenly passes for everyone. Depending on what the app does with those properties, this ranges from logic bypasses to remote code execution.",
        attack="The attacker sends {\"__proto__\": {\"isAdmin\": true}} as the request body. Here is your function running for real:",
        demo=r'''const settings = merge({}, JSON.parse('{"theme": "dark"}'));
console.log("A normal body merges fine: " + JSON.stringify(settings));
const user = { name: "bob" };
console.log("Before the attack, user.isAdmin is " + user.isAdmin);
merge({}, JSON.parse('{"__proto__": {"isAdmin": true}}'));
console.log("After merging the attacker's JSON, user.isAdmin is " + user.isAdmin);
console.log("And so is every new object: ({}).isAdmin is " + ({}).isAdmin);
''',
        fix=r'''const BLOCKED = new Set(["__proto__", "constructor", "prototype"]);

function merge(target, source) {
  for (const key of «Object.keys»(source)) {
    if («BLOCKED.has(key)») {
      continue;
    }
    if (source[key] && typeof source[key] === "object") {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
''',
        blanks=[
            B("Which Object method returns only an object's own keys, as an array?",
              "`Object.keys(source)` returns an array of the object's own enumerable keys. for...in also walks inherited keys, so once something is polluted, for...in starts copying the pollution around too. Note that Object.keys still includes a \"__proto__\" key that came from JSON.parse, so the next blank is still essential.",
              hint="Object dot keys.",
              alts=["Object.getOwnPropertyNames"]),
            B("Write the condition that skips the dangerous keys.",
              "`BLOCKED.has(key)` returns true for __proto__, constructor and prototype. You need all three, because target.constructor.prototype reaches Object.prototype just as well as target.__proto__ does.",
              hint="Ask the BLOCKED set whether it has this key.",
              wrong={'key === "__proto__"': "That blocks the obvious route, but {\"constructor\": {\"prototype\": {...}}} reaches the same place, because target.constructor.prototype is Object.prototype. Use the full BLOCKED set."}),
        ],
        harness=r'''const s = merge({ theme: "light", layout: { cols: 2 } }, JSON.parse('{"theme": "dark", "layout": {"rows": 3}}'));
expect(s.theme === "dark" && s.layout.cols === 2 && s.layout.rows === 3, "normal settings still merge, including nested ones", "the normal merge changed: " + JSON.stringify(s));
try { merge({}, JSON.parse('{"__proto__": {"isAdmin": true}}')); } catch (e) {}
expect(({}).isAdmin === undefined, "a __proto__ key no longer pollutes every object", "({}).isAdmin is now " + ({}).isAdmin + ", so Object.prototype was polluted");
try { merge({}, JSON.parse('{"constructor": {"prototype": {"isAdmin": true}}}')); } catch (e) {}
expect(({}).isAdmin === undefined, "the constructor.prototype route is blocked too", "({}).isAdmin is now " + ({}).isAdmin + " through constructor.prototype");
''',
        note="Fixes from strongest to weakest: validate the body against a schema so unexpected keys never arrive, build objects for user controlled keys with Object.create(null) or use a Map, skip the dangerous keys as here, and Object.freeze(Object.prototype) as last resort hardening. Old versions of lodash merge and defaultsDeep, jQuery extend and many config libraries had this exact bug, so npm audit findings for it are worth reading. In Node, polluted properties can reach child_process or template engine options and turn into code execution.",
    ),
    dict(
        id=52, slug="js_password_hashing", title="Weak password hashing (Node)", cwe="CWE-916",
        name="Weak password hashing",
        context="Signup stores a hash of the user's password, and login checks it.",
        code=r'''const crypto = require("crypto");

function hashPassword(password) {
  return crypto.createHash("md5").update(password).digest("hex");
}

function checkPassword(password, stored) {
  return hashPassword(password) === stored;
}
''',
        lines=[4, 8],
        spot_hint="Which hash algorithm is it, and what would make two users' hashes differ?",
        spot_note="Both lines count. Line 4 is the big one: fast, unsalted MD5. Line 8 compares secrets with ===, which stops at the first different character and can leak timing.",
        names=["md5", "weak hash", "weak", "unsalted", "salt", "fast hash", "password stor", "cwe-916", "916", "cwe-328", "328", "cwe-759", "759", "rainbow", "crack", "brute", "timing"],
        explain="Three problems. MD5 is fast, so a GPU can try billions of guesses per second. There is no salt, so every user with the same password gets the same hash, and one precomputed table cracks them all. And === on secrets can leak timing information.",
        attack="The attacker steals the users table. Here is how your function behaves:",
        demo=r'''console.log("hashPassword('Summer2026!') for user 1: " + hashPassword("Summer2026!"));
console.log("hashPassword('Summer2026!') for user 2: " + hashPassword("Summer2026!"));
const start = Date.now();
for (let i = 0; i < 200000; i++) hashPassword("guess" + i);
console.log("200,000 guesses took " + ((Date.now() - start) / 1000).toFixed(2) + " seconds on this machine.");
''',
        fix=r'''const crypto = require("crypto");

const ITERATIONS = 600000;

function hashPassword(password) {
  const salt = crypto.«randomBytes(16)»;
  const digest = crypto.«pbkdf2Sync»(password, salt, ITERATIONS, 32, "sha256");
  return salt.toString("hex") + ":" + digest.toString("hex");
}

function checkPassword(password, stored) {
  const [saltHex, digestHex] = stored.split(":");
  const digest = crypto.pbkdf2Sync(password, Buffer.from(saltHex, "hex"), ITERATIONS, 32, "sha256");
  return crypto.«timingSafeEqual»(digest, Buffer.from(digestHex, "hex"));
}
''',
        blanks=[
            B("Generate 16 random bytes for the salt.",
              "`crypto.randomBytes(16)` returns a Buffer from the operating system's secure random source. A fresh salt per user means identical passwords get different hashes, so precomputed tables are useless. The salt is not secret; it is stored next to the hash.",
              hint="random, then Bytes, with the size.",
              wrong={"Math.random()": "Math.random is predictable and returns a number, not bytes. Use crypto's secure generator."}),
            B("Which crypto function is the slow, salted password hash that takes an iteration count?",
              "`crypto.pbkdf2Sync(password, salt, iterations, keylen, digest)` returns a Buffer. It repeats the hash 600,000 times (the OWASP recommendation for SHA-256), so every guess costs an attacker real time. crypto.scryptSync is built in too and is memory hard, and bcrypt or argon2 from npm are the usual production picks.",
              hint="PBKDF2, the synchronous version."),
            B("Which crypto function compares two Buffers in constant time?",
              "`crypto.timingSafeEqual(a, b)` returns a boolean and takes the same time however many bytes match. It throws if the two Buffers have different lengths, so check lengths first when the input can vary.",
              hint="timing, Safe, Equal."),
        ],
        harness=r'''const h1 = hashPassword("Summer2026!");
const h2 = hashPassword("Summer2026!");
expect(h1 !== h2, "the same password now hashes differently each time (salted)", "two hashes of the same password were identical, so there is no random salt");
expect(h1.length > 40, "the stored value is no longer a bare 32 character MD5", "the stored value still looks like MD5");
expect(checkPassword("Summer2026!", h1) === true, "the right password still logs in", "the right password was rejected");
expect(checkPassword("summer2026!", h1) === false, "a wrong password is rejected", "a wrong password was accepted");
''',
        note="Passwords need a slow, salted, purpose built hash: argon2id or bcrypt first, scrypt or PBKDF2 when you only have Node's crypto module. 'SHA-256 is secure' is the trap answer: it is a great hash, but it is fast, and fast is exactly what a password cracker wants. In a real Express app, use the async versions (crypto.pbkdf2, bcrypt.hash) so hashing does not block the event loop for every other request.",
    ),
    dict(
        id=53, slug="js_csrf_token", title="Broken CSRF protection (Node)", cwe="CWE-352",
        name="Broken CSRF protection (weak random and a missing token check)",
        context="The form that changes the account email is protected by a CSRF token stored in the user's session.",
        code=r'''function newCsrfToken(session) {
  session.csrf = String(Math.floor(Math.random() * 900000) + 100000);
  return session.csrf;
}

function verifyCsrf(session, body) {
  return body.csrf === session.csrf;
}
''',
        lines=[2, 7],
        spot_hint="Look at where the token comes from, then at what happens when nobody sent one.",
        spot_note="Both lines count. Line 2 makes a guessable token; line 7 lets a request with no token at all pass, because undefined === undefined is true.",
        names=["csrf", "xsrf", "cross site request", "cross-site request", "random", "predictable", "weak random", "insecure random", "cwe-352", "352", "cwe-330", "330", "cwe-338", "338", "undefined", "missing token", "timing"],
        explain="Two real bugs. Math.random is not built for security: V8's generator can be predicted from a handful of outputs, and there are only 900,000 possible tokens anyway. Worse, if the session has no token yet and the forged form sends none, undefined === undefined is true, so the check passes with no token at all.",
        attack="Here is what your functions do:",
        demo=r'''console.log("A token looks like: " + newCsrfToken({}));
console.log("verifyCsrf(session with no token, body with no token) returns " + verifyCsrf({}, {}));
''',
        fix=r'''const crypto = require("crypto");

function newCsrfToken(session) {
  session.csrf = crypto.«randomBytes(32)».toString("base64url");
  return session.csrf;
}

function verifyCsrf(session, body) {
  const expected = session.csrf;
  const supplied = body.csrf;
  if («!expected || !supplied» || typeof supplied !== "string" || supplied.length !== expected.length) {
    return false;
  }
  return crypto.«timingSafeEqual»(Buffer.from(expected), Buffer.from(supplied));
}
''',
        blanks=[
            B("Generate 32 secure random bytes.",
              "`crypto.randomBytes(32)` returns a Buffer from the operating system's secure source; base64url turns it into a 43 character token nobody can guess.",
              hint="random, then Bytes, with the size.",
              wrong={"randomBytes(4)": "4 bytes is far too short to resist guessing. Use 32."}),
            B("Write the part that fails closed when either token is missing or empty.",
              "`!expected || !supplied` is true for undefined and for empty strings on either side. Security checks should fail closed. The rest of the line guards timingSafeEqual: the body could hold an array (csrf[]=...), and Buffers of different lengths make it throw.",
              alts=["!supplied || !expected"],
              wrong={"expected === undefined || supplied === undefined": "That misses empty strings. If both sides are \"\", the request still passes. !x catches undefined and \"\" together."}),
            B("Which crypto function compares the tokens in constant time?",
              "`crypto.timingSafeEqual(a, b)` takes the same time however many bytes match, so an attacker cannot recover the token one character at a time by timing responses.",
              hint="timing, Safe, Equal."),
        ],
        harness=r'''const s = {};
const t1 = newCsrfToken(s);
const t2 = newCsrfToken({});
expect(t1.length >= 32 && t1 !== t2, "tokens are long and unpredictable", "tokens should be at least 32 characters and differ each time, got " + t1);
expect(verifyCsrf(s, { csrf: t1 }) === true, "a matching token passes", "a matching token was rejected");
expect(verifyCsrf(s, { csrf: "wrong" }) === false, "a wrong token fails", "a wrong token passed");
expect(verifyCsrf({}, {}) === false, "no token on either side fails", "missing tokens on both sides still passed");
expect(verifyCsrf({ csrf: "" }, { csrf: "" }) === false, "empty tokens fail", "empty tokens passed");
expect(verifyCsrf(s, {}) === false, "a body with no token fails", "a body with no token passed");
''',
        forbid=["Math.random"],
        note="In an interview, explain what CSRF is: the browser automatically attaches the victim's cookies to a request that another site triggered, so the server needs proof the request came from its own page. In Express, the old csurf package is deprecated, so apps use a maintained double submit library or rely on SameSite=Lax or Strict cookies plus checking the Origin header. Apps that authenticate with an Authorization header instead of cookies are not exposed to classic CSRF at all, which is a good nuance to mention.",
    ),
    dict(
        id=54, slug="js_ssrf_allowlist", title="SSRF allowlist bypass (Node)", cwe="CWE-918",
        name="Server-side request forgery (SSRF) through a bypassable URL check",
        context="A webhook tester fetches any URL the user enters. To block SSRF, it is only supposed to allow the partner's API.",
        code=r'''function isAllowed(url) {
  return url.startsWith("https://api.partner.example");
}
''',
        lines=[2],
        spot_hint="What other URLs also start with that exact text?",
        names=["ssrf", "server side", "server-side", "cwe-918", "918", "allowlist", "allow list", "bypass", "url valid", "url pars", "validation"],
        explain="startsWith checks text, not where the request will go. https://api.partner.example.evil.net starts with the allowed text but is a host the attacker owns. https://api.partner.example@169.254.169.254/ passes too: everything before the @ is a username, so the real host is the cloud metadata address, which can hand out credentials.",
        attack="Here is your check against three URLs:",
        demo=r'''for (const u of ["https://api.partner.example/hooks",
                 "https://api.partner.example.evil.net/hooks",
                 "https://api.partner.example@169.254.169.254/latest/meta-data/"]) {
  console.log("isAllowed('" + u + "') returns " + isAllowed(u));
}
''',
        fix=r'''const ALLOWED_HOSTS = new Set(["api.partner.example"]);

function isAllowed(url) {
  let parsed;
  try {
    parsed = new «URL»(url);
  } catch (err) {
    return false;
  }
  return parsed.«protocol» === "https:" && ALLOWED_HOSTS.has(parsed.«hostname»);
}
''',
        blanks=[
            B("Which built in class parses a URL string? (no require needed)",
              "`new URL(url)` uses the WHATWG URL parser, the same one browsers use, and throws a TypeError on garbage, which the catch turns into a no.",
              hint="Three capital letters."),
            B("Which URL property holds the scheme? Note what the comparison expects.",
              "`parsed.protocol` includes the trailing colon, so it is \"https:\", not \"https\". That colon catches people out in every language's URL API. Pinning it to https also blocks file: and gopher: tricks."),
            B("Which URL property is just the host name, with no port and no username?",
              "`parsed.hostname` is the lowercased host with any user:password@ and :port removed. `host` would include a non default port like :8443, so the comparison would break for those.",
              wrong={"host": "host includes a non default port, like api.partner.example:8443, so the comparison breaks for those. You want only the name."}),
        ],
        harness=r'''expect(isAllowed("https://api.partner.example/hooks") === true, "the real partner URL is allowed", "the partner URL should be allowed");
expect(isAllowed("https://API.Partner.example:8443/hooks") === true, "uppercase and a non default port still match the host", "an uppercase host with :8443 should be allowed");
expect(isAllowed("https://api.partner.example.evil.net/hooks") === false, "a lookalike domain is blocked", "api.partner.example.evil.net got through");
expect(isAllowed("https://api.partner.example@169.254.169.254/latest/meta-data/") === false, "the user@host trick is blocked", "the user@host trick got through");
expect(isAllowed("http://api.partner.example/hooks") === false, "plain http is blocked", "http should be blocked");
expect(isAllowed("https://evil.net/?next=https://api.partner.example") === false, "the allowed host hidden in a query string is blocked", "a query string trick got through");
expect(isAllowed("not a url") === false, "garbage input is rejected instead of crashing", "garbage input should return false");
''',
        note="Even a perfect host check is only layer one. DNS can point an allowed name at an internal IP, and a redirect can send the request elsewhere after the check; fetch and axios follow redirects by default. A full answer: resolve the host and block private, loopback and link local ranges (169.254.169.254 is the cloud metadata service), set redirect: \"manual\" or recheck every hop, and on AWS require IMDSv2.",
    ),
]

# ----------------------------------------------------------------------------
# More code review in Python and Node (drills 55 to 61)
# ----------------------------------------------------------------------------

PY_JWT_SETUP = r'''import base64 as _b64
import hashlib as _hl
import hmac as _hm
import json as _js
import time as _tm

SECRET = b"practice-jwt-secret"


def _enc(obj):
    return _b64.urlsafe_b64encode(_js.dumps(obj).encode()).rstrip(b"=").decode()


def make_token(claims, alg="HS256", secret=SECRET):
    head = _enc({"alg": alg, "typ": "JWT"})
    body = _enc(claims)
    if alg == "none":
        return head + "." + body + "."
    sig = _hm.new(secret, (head + "." + body).encode(), _hl.sha256).digest()
    return head + "." + body + "." + _b64.urlsafe_b64encode(sig).rstrip(b"=").decode()
'''

# A small stand in for the jsonwebtoken package, with the same sign, decode and verify calls.
JS_FAKE_JWT = r'''const jwt = (() => {
  class JsonWebTokenError extends Error {}
  const enc = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const dec = (part) => JSON.parse(Buffer.from(part, "base64url").toString());
  const mac = (data, secret) => require("crypto").createHmac("sha256", secret).update(data).digest("base64url");
  return {
    JsonWebTokenError,
    sign(payload, secret, opts = {}) {
      const alg = opts.algorithm || "HS256";
      const body = Object.assign({ iat: Math.floor(Date.now() / 1000) }, payload);
      if (opts.expiresIn) body.exp = body.iat + opts.expiresIn;
      const data = enc({ alg: alg, typ: "JWT" }) + "." + enc(body);
      return alg === "none" ? data + "." : data + "." + mac(data, secret);
    },
    decode(token) {
      try {
        return dec(String(token).split(".")[1]);
      } catch (e) {
        return null;
      }
    },
    verify(token, secret, options = {}) {
      const parts = String(token).split(".");
      if (parts.length !== 3) throw new JsonWebTokenError("jwt malformed");
      if (!secret) throw new JsonWebTokenError("secret or public key must be provided");
      const header = dec(parts[0]);
      const allowed = options.algorithms || ["HS256"];
      if (!allowed.includes(header.alg) || header.alg !== "HS256") throw new JsonWebTokenError("invalid algorithm");
      if (mac(parts[0] + "." + parts[1], secret) !== parts[2]) throw new JsonWebTokenError("invalid signature");
      const payload = dec(parts[1]);
      if (payload.exp !== undefined && Date.now() / 1000 >= payload.exp) throw new JsonWebTokenError("jwt expired");
      return payload;
    },
  };
})();
process.env.JWT_SECRET = "practice-jwt-secret";
const bearer = (token) => ({ headers: { authorization: "Bearer " + token } });
'''

PY_USERS = r'''USERS = {
    "alice": {"name": "Alice", "email": "alice@corp.example", "role": "user"},
}

'''

JS_USERS = r'''const USERS = {
  alice: { name: "Alice", email: "alice@corp.example", role: "user" },
};

'''

# A small stand in for the argon2 npm package, with the same hash and verify calls.
# It uses Node's built in scrypt underneath so nothing needs installing.
JS_FAKE_ARGON2 = r'''const argon2 = (() => {
  const crypto = require("crypto");
  const NAMES = ["argon2d", "argon2i", "argon2id"];
  const PHC = /^\$(argon2id|argon2i|argon2d)\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/;
  const b64 = (buf) => buf.toString("base64").replace(/=+$/, "");
  const derive = (plain, salt, name, m, t, p) =>
    crypto.scryptSync(String(plain), Buffer.concat([salt, Buffer.from(`${name}:${m}:${t}:${p}`)]), 32, { N: 4096 });
  return {
    argon2d: 0,
    argon2i: 1,
    argon2id: 2,
    async hash(plain, options = {}) {
      if (typeof plain !== "string" && !Buffer.isBuffer(plain)) {
        throw new TypeError("argon2.hash expects the password as a string");
      }
      const type = options.type === undefined ? 2 : options.type;
      if (NAMES[type] === undefined) throw new TypeError("unknown argon2 type: " + JSON.stringify(options.type));
      const m = options.memoryCost || 65536;
      const t = options.timeCost || 3;
      const p = options.parallelism || 4;
      const salt = crypto.randomBytes(16);
      const out = derive(plain, salt, NAMES[type], m, t, p);
      return `$${NAMES[type]}$v=19$m=${m},t=${t},p=${p}$${b64(salt)}$${b64(out)}`;
    },
    async verify(digest, plain) {
      const parts = PHC.exec(String(digest));
      if (!parts) {
        throw new TypeError("argon2.verify expects the stored hash first, then the password: verify(digest, plain)");
      }
      const salt = Buffer.from(parts[5], "base64");
      const want = Buffer.from(parts[6], "base64");
      const got = derive(plain, salt, parts[1], parts[2], parts[3], parts[4]);
      return got.length === want.length && crypto.timingSafeEqual(got, want);
    },
  };
})();
'''

EXTRA_REVIEWS = [
    dict(
        id=55, slug="py_mass_assignment", lang="python", title="Mass assignment (Python)", cwe="CWE-915",
        name="Mass assignment",
        context="PATCH /api/profile lets a logged in user update their profile. body is the parsed JSON of the request. The profile form only shows name and email.",
        code=PY_USERS + r'''

def update_profile(username, body):
    user = USERS[username]
    for key, value in body.items():
        user[key] = value
    return user
''',
        lines=[9, 8],
        spot_hint="The form only has name and email. Which line decides what the request is allowed to change?",
        names=["mass assign", "mass-assign", "over-post", "overpost", "autobind", "auto-bind", "cwe-915", "915", "privilege escalation", "parameter tampering", "bopla", "property level"],
        explain="The loop copies every key from the request body onto the user record, including fields the user should never control, like role. The form only shows name and email, but attackers do not use your form; they send their own JSON with whatever keys they like.",
        attack="The attacker sends their own PATCH request with one extra field. Here is your function running for real:",
        demo=r'''print("update_profile('alice', {'name': 'Alice Park'}) returns " + repr(update_profile("alice", {"name": "Alice Park"})))
print("update_profile('alice', {'name': 'Alice Park', 'role': 'admin'}) returns " + repr(update_profile("alice", {"name": "Alice Park", "role": "admin"})))
print("alice just made herself an admin.")
''',
        fix=PY_USERS + r'''EDITABLE_FIELDS = {"name", "email"}


def update_profile(username, body):
    unexpected = «set(body) - EDITABLE_FIELDS»
    if unexpected:
        raise ValueError(f"fields not allowed: {sorted(unexpected)}")
    USERS[username].«update»(body)
    return USERS[username]
''',
        blanks=[
            B("Find the keys in body that are NOT in EDITABLE_FIELDS. (set math)",
              "`set(body)` returns a set of the body's keys, and `-` is set difference, so `set(body) - EDITABLE_FIELDS` returns the keys the client is not allowed to send. An allowlist like this stays safe when someone adds a new sensitive column later; a blocklist of 'role' does not.",
              hint="Turn body into a set of its keys, then subtract the allowed set.",
              alts=["body.keys() - EDITABLE_FIELDS"],
              wrong={'set(body) & {"role"}': "That is a blocklist: it stops role, but not is_admin, balance, or the next sensitive field someone adds. Subtract the allowlist instead."}),
            B("Which dict method merges body into the user record?",
              "`USERS[username].update(body)` copies every key and value from body in place and returns None. It is safe here only because the check above already rejected anything off the allowlist, and nothing is half applied when a request is rejected.",
              hint="The dict method whose name means update."),
        ],
        harness=r'''u = update_profile("alice", {"name": "Alice Park", "email": "apark@corp.example"})
expect(u["name"] == "Alice Park" and u["email"] == "apark@corp.example", "name and email still update", "a normal update should change name and email, got %r" % (u,))
expect(raises(lambda: update_profile("alice", {"role": "admin"}), ValueError) and USERS["alice"]["role"] == "user", "a role field is rejected and alice stays a user", "role could be changed to " + str(USERS["alice"]["role"]))
expect(raises(lambda: update_profile("alice", {"name": "X", "is_admin": True}), ValueError) and USERS["alice"]["name"] == "Alice Park" and "is_admin" not in USERS["alice"], "any field off the list is rejected, and nothing is half applied", "is_admin got through, or the name changed anyway")
''',
        note="OWASP's API Security Top 10 calls this broken object property level authorization (API3). In code review, look for request bodies passed straight into models: Django ModelForm with fields = '__all__', DRF serializers without read_only_fields, SQLAlchemy objects updated with setattr in a loop, Pydantic models that include role. The fix is always an explicit allowlist per endpoint, and admins changing roles get their own endpoint with its own authorization check.",
    ),
    dict(
        id=56, slug="js_mass_assignment", lang="javascript", title="Mass assignment (Node)", cwe="CWE-915",
        name="Mass assignment",
        context="PATCH /api/profile lets a logged in user update their profile. req.user comes from the session; req.body is the parsed JSON. The profile form only shows name and email.",
        code=JS_USERS + r'''function updateProfile(req) {
  const user = USERS[req.user.id];
  Object.assign(user, req.body);
  return user;
}
''',
        lines=[7],
        spot_hint="The form only has name and email. Which line decides what the request is allowed to change?",
        names=["mass assign", "mass-assign", "over-post", "overpost", "autobind", "auto-bind", "cwe-915", "915", "privilege escalation", "parameter tampering", "bopla", "property level"],
        explain="Object.assign copies every key from the request body onto the user, including fields the user should never control, like role. The form only shows name and email, but attackers send their own JSON with whatever keys they like.",
        attack="The attacker sends their own PATCH request with one extra field. Here is your function running for real:",
        setup=r'''const asAlice = (body) => ({ user: { id: "alice" }, body: body });
''',
        demo=r'''console.log("updateProfile with {name: 'Alice Park'} returns " + JSON.stringify(updateProfile(asAlice({ name: "Alice Park" }))));
console.log("updateProfile with {name: 'Alice Park', role: 'admin'} returns " + JSON.stringify(updateProfile(asAlice({ name: "Alice Park", role: "admin" }))));
console.log("alice just made herself an admin.");
''',
        fix=JS_USERS + r'''const EDITABLE_FIELDS = ["name", "email"];

function updateProfile(req) {
  const user = USERS[req.user.id];
  for (const field of «EDITABLE_FIELDS») {
    if (typeof req.body[field] === «"string"») {
      user[field] = req.body[field];
    }
  }
  return user;
}
''',
        blanks=[
            B("Loop over the fields YOU allow, not the fields the attacker sent. What goes here?",
              "Looping over `EDITABLE_FIELDS` means the attacker's extra keys are never even looked at. Whatever they add, role, isAdmin or __proto__, simply has no slot to land in.",
              hint="The array declared just above the function.",
              wrong={"Object.keys(req.body)": "That loops over whatever the attacker sent, which is the bug all over again. Loop over your own list."}),
            B("Only accept the value if it is a plain string. What does typeof return for a string?",
              "`typeof x === \"string\"` rejects objects, arrays and numbers. Without it an attacker can send {\"email\": {\"$ne\": null}} and store an object, which can turn into NoSQL injection later when that field is used in a MongoDB query.",
              hint="typeof returns the type's name as a lowercase string.",
              wrong={'"object"': "That would accept only objects, the exact thing you want to keep out. Name and email should be strings."}),
        ],
        harness=r'''let u = updateProfile(asAlice({ name: "Alice Park", email: "apark@corp.example" }));
expect(u.name === "Alice Park" && u.email === "apark@corp.example", "name and email still update", "a normal update should change name and email, got " + JSON.stringify(u));
updateProfile(asAlice({ role: "admin" }));
expect(USERS.alice.role === "user", "a role field in the body is ignored", "role was changed to " + USERS.alice.role);
updateProfile(asAlice({ name: "Al", isAdmin: true }));
expect(USERS.alice.name === "Al" && USERS.alice.isAdmin === undefined, "fields off the list are ignored while listed ones still apply", "isAdmin got through, or name did not update: " + JSON.stringify(USERS.alice));
updateProfile(asAlice({ email: { $ne: null } }));
expect(typeof USERS.alice.email === "string", "an object smuggled in as the email is ignored", "email is now " + JSON.stringify(USERS.alice.email));
''',
        forbid=["Object.assign(user, req.body)", "...req.body"],
        note="OWASP's API Security Top 10 calls this broken object property level authorization (API3). In Node code review, look for req.body passed straight into storage: Object.assign or spread into a model, Mongoose new User(req.body) or findByIdAndUpdate(id, req.body), Sequelize update(req.body) without a fields option. The fix is an explicit allowlist per endpoint, ideally a schema validator like zod or joi that strips or rejects unknown keys.",
    ),
    dict(
        id=57, slug="py_insecure_randomness", lang="python", title="Predictable one time codes (Python)", cwe="CWE-330",
        name="Insecure randomness",
        context="Login sends a six digit one time code by text message. make_otp() generates it.",
        code=r'''import random
import time


def make_otp():
    random.seed(int(time.time()))
    return f"{random.randint(0, 999999):06d}"
''',
        lines=[6, 7],
        spot_hint="What is the generator seeded with, and could an attacker know it?",
        spot_note="Line 6 is the killer: it seeds the generator with the current second. Line 7 also uses the random module, which is predictable even without that seed.",
        names=["random", "predictable", "insecure random", "weak random", "seed", "guessable", "cwe-330", "330", "cwe-338", "338", "cwe-337", "337", "entropy", "prng"],
        explain="The random module is a predictable generator to begin with, and seeding it with the current time makes it fully predictable: anyone who knows roughly when the code was sent can run the same two lines for each second in that window and get the same code. Two users who ask in the same second even get the same code.",
        attack="The attacker triggers a login for the victim's account. They never see the text message, but they know roughly when it was sent. Here is your function running for real:",
        demo=r'''import random as _r
import time as _t
code = make_otp()
print("The server texts the victim the code " + code + ".")
now = int(_t.time())
for guess, t in enumerate(range(now - 30, now + 1), start=1):
    _r.seed(t)
    if f"{_r.randint(0, 999999):06d}" == code:
        print("Trying one seed per second for the last 30 seconds, the attacker matched it on guess " + str(guess) + " of 31.")
        break
print("Two users asking in the same second get " + make_otp() + " and " + make_otp() + ".")
''',
        fix=r'''import secrets


def make_otp():
    return f"{«secrets.randbelow(1000000)»:«06d»}"
''',
        blanks=[
            B("Generate a secure random int from 0 to 999999.",
              "`secrets.randbelow(n)` returns a secure random int from 0 to n minus 1, so randbelow(1000000) covers 000000 to 999999. The secrets module reads from the operating system's secure source, and there is nothing to seed, which is the point.",
              hint="A secrets function that picks a number below a limit.",
              alts=["secrets.randbelow(10**6)", "secrets.randbelow(1_000_000)", "secrets.SystemRandom().randint(0, 999999)"],
              wrong={"random.randint(0, 999999)": "That is still the predictable random module. Use the secrets module."}),
            B("Format the int as exactly six digits, zero padded. (the part after the colon)",
              "`:06d` means a decimal int, padded with zeros to 6 characters, so 4821 becomes 004821. Without it, about one code in ten would be shorter than six digits, which breaks forms that expect six and quietly shrinks the space an attacker has to guess.",
              hint="0 for zero padding, 6 for the width, d for decimal.",
              alts=["06"]),
        ],
        harness=r'''codes = [make_otp() for _ in range(2000)]
bad = [c for c in codes if len(c) != 6 or not c.isdigit()]
expect(not bad, "every code is exactly six digits", "some codes are not six digits, like " + repr(bad[:3]))
expect(len(set(codes[:50])) > 45, "codes made in the same second are all different", "codes made in the same second repeat")
import random as _r
import time as _t
code = make_otp()
now = int(_t.time())
guessed = False
for t in range(now - 30, now + 1):
    _r.seed(t)
    if f"{_r.randint(0, 999999):06d}" == code:
        guessed = True
expect(not guessed, "replaying recent time seeds no longer reproduces the code", "the code could be rebuilt by seeding random with the time")
''',
        forbid=["import random", "random.seed"],
        note="A six digit code only has a million possibilities, so randomness is just the start. A full answer adds: expire the code after a few minutes, allow only a handful of attempts before locking or slowing down, make each code single use, invalidate old codes when a new one is sent, and compare with hmac.compare_digest. Rate limit the send endpoint too, or attackers can spam texts at your cost (SMS pumping).",
    ),
    dict(
        id=58, slug="js_insecure_randomness", lang="javascript", title="Guessable reset tokens (Node)", cwe="CWE-330",
        name="Insecure randomness (a predictable token)",
        context="Forgot password emails the user a link with a reset token: /reset?token=... Whoever has the token can set a new password.",
        code=r'''function makeResetToken(userId) {
  return Buffer.from(userId + ":" + Date.now()).toString("base64");
}
''',
        lines=[2],
        spot_hint="What is actually inside the token? Is base64 a secret?",
        names=["random", "predictable", "insecure random", "weak random", "guessable", "timestamp", "encoding", "base64", "cwe-330", "330", "cwe-338", "338", "cwe-340", "340", "entropy"],
        explain="Base64 is an encoding, not encryption and not randomness: anyone can decode it. The token is just the user ID and the time in milliseconds, so an attacker who knows roughly when a reset was requested can rebuild it with a few thousand guesses, and then reset the victim's password.",
        attack="The attacker resets their own account first to learn the format, then requests a reset for user 1002. Here is your function running for real:",
        demo=r'''const mine = makeResetToken(1001);
console.log("The attacker's own token: " + mine);
console.log("Base64 decoding it gives: " + Buffer.from(mine, "base64").toString());
const victim = makeResetToken(1002);
const now = Date.now();
let guesses = 0;
for (let ms = now - 5000; ms <= now; ms++) {
  guesses++;
  if (Buffer.from("1002:" + ms).toString("base64") === victim) {
    console.log("Guessing timestamps from the last 5 seconds, they rebuilt user 1002's token after " + guesses + " guesses: " + victim);
    break;
  }
}
''',
        fix=r'''const crypto = require("crypto");

function makeResetToken(userId) {
  return crypto.«randomBytes(32)».toString(«"base64url"»);
}
''',
        blanks=[
            B("Generate 32 secure random bytes.",
              "`crypto.randomBytes(32)` returns a Buffer of 32 bytes from the operating system's secure source. The token no longer contains anything about the user or the time; the server keeps a record of which token belongs to which user (ideally storing a hash of it) with an expiry.",
              hint="random, then Bytes, with the size."),
            B("Which encoding makes the token safe to put in a URL?",
              "`\"base64url\"` uses - and _ instead of + and /, and drops the = padding, so the token survives being pasted into a link. Plain base64 characters get mangled in URLs, which turns into confusing 'invalid token' bugs.",
              hint="base64, made safe for URLs.",
              wrong={'"base64"': "Plain base64 can contain + / and =, which get mangled in a URL. Use the URL safe variant."}),
        ],
        harness=r'''const seen = new Set();
for (let i = 0; i < 200; i++) seen.add(makeResetToken(8812));
expect(seen.size === 200, "every token is different, even for the same user in the same millisecond", "tokens repeated: " + seen.size + " unique out of 200");
const t = makeResetToken(8812);
expect(t.length >= 32, "tokens are long enough to resist guessing", "the token is too short: " + t);
expect(/^[A-Za-z0-9_-]+$/.test(t), "tokens are URL safe", "the token has characters like + / or = that break in a link: " + t);
expect(!Buffer.from(t, "base64").toString("latin1").includes("8812:"), "the token no longer carries the user ID", "the token still decodes to the user ID");
const now = Date.now();
let rebuilt = false;
for (let ms = now - 2000; ms <= now; ms++) {
  if (Buffer.from("8812:" + ms).toString("base64") === t) rebuilt = true;
}
expect(!rebuilt, "rebuilding it from the user ID and recent timestamps no longer works", "the token could be rebuilt from the user ID and the time");
''',
        forbid=["Math.random", "Date.now"],
        note="Say the general rule: a token is only as strong as what an attacker cannot know. Encoding (base64, hex), hashing guessable input (md5 of email plus time), and Math.random all fail that test; crypto.randomBytes passes. Then round out the reset flow: expire tokens within an hour, make them single use, store only a hash, and send the same 'if that account exists, we sent an email' response either way so the form cannot be used to discover accounts.",
    ),
    dict(
        id=59, slug="py_jwt_alg_none", lang="python", title="JWT alg none (Python)", cwe="CWE-347",
        name="Broken JWT verification (alg none)",
        context="An API authenticates requests with a JWT in the Authorization header. verify_token() checks the token and returns its claims, like {'sub': 'alice', 'role': 'user'}. The app trusts whatever claims it returns.",
        code=r'''import base64
import hashlib
import hmac
import json

# SECRET (bytes) is loaded from the environment when the app starts.


def b64url_decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def verify_token(token):
    header_b64, payload_b64, signature_b64 = token.split(".")
    header = json.loads(b64url_decode(header_b64))
    if header["alg"] == "none":
        return json.loads(b64url_decode(payload_b64))
    expected = hmac.new(SECRET, f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(expected, b64url_decode(signature_b64)):
        raise ValueError("bad signature")
    return json.loads(b64url_decode(payload_b64))
''',
        lines=[16, 17],
        spot_hint="Who wrote the header that this code reads? Can it switch anything off?",
        spot_note="Line 16 lets the token's own header switch off the signature check. There is a quieter second gap too: nothing ever checks when the token expires.",
        names=["jwt", "alg none", "alg: none", "algorithm", "signature", "none alg", "cwe-347", "347", "cwe-345", "345", "token forgery", "forge", "broken auth", "authentication bypass", "auth bypass"],
        explain="A JWT's header is written by whoever made the token, so an attacker can set alg to none, put any claims they like in the payload, and leave the signature empty. This code reads that header and skips the signature check, so a forged token saying role admin is accepted as real.",
        attack="The attacker writes their own token, with no signature at all. Here is your function running for real:",
        setup=PY_JWT_SETUP,
        demo=r'''forged = make_token({"sub": "attacker", "role": "admin"}, alg="none")
print("The forged token:")
print("    " + forged)
print("verify_token(forged) returns " + repr(verify_token(forged)))
''',
        fix=r'''import base64
import hashlib
import hmac
import json
import time

# SECRET (bytes) is loaded from the environment when the app starts.


def b64url_decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def verify_token(token):
    header_b64, payload_b64, signature_b64 = token.split(".")
    header = json.loads(b64url_decode(header_b64))
    if header.get("alg") != «"HS256"»:
        raise ValueError("unexpected algorithm")
    expected = hmac.new(SECRET, f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
    if not hmac.«compare_digest»(expected, b64url_decode(signature_b64)):
        raise ValueError("bad signature")
    claims = json.loads(b64url_decode(payload_b64))
    if «claims.get("exp", 0) < time.time()»:
        raise ValueError("token expired")
    return claims
''',
        blanks=[
            B("Which algorithm does the SERVER accept? Pin it as a string.",
              "The server decides the algorithm, never the token. Comparing against `\"HS256\"` and rejecting anything else kills alg none, and also the classic key confusion attack where a token signed for RS256 is replayed as HS256 using the public key as the secret.",
              hint="HMAC with SHA-256, the algorithm this code signs with.",
              alts=["'HS256'"],
              wrong={'"none"': "That is the attacker's algorithm. Pin the one your server actually signs with."}),
            B("Which hmac function compares the signatures in constant time?",
              "`hmac.compare_digest(a, b)` returns a bool and takes the same time however many bytes match, so an attacker cannot work out the right signature one byte at a time by timing responses.",
              hint="compare, then the word for a hash output."),
            B("Write the condition that means the token has expired. (claims has an exp in Unix seconds)",
              "`claims.get(\"exp\", 0) < time.time()` is True once the expiry time has passed, and a token with no exp at all counts as expired, which fails closed. Without an expiry check, a stolen token works forever.",
              hint='Compare claims.get("exp", 0) with time.time().',
              alts=['claims["exp"] < time.time()', 'time.time() > claims.get("exp", 0)', 'time.time() > claims["exp"]'],
              wrong={'claims.get("exp", 0) > time.time()': "That is backwards: it rejects tokens that are still valid and accepts expired ones. A token is expired when exp is LESS than now."}),
        ],
        harness=r'''now = _tm.time()
good = make_token({"sub": "alice", "role": "user", "exp": now + 300})
claims = None
try:
    claims = verify_token(good)
except Exception:
    pass
expect(claims is not None and claims["sub"] == "alice", "a properly signed token still works", "a valid token was rejected")
forged = make_token({"sub": "attacker", "role": "admin", "exp": now + 300}, alg="none")
expect(raises(lambda: verify_token(forged), ValueError), "an alg none token is rejected", "an unsigned alg none token was accepted")
h, p, s = good.split(".")
tampered = h + "." + _enc({"sub": "alice", "role": "admin", "exp": now + 300}) + "." + s
expect(raises(lambda: verify_token(tampered), ValueError), "editing the claims breaks the signature", "a token with edited claims was accepted")
other = make_token({"sub": "alice", "role": "admin", "exp": now + 300}, secret=b"guessed-secret")
expect(raises(lambda: verify_token(other), ValueError), "a token signed with the wrong secret is rejected", "a token signed with a different secret was accepted")
expired = make_token({"sub": "alice", "role": "user", "exp": now - 60})
expect(raises(lambda: verify_token(expired), ValueError), "an expired token is rejected", "an expired token was accepted")
''',
        note="In real code, use a library (PyJWT) and always pass algorithms explicitly: jwt.decode(token, key, algorithms=[\"HS256\"]). The findings to look for are a missing algorithms list, options={\"verify_signature\": False}, a weak or hardcoded secret (HS256 secrets can be cracked offline with hashcat), and no exp. Also mention that a JWT payload is only base64, not encrypted, so it must never carry secrets, and that JWTs cannot be revoked early without a denylist, which is why they are kept short lived.",
    ),
    dict(
        id=60, slug="js_jwt_decode", lang="javascript", title="JWT decode instead of verify (Node)", cwe="CWE-347",
        name="Broken JWT verification (decode without verify)",
        context="An Express middleware reads the JWT from the Authorization header and returns the logged in user. The app trusts whatever claims it returns, including role.",
        code=r'''// jwt is the jsonwebtoken package, loaded with require("jsonwebtoken").

function currentUser(req) {
  const token = req.headers.authorization.replace("Bearer ", "");
  return jwt.decode(token);
}
''',
        lines=[5],
        spot_hint="jsonwebtoken has two ways to read a token. Does this one check anything?",
        names=["jwt", "decode", "verify", "signature", "alg none", "algorithm", "cwe-347", "347", "cwe-345", "345", "token forgery", "forge", "broken auth", "authentication bypass", "auth bypass"],
        explain="jwt.decode only base64 decodes the payload; it never checks the signature. So anyone can write their own token saying role admin, with no signature or a made up one, and this middleware accepts it as real. It is one of the most common JWT bugs, because decode and verify return the same shape of object.",
        attack="The attacker writes their own token, with no signature at all. Here is your function running for real:",
        setup=JS_FAKE_JWT,
        demo=r'''const forged = jwt.sign({ sub: "attacker", role: "admin" }, null, { algorithm: "none" });
console.log("The forged token:");
console.log("    " + forged);
console.log("currentUser() returns " + JSON.stringify(currentUser(bearer(forged))));
''',
        fix=r'''// jwt is the jsonwebtoken package, loaded with require("jsonwebtoken").

function currentUser(req) {
  const token = req.headers.authorization.replace("Bearer ", "");
  return jwt.«verify»(token, «process.env.JWT_SECRET», { algorithms: [«"HS256"»] });
}
''',
        blanks=[
            B("Which jsonwebtoken function checks the signature and the expiry?",
              "`jwt.verify(token, secret, options)` checks the signature against your secret, rejects expired tokens, and only then returns the claims. It throws on any failure, so your error handler turns that into a 401.",
              hint="The opposite of just decoding.",
              wrong={"decode": "decode is the bug: it reads the payload without checking anything. Use the function that verifies."}),
            B("Where does the signing secret come from?",
              "`process.env.JWT_SECRET` keeps the secret out of the code, the lesson from drill 45. It needs to be long and random too, because an HS256 secret can be cracked offline with hashcat if it is short or a dictionary word.",
              hint="An environment variable named JWT_SECRET.",
              wrong={'"secret"': "Never hardcode the signing secret, and never use a guessable one. Read it from the environment: process.env.JWT_SECRET."}),
            B("Which algorithm should verify accept? (as a string in the list)",
              "Passing `algorithms: [\"HS256\"]` pins the algorithm on the server, so a token whose header says none, or a different algorithm, is rejected before anything else happens. Recent versions of jsonwebtoken refuse alg none by default, but pinning makes the rule explicit and blocks key confusion attacks.",
              hint="HMAC with SHA-256.",
              wrong={'"none"': "That is the attacker's algorithm. Pin the one your server actually signs with."}),
        ],
        harness=r'''const good = jwt.sign({ sub: "alice", role: "user" }, process.env.JWT_SECRET, { expiresIn: 300 });
let who = null;
try { who = currentUser(bearer(good)); } catch (e) {}
expect(who !== null && who.sub === "alice", "a properly signed token still works", "a valid token was rejected");
const forged = jwt.sign({ sub: "attacker", role: "admin" }, null, { algorithm: "none" });
expect(raises(() => currentUser(bearer(forged))), "an unsigned alg none token is rejected", "an unsigned token was accepted");
const [h, , s] = good.split(".");
const tampered = h + "." + Buffer.from(JSON.stringify({ sub: "alice", role: "admin" })).toString("base64url") + "." + s;
expect(raises(() => currentUser(bearer(tampered))), "editing the claims breaks the signature", "a token with edited claims was accepted");
const other = jwt.sign({ sub: "alice", role: "admin" }, "guessed-secret");
expect(raises(() => currentUser(bearer(other))), "a token signed with the wrong secret is rejected", "a token signed with a different secret was accepted");
const expired = jwt.sign({ sub: "alice", role: "user", exp: Math.floor(Date.now() / 1000) - 60 }, process.env.JWT_SECRET);
expect(raises(() => currentUser(bearer(expired))), "an expired token is rejected", "an expired token was accepted");
''',
        forbid=["jwt.decode", "practice-jwt-secret"],
        note="In Node code review, grep for jwt.decode used anywhere near authorization, jwt.verify calls without an algorithms option, and secrets that look like 'secret' or 'changeme'. Then mention the design questions: where the token is stored (an HttpOnly cookie resists XSS theft better than localStorage), how long it lives, and how you revoke it early, since a JWT stays valid until it expires unless you keep a denylist.",
    ),
    dict(
        id=61, slug="js_argon2", lang="javascript", title="Salted but fast: switch to argon2 (Node)", cwe="CWE-916",
        name="Weak password hashing (a fast hash, even with a salt)",
        context="Signup stores a hash of the user's password, and login checks it. Someone already improved the old MD5 version from drill 52 by adding a random salt per user. The drill uses a small stand in for the argon2 npm package, so nothing needs installing.",
        code=r'''const crypto = require("crypto");

async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const digest = crypto.createHash("sha256").update(salt + password).digest("hex");
  return salt + ":" + digest;
}

async function login(user, password) {
  const [salt, digest] = user.hash.split(":");
  const attempt = crypto.createHash("sha256").update(salt + password).digest("hex");
  if (attempt !== digest) {
    throw new Error("invalid username or password");
  }
  return { sub: user.name };
}
''',
        lines=[5, 11, 12],
        spot_hint="The salt is random and fresh for every user, so that part is right. What is still wrong with how the hash is made?",
        spot_note="Line 5 is the big one: one pass of SHA-256 is fast, salt or no salt. Line 11 repeats it at login, and line 12 compares with !==, which stops at the first different character and can leak timing.",
        names=["sha256", "sha-256", "sha 256", "fast", "weak hash", "weak", "slow", "password stor", "cwe-916", "916", "cwe-328", "328", "crack", "brute", "gpu", "stretch", "work factor", "kdf", "timing"],
        explain="The salt is done right: random, per user, stored next to the hash. The problem is speed. SHA-256 is built to be fast, so one pass costs a GPU almost nothing, and a stolen table can still be attacked at billions of guesses per second. A salt stops precomputed tables and stops one crack from unlocking every user with the same password. It does not slow down guessing at all.",
        attack="The attacker steals the users table. The salts mean every hash looks different, so rainbow tables are out. Here is how fast guessing still is:",
        setup=JS_FAKE_ARGON2,
        demo=r'''(async () => {
  console.log("hashPassword('Summer2026!') for user 1: " + await hashPassword("Summer2026!"));
  console.log("hashPassword('Summer2026!') for user 2: " + await hashPassword("Summer2026!"));
  console.log("Different hashes, so the salt is doing its job. Now the attacker guesses against one user:");
  const salt = (await hashPassword("x")).split(":")[0];
  const start = Date.now();
  for (let i = 0; i < 200000; i++) crypto.createHash("sha256").update(salt + "guess" + i).digest("hex");
  console.log("200,000 salted guesses took " + ((Date.now() - start) / 1000).toFixed(2) + " seconds on one CPU core. A GPU is thousands of times faster.");
})();
''',
        fix=r'''// argon2 is the argon2 package from npm, loaded with require("argon2").

async function hashPassword(password) {
  return argon2.«hash»(password, { type: argon2.«argon2id» });
}

async function login(user, password) {
  if (!(«await» argon2.verify(«user.hash, password»))) {
    throw new Error("invalid username or password");
  }
  return { sub: user.name };
}
''',
        blanks=[
            B("Which argon2 function hashes a password? (it returns a Promise)",
              "`argon2.hash(password, options)` returns a Promise that resolves to one string holding everything: the variant, version, memory and time costs, a random salt, and the hash, like `$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`. It makes its own salt, so there is no randomBytes step and only one column to store. Inside an async function you can return the Promise directly.",
              hint="The verb for what you are doing to the password.",
              wrong={"hashSync": "The argon2 package has no sync version, so it never blocks the event loop. Use hash and await the Promise it returns."}),
            B("Which variant should you ask for? (a constant on the argon2 object)",
              "`argon2.argon2id` is the hybrid variant: it resists GPU cracking like argon2d and side channel attacks like argon2i. It is OWASP's first choice for password storage. It is already the package's default, but writing it out says what you mean in code review.",
              hint="There are three variants: d, i, and the hybrid of the two.",
              wrong={"argon2i": "argon2i resists side channel attacks but is weaker against GPU cracking. OWASP recommends the hybrid of i and d.",
                     "argon2d": "argon2d resists GPU cracking but is open to side channel attacks. OWASP recommends the hybrid of i and d.",
                     '"argon2id"': "Close, but type takes the constant from the argon2 object, not a string. Drop the quotes: argon2.argon2id."}),
            B("argon2.verify returns a Promise. What keyword turns it into the real true or false before the ! checks it?",
              "`await` unwraps the Promise into an actual boolean. Without it, the if checks the Promise object itself, every object is truthy, so `!(promise)` is always false and EVERY password logs in. This bug has shipped in real login code, and typescript-eslint's no-misused-promises rule catches it.",
              hint="The keyword you use inside async functions to wait for a Promise.",
              wrong={"async": "async marks a function that returns a Promise. To get the value out of a Promise, use await."}),
            B("Fill in verify's arguments: the stored hash and what the user typed, in the right order.",
              "`argon2.verify(user.hash, password)` takes the stored hash first, then the password, and resolves to true or false. It reads the salt and cost settings out of the stored string and compares in constant time, so the !== timing leak from the old code is gone too. Watch out: bcrypt.compare takes them the other way round, password first.",
              hint="Stored hash first, then the password.",
              wrong={"password, user.hash": "Argument order is the classic gotcha: argon2.verify takes the stored hash first, then the password. bcrypt.compare is the one with the password first."}),
        ],
        harness=r'''(async () => {
  const h1 = await hashPassword("Summer2026!");
  const h2 = await hashPassword("Summer2026!");
  expect(h1 !== h2, "the same password still hashes differently each time (salted)", "two hashes of the same password were identical");
  expect(typeof h1 === "string" && h1.startsWith("$argon2id$"), "hashes are argon2id, with the salt and cost settings stored in the string", "expected the stored hash to start with $argon2id$, got " + String(h1).slice(0, 40));
  const alice = { name: "alice", hash: h1 };
  let who = null;
  try { who = await login(alice, "Summer2026!"); } catch (e) {}
  expect(who !== null && who.sub === "alice", "the right password still logs in", "the right password was rejected");
  let rejected = false;
  try { await login(alice, "summer2026!"); } catch (e) { rejected = true; }
  expect(rejected, "a wrong password is rejected", "a wrong password logged in");
  rejected = false;
  try { await login(alice, ""); } catch (e) { rejected = true; }
  expect(rejected, "an empty password is rejected", "an empty password logged in");
})().catch((e) => expect(false, "", "the code crashed: " + e.message));
''',
        forbid=["createHash", "md5"],
        note="The interview line: 'I would use argon2id or bcrypt from a well maintained library. A salt stops precomputed tables but does not slow down guessing; a slow, memory hard hash does.' OWASP's minimum for argon2id is 19 MiB of memory, 2 iterations, parallelism 1, and the package defaults are stronger than that. Because the settings live inside the stored string, you can raise them later: at each login, if argon2.needsRehash(stored) says the hash uses old settings, rehash the password the user just typed. With bcrypt it is await bcrypt.hash(password, 12) and await bcrypt.compare(password, stored), password first, and bcrypt only uses the first 72 bytes of a password. Slow hashing also makes login expensive for your own server, so rate limit the endpoint.",
    ),
]

for _level, _lang, _group in ((7, "python", REVIEWS), (8, "java", JAVA_REVIEWS), (9, "javascript", JS_REVIEWS), (10, "python", EXTRA_REVIEWS)):
    for _r in _group:
        _r["kind"] = "review"
        _r["level"] = _level
        _r.setdefault("lang", _lang)
        _r["solution"] = _r["fix"]
    DRILLS.extend(_group)

for _d in DRILLS:
    _d.setdefault("kind", "build")
    _d["template"] = _d["solution"]
    _d["answers"] = MARK.findall(_d["template"])
    _d["solution"] = strip_marks(_d["template"])
    if len(_d["answers"]) != len(_d["blanks"]):
        raise SystemExit(f"drill {_d['id']}: {len(_d['answers'])} marks but {len(_d['blanks'])} blanks")

BY_ID = {d["id"]: d for d in DRILLS}

# ----------------------------------------------------------------------------
# Progress and files
# ----------------------------------------------------------------------------


def load_progress():
    try:
        p = json.loads(PROGRESS.read_text())
    except (OSError, ValueError):
        p = {}
    p.setdefault("passed", [])
    p.setdefault("blanks", [])
    p.setdefault("scores", {})
    p.setdefault("seen_intro", False)
    return p


def save_progress(p):
    HOME.mkdir(parents=True, exist_ok=True)
    PROGRESS.write_text(json.dumps(p, indent=2))


def mark_done(d, key, score=None):
    p = load_progress()
    if d["id"] not in p[key]:
        p[key].append(d["id"])
        p[key].sort()
    if score is not None:
        p["scores"][str(d["id"])] = score
    save_progress(p)


def ext(d):
    return "sh" if d["lang"] == "bash" else "py"


def solution_path(d):
    return WORK / f"{d['id']:02d}_{d['slug']}.{ext(d)}"


def run_command_for(d, path):
    return f'bash "{path}"' if d["lang"] == "bash" else f'python3 "{path}"'


def starter_text(d):
    path = solution_path(d)
    task = re.sub(r"`([^`]+)`", r"\1", d["task"])
    body = textwrap.fill(" ".join(task.split()), width=74, initial_indent="# ", subsequent_indent="# ")
    shape = "\n".join("#   " + l for l in d["shape"].splitlines())
    head = SH if d["lang"] == "bash" else ""
    return (
        f"{head}"
        f"# Drill {d['id']}: {d['title']}\n"
        f"#\n{body}\n#\n"
        f"# Output shape:\n{shape}\n#\n"
        f"# This file runs from inside the data folder, so open files by name.\n"
        f"# Try it:    cd \"{DATA}\" && {run_command_for(d, path)}\n"
        f"# Check it:  python3 {SCRIPT_NAME} check {d['id']}\n\n"
    )


def create_starter(d):
    path = solution_path(d)
    if not path.exists():
        path.write_text(starter_text(d))
        if d["lang"] == "bash":
            path.chmod(0o755)
        return True
    return False


def code_lines(src):
    out = []
    for l in src.splitlines():
        s = l.strip()
        if not s or s.startswith("#"):
            continue
        out.append(l)
    return out


# ----------------------------------------------------------------------------
# Display
# ----------------------------------------------------------------------------

INTRO = f"""\
How it works

  Every drill opens with a short lesson: the exact commands and methods,
  what each one returns, a peek at the data, and the task.

  Then you fill in the blanks. The solution is on screen with pieces
  missing, and you type each missing piece. After every blank you get the
  reasoning for why it is done that way. Type ? for a hint, ! to see the
  answer, q to stop. An answer that differs from mine but still works
  is accepted too, because the checker actually runs it.

  When the blanks feel easy, write the same drill from scratch (w). You
  get a starter file, write it in any editor, and the checker runs it.

  Levels 7 to 10 are secure code review: spot the bug, name it, watch it
  get exploited, fill in the fix, then prove the fix works. Level 7 is
  Python and Bash, level 8 is Java, level 9 is JavaScript on Node, and
  level 10 adds mass assignment, insecure randomness, JWT bugs and
  argon2 password hashing in Python and Node. The same bugs show up in
  each language, so doing one
  in every language is a great way to see what changes and what does not.

Good to know

  Scripts run from the data folder, so files are opened by name (auth.log).
  Bash drills always run with bash, even if your terminal uses fish or zsh.
  To try commands by hand, cd into the data folder and type bash first.
  Drills ease in: warmups first, real scripts and code review last.

Folders

  data:  {DATA}
  work:  {WORK}
"""


def done_mark(flag):
    return green("✓") if flag else dim("·")


def print_list():
    p = load_progress()
    blanks, written = set(p["blanks"]), set(p["passed"])
    print()
    print("  " + heading("AppSec Drills") + dim(f"    {len(blanks | written)} of {len(DRILLS)} drills done"))
    print("  " + dim("marks: filled the blanks, wrote it from scratch (either one counts as done)"))
    level = None
    for d in DRILLS:
        if d["level"] != level:
            level = d["level"]
            print()
            print("  " + bold(f"Level {level}  {LEVELS[level]}"))
        if d["kind"] == "build":
            marks = done_mark(d["id"] in blanks) + done_mark(d["id"] in written)
        else:
            marks = done_mark(d["id"] in blanks) + " "
        print(f"    {marks}  {d['id']:>2}  {lang_tag(d['lang'])}  {d['title']}")
    print()


def peek(files):
    w = width() - 8
    out = []
    for name in files:
        p = DATA / name
        if p.is_dir():
            out.append("  " + bold(name + "/"))
            for f in sorted(x for x in p.rglob("*") if x.is_file()):
                out.append("    " + dim(os.path.relpath(f, DATA)))
        else:
            out.append("  " + bold(name) + dim(f"   ({len(p.read_text().splitlines())} lines)"))
            for l in p.read_text().splitlines()[:3]:
                out.append("    " + dim(l if len(l) <= w else l[: w - 3] + "..."))
    return "\n".join(out)


def banner(d):
    print()
    print(rule())
    print("  " + dim(f"Drill {d['id']} of {len(DRILLS)}   Level {d['level']}: {LEVELS[d['level']]}   ") + lang_tag(d["lang"]).strip())
    print("  " + heading(d["title"]))
    print(rule())
    print()


def print_code(lines, start=1, focus=None, numbered=True):
    for n, l in enumerate(lines, start):
        num = dim(f"{n:>3}  ") if numbered else ""
        text = l if focus is None or n == focus else dim(strip_ansi(l))
        print("  " + num + text)


ANSI = re.compile(r"\033\[[0-9;]*m")


def strip_ansi(s):
    return ANSI.sub("", s)


def show(d):
    banner(d)
    if d["kind"] == "review":
        print("  " + bold("CONTEXT"))
        print(wrap(d["context"], indent=4))
        print()
        print("  " + bold("THE CODE"))
        print_code(d["code"].rstrip("\n").splitlines())
        print()
        return
    print("  " + bold("TOOLKIT"))
    for code, explain in d["toolkit"]:
        print("    " + cyan(code))
        print(wrap(explain, indent=8))
    print()
    print("  " + bold("DATA") + dim("  (first lines of each file)"))
    print(peek(d["files"]))
    print()
    print("  " + bold("TASK"))
    print(wrap(d["task"], indent=4))
    print()
    print("  " + bold("OUTPUT SHAPE"))
    for l in d["shape"].splitlines():
        print("    " + l)
    print()


def show_write(d):
    created = create_starter(d)
    path = solution_path(d)
    print()
    print("  " + bold("WRITE IT FROM SCRATCH") + (green("  (starter file created)") if created else ""))
    print(wrap("Open this file in any editor, write the whole solution, save it, then check it here with c.", indent=4))
    print("    " + str(path))
    print("    " + dim("try it:   ") + f'cd "{DATA}" && {run_command_for(d, path)}')
    print("    " + dim("check it: ") + f"python3 {SCRIPT_NAME} check {d['id']}")
    print()


def show_hint(d):
    print()
    print("  " + bold(yellow("HINT")))
    print(wrap(d["hint"] if d["kind"] == "build" else d["spot_hint"], indent=4))
    print()


def show_note(d):
    if d.get("note"):
        print()
        print("  " + bold("INTERVIEW ANGLE"))
        print(wrap(d["note"], indent=4))


def show_solution(d):
    print()
    print("  " + bold(green("REFERENCE ANSWER" if d["kind"] == "build" else "THE FIX")))
    for l in d["solution"].rstrip("\n").splitlines():
        print("    " + cyan(l))
    show_note(d)
    print()


# ----------------------------------------------------------------------------
# Running and checking scripts
# ----------------------------------------------------------------------------


def normalize(text, paths=False):
    out = []
    for line in text.splitlines():
        line = " ".join(line.split())
        if paths:
            line = re.sub(r"/{2,}", "/", line)
            if line.startswith("./"):
                line = line[2:]
        out.append(line)
    while out and out[-1] == "":
        out.pop()
    while out and out[0] == "":
        out.pop(0)
    return out


def run_file(d, path, args, timeout=TIMEOUT):
    if d["lang"] == "bash":
        cmd = ["bash", str(path)] + args
        env = dict(os.environ, LC_ALL="C", LANG="C")
    else:
        cmd = [sys.executable, str(path)] + args
        env = dict(os.environ)
    return subprocess.run(cmd, cwd=str(DATA), capture_output=True, text=True,
                          timeout=timeout, env=env, stdin=subprocess.DEVNULL)


def cases_for(d):
    return d.get("cases") or [{"args": [], "expect": d["expect"]}]


def describe_args(args):
    return "with no arguments" if not args else "with: " + " ".join(args)


def evaluate_case(d, path, case, timeout=TIMEOUT):
    r = dict(ok=False, timeout=False, proc=None, expected=None, got=None)
    try:
        proc = run_file(d, path, case["args"], timeout)
    except subprocess.TimeoutExpired:
        r["timeout"] = True
        return r
    r["proc"] = proc
    if "fail" in case:
        combined = (proc.stdout + proc.stderr).lower()
        r["ok"] = proc.returncode != 0 and case["fail"] in combined
        return r
    r["expected"] = normalize("\n".join(case["expect"]()), d.get("norm_paths", False))
    r["got"] = normalize(proc.stdout, d.get("norm_paths", False))
    r["ok"] = r["got"] == r["expected"]
    return r


def explain_mismatch(expected, got):
    print("    " + dim(f"expected {len(expected)} line(s), yours printed {len(got)}"))
    for i in range(max(len(expected), len(got))):
        e = expected[i] if i < len(expected) else None
        g = got[i] if i < len(got) else None
        if e != g:
            print(f"    first difference at line {i + 1}")
            print("      expected: " + (green(e) if e is not None else dim("(nothing)")))
            print("      yours:    " + (red(g) if g is not None else dim("(nothing)")))
            break
    missing = [l for l in expected if l not in got]
    extra = [l for l in got if l not in expected]
    if not missing and not extra:
        if len(expected) != len(got):
            print("    " + yellow("Same lines, but a different number of repeats. Check how you remove duplicates."))
        else:
            print("    " + yellow("Right lines, wrong order. Check your sort (numeric? reversed?)."))
        return
    if missing:
        print("    missing from yours:")
        for l in missing[:6]:
            print("      " + green(l))
        if len(missing) > 6:
            print("      " + dim(f"...and {len(missing) - 6} more"))
    if extra:
        print("    extra in yours:")
        for l in extra[:6]:
            print("      " + red(l))
        if len(extra) > 6:
            print("      " + dim(f"...and {len(extra) - 6} more"))


def report_case(d, case, r, multi):
    label = describe_args(case["args"])
    prefix = (label + ": ") if multi else ""
    if r["timeout"]:
        print("  " + red("✗ ") + prefix + f"still running after {TIMEOUT} seconds.")
        print(wrap("If nothing is happening, a command is probably waiting for keyboard input because it never got a filename.", indent=4))
        return
    proc = r["proc"]
    if "fail" in case:
        if r["ok"]:
            print("  " + green("✓ ") + f"{label}: exited {proc.returncode} with a message containing \"{case['fail']}\"")
        else:
            print("  " + red("✗ ") + f"{label}: should exit nonzero and print a message containing \"{case['fail']}\"")
            print("    " + dim(f"exit code was {proc.returncode}"))
            for l in (proc.stdout + proc.stderr).strip().splitlines()[:5]:
                print("    " + dim("| " + l))
        return
    if r["ok"]:
        print("  " + green("✓ ") + prefix + f"output matches ({len(r['expected'])} line(s))")
        return
    print("  " + red("✗ ") + prefix + "output does not match yet")
    if proc.returncode != 0:
        print("    " + yellow(f"the script exited with code {proc.returncode}"))
    err = proc.stderr.strip().splitlines()
    if err:
        print("    errors printed by the script:")
        for l in err[:8]:
            print("      " + red(l))
        if not r["got"]:
            return
    if not r["got"]:
        print("    " + dim("the script printed nothing to stdout"))
        return
    explain_mismatch(r["expected"], r["got"])


def static_problem(d, src):
    """Return a message if the source breaks a require or forbid rule."""
    joined = "\n".join(code_lines(src)) if d["kind"] == "build" else src
    for needed in d.get("require", []):
        if needed not in joined:
            return f"this drill needs you to use {needed}"
    for banned in d.get("forbid", []):
        if banned in joined:
            return f"no {banned} in this drill: that is the unsafe pattern it teaches you to avoid"
    return None


def check(d, path=None, record=True):
    if d["kind"] == "review":
        print("  Review drills are interactive. Run: " + cyan(f"python3 {SCRIPT_NAME} blanks {d['id']}"))
        return False
    path = path or solution_path(d)
    if not path.exists():
        create_starter(d)
        print("  " + yellow("I created your starter file. Write your answer there first:"))
        print("    " + str(path))
        return False
    src = path.read_text()
    code = code_lines(src)
    if d["lang"] == "bash":
        code = [l for l in code if not l.startswith("#!")]
    if not code:
        print("  " + yellow("Your file only has the starter comments so far. Write your answer in:"))
        print("    " + str(path))
        return False
    problem = static_problem(d, src)
    if problem:
        print("  " + red("✗ ") + problem)
        return False
    cases = cases_for(d)
    multi = len(cases) > 1
    ok = True
    for case in cases:
        r = evaluate_case(d, path, case)
        report_case(d, case, r, multi)
        ok = ok and r["ok"]
    if not ok and d.get("needs") and shutil.which(d["needs"]) is None:
        print("  " + yellow(f"Note: {d['needs']} is not installed. On macOS: brew install {d['needs']}"))
    if ok and record:
        mark_done(d, "passed")
    return ok


def build_passes(d, src, timeout=10):
    if static_problem(d, src):
        return False
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"attempt.{ext(d)}"
        path.write_text(src)
        for case in cases_for(d):
            if not evaluate_case(d, path, case, timeout)["ok"]:
                return False
    return True


# ----------------------------------------------------------------------------
# Running code review programs
# ----------------------------------------------------------------------------


_TOOL_CACHE = {}

INSTALL_HINT = {
    "java": "Java is not installed, or javac is not on your PATH. On macOS: brew install openjdk, then run the one line brew prints to put it on your PATH, and open a new terminal.",
    "javascript": "Node.js is not installed, or node is not on your PATH. On macOS: brew install node, then open a new terminal.",
}


def tool_ready(lang):
    """True when the compiler or runtime for this language works on this machine."""
    if lang not in ("java", "javascript"):
        return True
    if lang not in _TOOL_CACHE:
        cmds = [["javac", "-version"], ["java", "-version"]] if lang == "java" else [["node", "--version"]]
        ok = True
        for c in cmds:
            try:
                ok = ok and subprocess.run(c, capture_output=True, timeout=30,
                                           stdin=subprocess.DEVNULL).returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                ok = False
        _TOOL_CACHE[lang] = ok
    return _TOOL_CACHE[lang]


def java_harness(d, part):
    body = d.get("setup", "") + "\n" + d[part]
    return (JAVA_IMPORTS + "\npublic class Harness {\n    public static void main(String[] args) throws Exception {\n"
            + textwrap.indent(body, " " * 8) + "\n    }\n}\n" + d.get("java_extra", ""))


def run_review_program(d, code, part, timeout=TIMEOUT):
    """Run code plus its setup and the demo or harness in a fresh temp folder.
    Returns a CompletedProcess, or None on timeout."""
    lang = d["lang"]
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ)
        try:
            if lang == "python":
                path = Path(tmp) / "review.py"
                path.write_text(PY_PRELUDE + "\n" + code + "\n\n" + d.get("setup", "") + "\n\n" + d[part])
                cmd = [sys.executable, str(path)]
            elif lang == "javascript":
                path = Path(tmp) / "review.js"
                path.write_text(JS_PRELUDE + "\n" + code + "\n\n" + d.get("setup", "") + "\n\n" + d[part])
                cmd = ["node", str(path)]
            elif lang == "java":
                (Path(tmp) / "Review.java").write_text(code)
                (Path(tmp) / "Check.java").write_text(JAVA_CHECK)
                (Path(tmp) / "Harness.java").write_text(java_harness(d, part))
                comp = subprocess.run(["javac", "-nowarn", "-encoding", "UTF-8", "-d", "out",
                                       "Review.java", "Check.java", "Harness.java"],
                                      cwd=tmp, capture_output=True, text=True, timeout=timeout,
                                      env=env, stdin=subprocess.DEVNULL)
                if comp.returncode != 0:
                    return comp
                cmd = ["java", "-cp", "out", "Harness"]
            else:
                (Path(tmp) / "subject.sh").write_text(code)
                path = Path(tmp) / "review.sh"
                path.write_text(SH_PRELUDE + d[part])
                cmd = ["bash", str(path)]
                env.update(LC_ALL="C", LANG="C")
            runs = d.get("runs") if part == "harness" and d.get("runs") else [{}]
            run_keys = {k for r in runs for k in r}
            outs, errs, code_ = [], [], 0
            for run in runs:
                run_env = {k: v for k, v in env.items() if k not in run_keys}
                run_env.update(run)
                p = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True,
                                   timeout=timeout, env=run_env, stdin=subprocess.DEVNULL)
                outs.append(p.stdout)
                errs.append(p.stderr)
                if p.returncode != 0:
                    code_ = p.returncode
                    break
            return subprocess.CompletedProcess(cmd, code_, "".join(outs), "".join(errs))
        except subprocess.TimeoutExpired:
            return None


def review_passes(d, code, timeout=TIMEOUT):
    if not tool_ready(d["lang"]) or static_problem(d, code):
        return False
    proc = run_review_program(d, code, "harness", timeout)
    return proc is not None and proc.returncode == 0 and "FAIL" not in proc.stdout


def passes(d, src):
    return build_passes(d, src) if d["kind"] == "build" else review_passes(d, src)


def print_program_output(proc, indent=4):
    pad = " " * indent
    if proc is None:
        print(pad + red(f"timed out after {TIMEOUT} seconds"))
        return
    for l in proc.stdout.rstrip("\n").splitlines():
        if l.startswith("ok   "):
            print(pad + green("✓ ") + l[5:])
        elif l.startswith("FAIL "):
            print(pad + red("✗ ") + l[5:])
        else:
            print(pad + dim("| ") + l)
    if proc.returncode == 0:
        return
    noise = ("Picked up ", "Note: ", "(node:", "(Use `node --trace")
    err = [l for l in proc.stderr.splitlines()
           if l.strip() and not l.startswith(noise)
           and not re.match(r"\s+at ", l) and not re.match(r"\s*\.\.\. \d+ more", l)]
    if not err:
        return
    shown = err[-4:] if any("Traceback" in l for l in err) else err[:6]
    for l in shown:
        print(pad + red(l))


# ----------------------------------------------------------------------------
# Fill in the blanks
# ----------------------------------------------------------------------------


def clean_answer(raw):
    s = raw.strip()
    if len(s) >= 2 and s[0] == "`" and s[-1] == "`":
        s = s[1:-1].strip()
    return s


def norm_answer(s):
    return " ".join(clean_answer(s).split())


def same_answer(a, b, lang):
    a, b = norm_answer(a), norm_answer(b)
    if a == b:
        return True
    return lang in ("python", "java", "javascript") and a.replace(" ", "") == b.replace(" ", "")


def with_answer(d, i, value):
    answers = list(d["answers"])
    answers[i] = value
    return fill(d["template"], answers)


def judge(d, i, answer):
    """Returns ("exact" | "works" | "wrong", feedback or None)."""
    b = d["blanks"][i]
    lang = d["lang"]
    if same_answer(answer, d["answers"][i], lang) or any(same_answer(answer, a, lang) for a in b["alts"]):
        return "exact", None
    for w, msg in b["wrong"].items():
        if same_answer(answer, w, lang):
            return "wrong", msg
    if b["strict"]:
        return "wrong", None
    if not tool_ready(lang):
        return "wrong", None
    if lang == "java":
        print("    " + dim("(compiling and running your answer...)"))
    if passes(d, with_answer(d, i, clean_answer(answer))):
        return "works", None
    return "wrong", None


def render(template, answers, current):
    count = [0]

    def rep(m):
        i = count[0]
        count[0] += 1
        if answers[i] is not None:
            return green(answers[i])
        if i == current:
            return bold(yellow(f"[__{i + 1}__]"))
        return yellow(f"[__{i + 1}__]")

    return MARK.sub(rep, template).rstrip("\n").splitlines()


def blank_line_numbers(template):
    return [template.count("\n", 0, m.start()) + 1 for m in MARK.finditer(template)]


def print_window(template, answers, i, line_no):
    lines = render(template, answers, i)
    lo = max(1, line_no - 2)
    hi = min(len(lines), line_no + 1)
    print_code(lines[lo - 1:hi], start=lo, focus=line_no)


def is_command(cmd, word, symbol, d, i):
    """? and ! are commands unless they are themselves a valid answer."""
    if cmd.lower() == word:
        return True
    if cmd == symbol:
        valid = [d["answers"][i]] + d["blanks"][i]["alts"]
        return symbol not in [v.strip() for v in valid]
    return False


def hint_text(d, b, answer, level):
    """Hints get more specific each time: the written hint, then the opening characters."""
    if level == 0:
        if b["hint"]:
            return b["hint"]
        if d["kind"] == "build":
            return "Look back at the toolkit above for the line that does this job."
    if len(answer) <= 2:
        return f"It is {len(answer)} character{'s' if len(answer) > 1 else ''} long and starts with `{answer[0]}`."
    share = 3 if (level == 1 and (b["hint"] or d["kind"] == "build")) else 2
    return f"It starts with `{answer[:max(1, len(answer) // share)]}`"


def fill_blanks(d, title=True):
    """Walk through every blank. Returns (answers, first_try) or None if the user quits."""
    template, blanks, canon = d["template"], d["blanks"], d["answers"]
    n = len(blanks)
    answers = [None] * n
    where = blank_line_numbers(template)
    first_try = 0
    if title:
        print("  " + bold("FILL IN THE BLANKS"))
    print(wrap("Type the missing piece for each numbered blank. Type ? for a hint (ask again for a bigger one), ! to see the answer, q to stop.", indent=4))
    if len(template.rstrip("\n").splitlines()) > 4:
        print()
        print_code(render(template, answers, 0))
    for i, b in enumerate(blanks):
        print()
        print("  " + bold(f"Blank {i + 1} of {n}"))
        print_window(template, answers, i, where[i])
        print(wrap(b["q"], indent=4))
        misses = 0
        level = 0

        def give_hint():
            print(wrap(yellow("Hint: ") + hint_text(d, b, canon[i], level), indent=4))

        while True:
            raw = ask("  " + yellow(f"[{i + 1}]") + " > ")
            cmd = raw.strip()
            if cmd.lower() in ("q", "quit"):
                return None
            if not cmd:
                continue
            if is_command(cmd, "hint", "?", d, i):
                give_hint()
                level += 1
                continue
            if is_command(cmd, "show", "!", d, i):
                answers[i] = canon[i]
                print("    The answer is " + green(canon[i]))
                print(wrap(b["why"], indent=4))
                break
            verdict, msg = judge(d, i, raw)
            if verdict in ("exact", "works"):
                answers[i] = clean_answer(raw)
                if misses == 0:
                    first_try += 1
                if verdict == "exact":
                    print("    " + green(bold("✓ Correct.")))
                else:
                    print("    " + green(bold("✓ That works too.")) + " The answer I had in mind: " + green(canon[i]))
                print(wrap(b["why"], indent=4))
                break
            misses += 1
            print("    " + red(bold("✗ Not quite.")))
            if msg:
                print(wrap(msg, indent=4))
            if misses == 1:
                if not msg:
                    give_hint()
                    level += 1
                print(wrap(dim("Try again, or type ! to see the answer."), indent=4))
            else:
                print("    The answer is " + green(canon[i]))
                print(wrap(b["why"], indent=4))
                answers[i] = canon[i]
                break
    return answers, first_try


def score_line(first_try, n):
    if first_try == n:
        return green(bold(f"Clean sweep: all {n} blanks on the first try."))
    return bold(f"{first_try} of {n} blanks on the first try.") + dim("  Run it again later and aim for all of them.")


def finish_build(d, answers, first_try):
    src = fill(d["template"], answers)
    print()
    print(rule("-"))
    print("  " + bold("YOUR COMPLETED SCRIPT"))
    print_code([green(l) for l in src.rstrip("\n").splitlines()])
    print()
    print("  " + bold("RUNNING IT ON THE DATA"))
    cases = cases_for(d)
    multi = len(cases) > 1
    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"filled.{ext(d)}"
        path.write_text(src)
        for case in cases:
            r = evaluate_case(d, path, case)
            if r["ok"] and r["proc"] is not None:
                if "fail" in case:
                    msg = (r["proc"].stdout + r["proc"].stderr).strip().splitlines()
                    print("  " + green("✓ ") + f"{describe_args(case['args'])}: exited {r['proc'].returncode} and printed: " + dim(msg[0] if msg else ""))
                else:
                    print("  " + green("✓ ") + (describe_args(case["args"]) + ": " if multi else "") + f"output matches the expected answer ({len(r['got'])} line(s))")
                    for l in r["got"][:8]:
                        print("      " + dim("| ") + l)
                    if len(r["got"]) > 8:
                        print("      " + dim(f"| ...and {len(r['got']) - 8} more"))
            else:
                report_case(d, case, r, multi)
            ok = ok and r["ok"]
    if not ok:
        print()
        print(wrap(yellow("Each of your answers worked on its own, but this combination does not. Compare with the reference answer (s)."), indent=4))
    show_note(d)
    print()
    print("  " + score_line(first_try, len(answers)))
    if ok:
        mark_done(d, "blanks", f"{first_try}/{len(answers)}")
        print("  " + dim("Next: press w to write this one from scratch, or n for the next drill."))
    print()
    return ok


# ----------------------------------------------------------------------------
# Code review flow
# ----------------------------------------------------------------------------


def ask_step(prompt, accept, hint, reveal):
    """Two tries, with ? for a hint and ! to reveal. Returns True if right first time,
    False otherwise, None if the user quits."""
    misses = 0
    while True:
        raw = ask(prompt).strip()
        if raw.lower() in ("q", "quit"):
            return None
        if not raw:
            continue
        if raw in ("?", "hint"):
            print(wrap(yellow("Hint: ") + hint, indent=4))
            continue
        if raw in ("!", "show"):
            reveal()
            return False
        if accept(raw):
            print("    " + green(bold("✓ Yes.")))
            return misses == 0
        misses += 1
        if misses == 1:
            print("    " + red(bold("✗ Not quite.")))
            print(wrap(yellow("Hint: ") + hint, indent=4))
        else:
            print("    " + red(bold("✗ Not quite.")))
            reveal()
            return False


def run_review(d):
    show(d)
    code_lines_ = d["code"].rstrip("\n").splitlines()
    score = 0

    # Step 1: spot it
    print("  " + bold("STEP 1  SPOT IT"))
    print(wrap("Which line has the problem? Type its line number.", indent=4))

    def reveal_line():
        shown = d["lines"] if len(d["lines"]) <= 2 else d["lines"][:1]
        label = " and ".join(str(n) for n in shown)
        print(f"    It is line{'s' if len(shown) > 1 else ''} {label}:")
        for n in shown:
            print("      " + dim(f"{n:>3}  ") + red(code_lines_[n - 1].strip()))

    r = ask_step("  " + yellow("line") + " > ",
                 lambda a: a.isdigit() and int(a) in d["lines"],
                 d["spot_hint"], reveal_line)
    if r is None:
        return False
    score += int(r)
    if d.get("spot_note"):
        print(wrap(d["spot_note"], indent=4))

    # Step 2: name it
    print()
    print("  " + bold("STEP 2  NAME IT"))
    print(wrap("What kind of vulnerability is this? A name or a CWE number is fine.", indent=4))

    def reveal_name():
        print("    It is " + bold(d["name"]) + ".")

    r = ask_step("  " + yellow("name") + " > ",
                 lambda a: any(k in a.lower() for k in d["names"]),
                 "Think about what the attacker gets to inject, read or bypass. Common names: SQL injection, XSS, command injection, path traversal, IDOR, SSRF, CSRF, insecure deserialization, hardcoded secret, weak password hashing.", reveal_name)
    if r is None:
        return False
    score += int(r)
    print()
    print("    " + bold(d["name"]) + "  " + dim(d["cwe"]))
    print(wrap(d["explain"], indent=4))

    # Step 3: see it
    print()
    print("  " + bold("STEP 3  SEE IT"))
    print(wrap(d["attack"], indent=4))
    ready = tool_ready(d["lang"])
    if d.get("demo") and ready:
        print()
        if d["lang"] == "java":
            print("      " + dim("(compiling and running, a few seconds...)"))
        print_program_output(run_review_program(d, d["code"], "demo"), indent=6)
    elif d.get("demo"):
        print()
        print(wrap(yellow("Skipping the live demo. ") + INSTALL_HINT[d["lang"]], indent=4))
    print()
    if ask("  " + dim("Press Enter to fix it (q to stop) > ")).strip().lower() in ("q", "quit"):
        return False

    # Step 4: fix it
    print()
    print("  " + bold("STEP 4  FIX IT"))
    result = fill_blanks(d, title=False)
    if result is None:
        return False
    answers, first_try = result
    fixed = fill(d["template"], answers)

    # Step 5: prove it
    print()
    print(rule("-"))
    print("  " + bold("YOUR FIXED CODE"))
    print_code([green(l) for l in fixed.rstrip("\n").splitlines()])
    print()
    print("  " + bold("STEP 5  PROVE IT") + dim("  (the attacks run again, against your fix)"))
    problem = static_problem(d, fixed)
    if problem:
        print("    " + red("✗ ") + problem)
        ok = False
    elif not ready:
        print(wrap(yellow("Skipping the proof, so this one is not marked done yet. ") + INSTALL_HINT[d["lang"]], indent=4))
        ok = False
    else:
        proc = run_review_program(d, fixed, "harness")
        print_program_output(proc)
        ok = proc is not None and proc.returncode == 0 and "FAIL" not in proc.stdout
        if not ok:
            print(wrap(yellow("The fix did not hold up. Compare with the reference fix (s)."), indent=4))
    show_note(d)
    total = 2 + len(answers)
    got = score + first_try
    print()
    print("  " + score_line(got, total).replace("blanks", "steps"))
    if ok:
        mark_done(d, "blanks", f"{got}/{total}")
    print()
    return ok


# ----------------------------------------------------------------------------
# Interactive menu
# ----------------------------------------------------------------------------


def ask(prompt):
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        print()
        return "q"


def next_unfinished(after=0):
    p = load_progress()
    done = set(p["blanks"]) | set(p["passed"])
    for d in DRILLS:
        if d["id"] > after and d["id"] not in done:
            return d
    for d in DRILLS:
        if d["id"] not in done:
            return d
    return None


def run_blanks(d):
    """Full fill in the blanks experience for one drill."""
    if d["kind"] == "review":
        return run_review(d)
    result = fill_blanks(d)
    if result is None:
        print()
        return False
    return finish_build(d, *result)


BUILD_MENU = "  [Enter] blanks  [w] write it  [c] check  [h] hint  [s] solution  [r] reprint  [n] next  [m] menu > "
REVIEW_MENU = "  [Enter] start again  [s] the fix  [n] next  [m] menu > "


def drill_loop(d):
    while True:
        if d["kind"] == "review":
            run_review(d)
        else:
            show(d)
        nxt = drill_menu(d)
        if nxt is None:
            return
        d = nxt


def drill_menu(d):
    """Returns the next drill to open, or None to go back to the menu."""
    while True:
        k = ask(bold(REVIEW_MENU if d["kind"] == "review" else BUILD_MENU)).strip().lower()
        if k == "" :
            if d["kind"] == "review":
                run_review(d)
            else:
                print()
                run_blanks(d)
        elif k == "w" and d["kind"] == "build":
            show_write(d)
        elif k == "c" and d["kind"] == "build":
            print()
            if check(d):
                print()
                print("  " + green(bold("Passed.")) + " You wrote it from scratch.")
            print()
        elif k == "h":
            show_hint(d)
        elif k == "s":
            if ask("  Show the answer? (y/n) ").strip().lower().startswith("y"):
                show_solution(d)
        elif k == "r":
            show(d)
        elif k == "n":
            nxt = next_unfinished(d["id"]) or BY_ID.get(d["id"] + 1)
            if nxt is None or nxt["id"] == d["id"]:
                print("  Nothing left after this one. Press m for the menu.")
                continue
            return nxt
        elif k in ("m", "b", "q", "menu"):
            return None


def interactive():
    ensure_ready()
    prog = load_progress()
    print()
    print("  " + heading("AppSec Drills") + dim("   Bash and Python practice for security scripting assessments"))
    if not prog.get("seen_intro"):
        print()
        print(wrap(INTRO, indent=2))
        prog["seen_intro"] = True
        save_progress(prog)
    while True:
        print_list()
        choice = ask(bold("  Drill number, n for next unfinished, ? for help, q to quit > ")).strip().lower()
        if choice in ("q", "quit", "exit"):
            return
        if choice in ("?", "help", "h"):
            print()
            print(wrap(INTRO, indent=2))
            continue
        d = None
        if choice == "n":
            d = next_unfinished()
            if d is None:
                print("  Every drill is done. Write the scripting drills from scratch next (w), or redo any of them cold.")
                continue
        elif choice.isdigit():
            d = BY_ID.get(int(choice))
        if d is None:
            print("  " + yellow("Type a drill number from the list."))
            continue
        drill_loop(d)


# ----------------------------------------------------------------------------
# Self test and command line
# ----------------------------------------------------------------------------


def selftest_drill(d, full=True):
    problems = []
    if d["kind"] == "build":
        if not build_passes(d, d["solution"], timeout=TIMEOUT):
            problems.append("the reference answer fails")
    else:
        if not review_passes(d, d["solution"]):
            proc = run_review_program(d, d["solution"], "harness")
            detail = "" if proc is None else (proc.stdout + proc.stderr).strip().splitlines()[-1:]
            problems.append(f"the reference fix fails its harness {detail}")
        if review_passes(d, d["code"]):
            problems.append("the vulnerable code passes the harness, so the harness misses the bug")
        if d.get("demo"):
            proc = run_review_program(d, d["code"], "demo")
            if proc is None or proc.returncode != 0:
                problems.append("the demo crashed: " + ("timeout" if proc is None else proc.stderr.strip()[-200:]))
        if max(d["lines"]) > len(d["code"].splitlines()):
            problems.append("a spot it line number is past the end of the code")
    for i, b in enumerate(d["blanks"]):
        for alt in b["alts"]:
            if not passes(d, with_answer(d, i, alt)):
                problems.append(f"blank {i + 1}: listed alternative {alt!r} does not work")
        if not b["strict"] and full:
            for w in b["wrong"]:
                if passes(d, with_answer(d, i, w)):
                    problems.append(f"blank {i + 1}: {w!r} is marked wrong but works")
            if passes(d, with_answer(d, i, "")):
                problems.append(f"blank {i + 1}: an empty answer works, so this blank should be strict")
    return problems


def selftest(full=False):
    ensure_ready()
    print()
    print("  " + heading("Self test") + dim("   every reference answer, alternative answer and fix, run for real"))
    if any(d["lang"] == "java" for d in DRILLS) and tool_ready("java"):
        print("  " + dim("The Java drills compile each time, so this takes a minute or two."))
    print()
    failures = 0
    for d in DRILLS:
        label = f"{d['id']:>2}  {d['title']}"
        if d.get("needs") and shutil.which(d["needs"]) is None:
            print("  " + yellow("skip ") + label + dim(f"   ({d['needs']} is not installed)"))
            continue
        if not tool_ready(d["lang"]):
            print("  " + yellow("skip ") + label + dim(f"   ({'a JDK' if d['lang'] == 'java' else 'Node.js'} is not installed)"))
            continue
        problems = selftest_drill(d, full=full or d["lang"] != "java")
        if problems:
            failures += 1
            print("  " + red("✗ ") + label)
            for p in problems:
                print("      " + red(p))
        else:
            extra = "reference" if d["kind"] == "build" else "fix holds, bug caught"
            print("  " + green("✓ ") + label + dim(f"   {extra}, {len(d['blanks'])} blanks"))
    print()
    if failures:
        print("  " + red(f"{failures} drill(s) failed the self test."))
        return 1
    print("  " + green("Everything passes on this machine."))
    return 0


def get_drill_arg(args):
    if len(args) < 2 or not args[1].isdigit() or int(args[1]) not in BY_ID:
        print(f"Give a drill number from 1 to {len(DRILLS)}, like: python3 {SCRIPT_NAME} {args[0]} 6")
        sys.exit(2)
    return BY_ID[int(args[1])]


def main(argv):
    if not argv:
        interactive()
        return 0
    cmd = argv[0].lower()
    ensure_ready()
    if cmd == "list":
        print_list()
    elif cmd in ("blanks", "fill"):
        d = get_drill_arg(argv)
        if d["kind"] == "build":
            show(d)
        return 0 if run_blanks(d) else 1
    elif cmd == "show":
        show(get_drill_arg(argv))
    elif cmd == "write":
        d = get_drill_arg(argv)
        if d["kind"] == "review":
            print("Review drills are interactive. Run: python3 " + SCRIPT_NAME + " blanks " + str(d["id"]))
            return 2
        show_write(d)
    elif cmd == "check":
        d = get_drill_arg(argv)
        print()
        ok = check(d)
        if ok:
            print()
            print("  " + green(bold("Passed.")) + " You wrote it from scratch.")
        print()
        return 0 if ok else 1
    elif cmd == "hint":
        show_hint(get_drill_arg(argv))
    elif cmd in ("solution", "answer"):
        show_solution(get_drill_arg(argv))
    elif cmd == "next":
        d = next_unfinished()
        if d:
            drill_loop(d)
        else:
            print("Every drill is done.")
    elif cmd == "where":
        print(f"data: {DATA}\nwork: {WORK}")
    elif cmd == "reset-data":
        build_data()
        print(f"Rebuilt the practice data in {DATA}. Your answers in {WORK} were not touched.")
    elif cmd == "selftest":
        return selftest(full="--full" in argv)
    elif cmd in ("help", "-h", "--help"):
        print(__doc__)
        print(INTRO)
    else:
        print(f"Unknown command: {cmd}\n")
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
