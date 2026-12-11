"""Synthetic MIAB and mailcow fixtures. Reserved names only (RFC 2606 .invalid/.test).

Every identifier below is fake. Tests assert that none of the SENTINELS
appear in any emitted report.
"""
import json
import sqlite3
from pathlib import Path

# Upstream MIAB schema (setup/mail-users.sh), current layout.
MIAB_SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE,
  password TEXT NOT NULL, extra, privileges TEXT NOT NULL DEFAULT '', quota TEXT NOT NULL DEFAULT '0');
CREATE TABLE aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL UNIQUE,
  destination TEXT NOT NULL, permitted_senders TEXT);
CREATE TABLE mfa (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, type TEXT NOT NULL,
  secret TEXT NOT NULL, mru_token TEXT, label TEXT, FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE auto_aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL UNIQUE,
  destination TEXT NOT NULL, permitted_senders TEXT);
"""

USERS = [
    # email, password, privileges, quota
    ("alpha@one.invalid", "{SHA512-CRYPT}$6$synthsalt$synthhash", "admin", "0"),
    ("bravo@one.invalid", "{SHA512-CRYPT}$6$synthsalt$synthhash", "", "500M"),
    ("charlie@one.invalid", "{BLF-CRYPT}synthblf", "", "2G"),
    ("delta@two.invalid", "{PLAIN-MD5}synthsecretvalue", "", "1024"),
    ("echo@two.invalid", "{SHA512-CRYPT}$6$synthsalt$synthhash", "", "bogus"),
]
ALIASES = [
    # source, destination, permitted_senders
    ("sales@one.invalid", "alpha@one.invalid,bravo@one.invalid", None),
    ("@one.invalid", "alpha@one.invalid", None),                  # catch-all
    ("@alias.invalid", "@one.invalid", None),                     # domain alias
    ("@split.invalid", "@one.invalid,@two.invalid", None),        # unsupported multi-target
    ("team@two.invalid", "delta@two.invalid", "alpha@one.invalid"),
    ("bravo@one.invalid", "alpha@one.invalid", None),             # shadows a user
    ("empty@two.invalid", "", None),
]
AUTO_ALIASES = [
    ("postmaster@one.invalid", "alpha@one.invalid", None),
    ("@xn--synthtic-b1a.invalid", "@one.invalid", None),
]
MFA = [(1, "totp", "synthetic-mfa-secret", None, "synthlabel")]

SENTINELS = [".invalid", "xn--", "alpha", "bravo", "charlie", "delta", "echo", "sales", "synth",
             "PLAIN-MD5", "mfa-secret", "target.test", "zulu", "$6$"]


def make_miab(path, users=USERS, aliases=ALIASES, auto=AUTO_ALIASES, mfa=MFA):
    with sqlite3.connect(path) as db:
        db.executescript(MIAB_SCHEMA)
        db.executemany("INSERT INTO users(email,password,privileges,quota) VALUES (?,?,?,?)", users)
        db.executemany("INSERT INTO aliases(source,destination,permitted_senders) VALUES (?,?,?)", aliases)
        db.executemany("INSERT INTO auto_aliases(source,destination,permitted_senders) VALUES (?,?,?)", auto)
        db.executemany("INSERT INTO mfa(user_id,type,secret,mru_token,label) VALUES (?,?,?,?,?)", mfa)
    db.close()
    return path


def make_mailboxes_root(root):
    """Maildir tree: every current user plus one archived account."""
    root = Path(root)
    for email, *_ in USERS:
        local, domain = email.split("@")
        (root / domain / local).mkdir(parents=True, exist_ok=True)
    (root / "one.invalid" / "foxtrot").mkdir(parents=True)
    (root / "one.invalid" / "stray-file").write_text("not a mailbox")
    return root


# Shapes follow mailcow data/web/api/openapi.yaml examples (quotas in bytes).
TARGET = {
    "version.json": {"version": "2026-11"},
    "domain_all.json": [
        {"domain_name": "one.invalid", "max_quota_for_mbox": 1073741824, "active": 1},
        {"domain_name": "target.test", "max_quota_for_mbox": 0, "active": "1"},
    ],
    "mailbox_all.json": [
        {"username": "alpha@one.invalid", "quota": 0, "active": 1, "domain": "one.invalid", "messages": 5},
        {"username": "zulu@one.invalid", "quota": "3221225472", "active": 2, "messages": 3},  # destination-only
        {"username": "zulu@target.test", "quota": 0, "active": 1, "messages": 0},           # out of scope
    ],
    "alias_all.json": [
        {"address": "sales@one.invalid", "goto": "alpha@one.invalid", "is_catch_all": 0, "active": 1},
        {"address": "@one.invalid", "goto": "null@localhost", "is_catch_all": 1, "active": 1},
    ],
    "alias_domain_all.json": [
        {"alias_domain": "alias.invalid", "target_domain": "target.test", "active": 1},
    ],
}


def make_target(directory, overrides=None, omit=()):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    data = dict(TARGET, **(overrides or {}))
    for name, payload in data.items():
        if name in omit:
            continue
        text = payload if isinstance(payload, str) else json.dumps(payload)
        (directory / name).write_text(text)
    return directory
