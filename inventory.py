"""Read-only, aggregate MIAB account database inventory; no secrets emitted.

Schema reference: mail-in-a-box setup/mail-users.sh and setup/migrate.py
(users, aliases, mfa, auto_aliases). MIAB has no separate domain-alias
table: a domain alias is an aliases/auto_aliases row from "@a" to "@b".
"""
import argparse
from collections import Counter
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import re
import sqlite3
import sys

SCHEMES = {"{SHA512-CRYPT}": "SHA512-CRYPT", "{BLF-CRYPT}": "BLF-CRYPT",
           "{SHA256-CRYPT}": "SHA256-CRYPT", "{ARGON2ID}": "ARGON2ID",
           "{ARGON2I}": "ARGON2I", "{SSHA512}": "SSHA512"}
MFA_TYPES = {"totp"}
# MIAB validate_quota(): "0" (unlimited) or digits with optional M/G suffix,
# passed to Dovecot as quota_rule "*:bytes=<value>" (bare digits are bytes).
QUOTA_RE = re.compile(r"^(\d+)([MG]?)$")
QUOTA_UNITS = {"": 1, "M": 1024 ** 2, "G": 1024 ** 3}


class UnsupportedSchema(Exception):
    pass


def quota_bytes(value):
    """Return (class, bytes) for a MIAB quota string; bytes None if unknown."""
    if value is None:
        return "absent", None
    text = str(value).strip().upper()
    match = QUOTA_RE.match(text)
    if not match:
        return "invalid", None
    number, unit = int(match.group(1)), match.group(2)
    if number == 0:
        return "unlimited", 0
    return {"": "bare_bytes", "M": "megabytes", "G": "gigabytes"}[unit], number * QUOTA_UNITS[unit]


def _domain(address):
    address = (address or "").strip().lower()
    return address.rpartition("@")[2] if "@" in address else ""


@contextmanager
def _open(path):
    path = Path(path).resolve(strict=True)
    if not path.is_file():
        raise UnsupportedSchema()
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"users", "aliases"} <= tables:
            raise UnsupportedSchema()
        cols = {t: {r[1] for r in db.execute(f"PRAGMA table_info({t})")}
                for t in ("users", "aliases", "auto_aliases", "mfa") if t in tables}
        if not {"email", "password"} <= cols["users"] or not {"source", "destination"} <= cols["aliases"]:
            raise UnsupportedSchema()
        yield db, tables, cols


def _alias_rows(db, cols, table):
    if table not in cols or not {"source", "destination"} <= cols[table]:
        return []
    senders = "permitted_senders" if "permitted_senders" in cols[table] else "NULL"
    return list(db.execute(f"SELECT source, destination, {senders} FROM {table}"))


def _db_facts(db, cols):
    has_quota = "quota" in cols["users"]
    users = {}
    for email, quota in db.execute(
            f"SELECT email, {'quota' if has_quota else 'NULL'} FROM users"):
        users[(email or "").strip().lower()] = quota_bytes(quota) if has_quota else ("absent", None)
    return users, _alias_rows(db, cols, "aliases"), _alias_rows(db, cols, "auto_aliases")


def _archived(users, mailboxes_root):
    if mailboxes_root is None:
        return None
    archived, root = set(), Path(mailboxes_root)
    for domain in os.listdir(root):
        if (root / domain).is_dir():
            for local in os.listdir(root / domain):
                address = f"{local}@{domain}".lower()
                if (root / domain / local).is_dir() and address not in users:
                    archived.add(address)
    return archived


def _user_schemes(db):
    """Scheme label per user, classified inside SQLite; hash values never reach Python."""
    cases = " ".join("WHEN substr(password,1,?)=? THEN ?" for _ in SCHEMES)
    args = [v for prefix, label in SCHEMES.items() for v in (len(prefix), prefix, label)]
    return {(email or "").strip().lower(): scheme for email, scheme in db.execute(
        f"SELECT email, CASE {cases} ELSE 'unknown' END FROM users", args)}


def source_facts(path, mailboxes_root=None):
    """Identity-bearing facts for in-memory comparison only. Never print or persist.

    Password values are never selected.
    """
    with _open(path) as (db, tables, cols):
        users, aliases, auto = _db_facts(db, cols)
        schemes = _user_schemes(db)
    return {"users": users, "aliases": aliases, "auto_aliases": auto, "schemes": schemes,
            "archived": _archived(users, mailboxes_root)}


def classify_aliases(rows):
    counts = Counter()
    domain_aliases = {}
    for source, destination, senders in rows:
        source = (source or "").strip().lower()
        dests = [d.strip().lower() for d in (destination or "").split(",") if d.strip()]
        if source.startswith("@") and dests and all(d.startswith("@") for d in dests):
            counts["domain_alias"] += 1
            if len(dests) == 1:
                domain_aliases[source[1:]] = dests[0][1:]
            else:
                counts["domain_alias_multi_target"] += 1
        elif source.startswith("@"):
            counts["catchall"] += 1
        else:
            counts["address"] += 1
        if len(dests) > 1:
            counts["multi_destination"] += 1
        if not dests:
            counts["empty_destination"] += 1
        if senders and str(senders).strip():
            counts["permitted_senders"] += 1
    return counts, domain_aliases


def inventory(path, mailboxes_root=None):
    return inventory_with_facts(path, mailboxes_root)[0]


def inventory_with_facts(path, mailboxes_root=None):
    """(aggregate summary, in-memory facts) from one read-only snapshot. Never print the facts."""
    with _open(path) as (db, tables, cols):
        users, aliases = cols["users"], cols["aliases"]
        counts = Counter()
        # Classify inside SQLite; never return actual hashes to Python.
        cases = " ".join("WHEN substr(password,1,?)=? THEN ?" for _ in SCHEMES)
        args = [v for prefix, label in SCHEMES.items() for v in (len(prefix), prefix, label)]
        for scheme, count in db.execute(
            f"SELECT CASE {cases} ELSE 'unknown' END AS scheme, count(*) FROM users GROUP BY 1", args
        ):
            counts[scheme] = count
        scalar = lambda sql: db.execute(sql).fetchone()[0]
        admins = None
        if "privileges" in users:
            admins = sum(1 for (p,) in db.execute("SELECT privileges FROM users")
                         if "admin" in (p or "").split("\n"))
        mfa_types = None
        if "mfa" in tables and "type" in cols["mfa"]:
            mfa_types = Counter()
            for (kind,) in db.execute("SELECT type FROM mfa"):
                mfa_types[kind if kind in MFA_TYPES else "other"] += 1
            mfa_types = dict(sorted(mfa_types.items()))
        result = {
            "schema_version": 2,
            "scope": "source-account-database-only",
            "users": scalar("SELECT count(*) FROM users"),
            "aliases": scalar("SELECT count(*) FROM aliases"),
            "catchall_candidates": scalar("SELECT count(*) FROM aliases WHERE source LIKE '@%'"),
            "password_scheme_counts": dict(sorted(counts.items())),
            "quota_column_present": "quota" in users,
            "privileges_column_present": "privileges" in users,
            "admin_users": admins,
            "permitted_senders_column_present": "permitted_senders" in aliases,
            "mfa_table_present": "mfa" in tables,
            "mfa_records": scalar("SELECT count(*) FROM mfa") if "mfa" in tables else None,
            "mfa_type_counts": mfa_types,
            "auto_aliases_table_present": "auto_aliases" in tables,
            # Retained for v1 compatibility; upstream MIAB has no such table.
            "domain_aliases_table_present": "domain_aliases" in tables,
            "migration_ready": False,
        }
        users_f, aliases_f, auto_f = _db_facts(db, cols)
        schemes_f = _user_schemes(db)
    facts = {"users": users_f, "aliases": aliases_f, "auto_aliases": auto_f, "schemes": schemes_f,
             "archived": _archived(users_f, mailboxes_root)}
    quota_classes = Counter(cls for cls, _ in facts["users"].values())
    alias_counts, _ = classify_aliases(facts["aliases"])
    auto_counts, _ = classify_aliases(facts["auto_aliases"])
    domains = {_domain(u) for u in facts["users"]} | {
        _domain(s) or (s or "").strip().lower()[1:] for s, _, _ in facts["aliases"]}
    domains.discard("")
    result.update({
        "user_domains": len({_domain(u) for u in facts["users"]} - {""}),
        "source_domains": len(domains),
        "quota_class_counts": dict(sorted(quota_classes.items())),
        "alias_class_counts": dict(sorted(alias_counts.items())),
        "auto_alias_records": len(facts["auto_aliases"]) if result["auto_aliases_table_present"] else None,
        "auto_alias_class_counts": dict(sorted(auto_counts.items())) if result["auto_aliases_table_present"] else None,
        "alias_sources_shadowing_users": sum(
            1 for s, _, _ in facts["aliases"] if (s or "").strip().lower() in facts["users"]),
        "archived_mailboxes": None if facts["archived"] is None else len(facts["archived"]),
    })
    return result, facts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", required=True, type=Path, help="Path to source users.sqlite")
    parser.add_argument("--mailboxes-root", type=Path,
                        help="Optional read-only path to mail/mailboxes for archived-account counts")
    args = parser.parse_args(argv)
    try:
        result = inventory(args.db, args.mailboxes_root)
    except (OSError, sqlite3.Error, UnsupportedSchema):
        print("Inventory failed: unavailable database or unsupported schema.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
