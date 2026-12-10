"""Read-only, aggregate MIAB account database inventory; no secrets emitted."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sqlite3
import sys
from contextlib import closing

SCHEMES = {"{SHA512-CRYPT}": "SHA512-CRYPT", "{BLF-CRYPT}": "BLF-CRYPT",
           "{SHA256-CRYPT}": "SHA256-CRYPT", "{ARGON2ID}": "ARGON2ID",
           "{ARGON2I}": "ARGON2I", "{SSHA512}": "SSHA512"}
class UnsupportedSchema(Exception):
    pass

def inventory(path):
    path = Path(path).resolve(strict=True)
    if not path.is_file():
        raise UnsupportedSchema()
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        def columns(table):
            return {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
        if not {"users", "aliases"} <= tables:
            raise UnsupportedSchema()
        users, aliases = columns("users"), columns("aliases")
        if not {"email", "password"} <= users or not {"source", "destination"} <= aliases:
            raise UnsupportedSchema()
        counts = Counter()
        # Classify inside SQLite; never return actual hashes to Python.
        cases = " ".join("WHEN substr(password,1,?)=? THEN ?" for _ in SCHEMES)
        args = [v for prefix, label in SCHEMES.items() for v in (len(prefix), prefix, label)]
        for scheme, count in db.execute(
            f"SELECT CASE {cases} ELSE 'unknown' END AS scheme, count(*) FROM users GROUP BY 1", args
        ):
            counts[scheme] = count
        scalar = lambda sql: db.execute(sql).fetchone()[0]
        return {
            "schema_version": 1,
            "scope": "source-account-database-only",
            "users": scalar("SELECT count(*) FROM users"),
            "aliases": scalar("SELECT count(*) FROM aliases"),
            "catchall_candidates": scalar("SELECT count(*) FROM aliases WHERE source LIKE '@%'"),
            "password_scheme_counts": dict(sorted(counts.items())),
            "quota_column_present": "quota" in users,
            "privileges_column_present": "privileges" in users,
            "permitted_senders_column_present": "permitted_senders" in aliases,
            "mfa_table_present": "mfa" in tables,
            "mfa_records": scalar("SELECT count(*) FROM mfa") if "mfa" in tables else None,
            "auto_aliases_table_present": "auto_aliases" in tables,
            "domain_aliases_table_present": "domain_aliases" in tables,
            "migration_ready": False,
        }

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path, help="Path to source users.sqlite")
    args = parser.parse_args(argv)
    try:
        result = inventory(args.db)
    except (OSError, sqlite3.Error, UnsupportedSchema):
        print("Inventory failed: unavailable database or unsupported schema.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
