"""Offline, aggregate mailcow target inventory from saved read-only API responses.

No network calls. An administrator saves GET responses (read-only API key)
into a private directory outside Git; this module parses them defensively
and reports counts only. Field semantics follow the mailcow OpenAPI spec
(data/web/api/openapi.yaml): quotas in bytes, 0 = unlimited; an empty
collection is returned as {} rather than [].
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

ENDPOINTS = {
    "version": "version.json",            # GET /api/v1/get/status/version
    "domains": "domain_all.json",         # GET /api/v1/get/domain/all
    "mailboxes": "mailbox_all.json",      # GET /api/v1/get/mailbox/all
    "aliases": "alias_all.json",          # GET /api/v1/get/alias/all
    "alias_domains": "alias_domain_all.json",  # GET /api/v1/get/alias-domain/all
}


def alias_domain_matches(record, target_domain):
    """Compare against the active alias domain proposed by the planner."""
    return record.get("target_domain") == target_domain and record.get("active") == 1
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,39}$")
ACTIVE_LABELS = {0: "inactive", 1: "active", 2: "login_disabled"}
MAX_BYTES = 64 * 1024 * 1024
# Absent in some API versions; compared when present. get/mailbox/all carries each mailbox's
# explicit send-as list (sender_acl) at mailcow 2026-11b @ 4721f2e (mailbox_details).
OPTIONAL_FIELDS = {"aliases.sender_allowed", "mailboxes.sender_acl"}


def _int(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
        return int(value.strip())
    return None


def _str(value):
    return value.strip().lower() if isinstance(value, str) and value.strip() else None


def _acl(value):
    """Explicit send-as entries, or None when the field is absent or malformed (unknown)."""
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        return None
    return frozenset(v.strip().lower() for v in value if v.strip())


def _load(directory, name):
    """Return (status, payload); status is absent, ok or malformed."""
    path = Path(directory) / ENDPOINTS[name]
    if not path.is_file():
        return "absent", None
    try:
        if path.stat().st_size > MAX_BYTES:
            return "malformed", None
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return "malformed", None
    return "ok", payload


def _records(payload):
    """mailcow returns a list, or {} when empty; anything else is malformed."""
    if isinstance(payload, list):
        return payload
    if payload == {}:
        return []
    return None


def target_facts(directory):
    """Identity-bearing facts for in-memory comparison only. Never print or persist."""
    status, malformed, missing = {}, Counter(), Counter()
    facts = {"version": None, "domains": None, "mailboxes": None,
             "aliases": None, "alias_domains": None}

    st, payload = _load(directory, "version")
    status["version"] = st
    if st == "ok":
        version = payload.get("version") if isinstance(payload, dict) else None
        if isinstance(version, str) and VERSION_RE.match(version):
            facts["version"] = version
        else:
            status["version"] = "malformed"

    specs = {
        "domains": ("domain_name", lambda r: {
            "max_quota_for_mbox": _int(r.get("max_quota_for_mbox")),
            "active": _int(r.get("active"))}),
        "mailboxes": ("username", lambda r: {
            "quota": _int(r.get("quota")), "active": _int(r.get("active")),
            "messages": _int(r.get("messages")),
            "sender_acl": _acl(r.get("sender_acl"))}),
        "aliases": ("address", lambda r: {
            "is_catch_all": _int(r.get("is_catch_all")),
            "goto": frozenset(g.strip().lower() for g in str(r.get("goto") or "").split(",") if g.strip()),
            "sender_allowed": _int(r.get("sender_allowed")),
            "active": _int(r.get("active"))}),
        "alias_domains": ("alias_domain", lambda r: {
            "target_domain": _str(r.get("target_domain")), "active": _int(r.get("active"))}),
    }
    for name, (key, extract) in specs.items():
        st, payload = _load(directory, name)
        records = _records(payload) if st == "ok" else None
        if st == "ok" and records is None:
            st = "malformed"
        status[name] = st
        if records is None:
            continue
        table = {}
        for record in records:
            ident = _str(record.get(key)) if isinstance(record, dict) else None
            if ident is None:
                malformed[name] += 1
                continue
            row = extract(record)
            for field, value in row.items():
                if value is None and f"{name}.{field}" not in OPTIONAL_FIELDS:
                    missing[f"{name}.{field}"] += 1
            if ident in table:
                malformed[f"{name}.duplicate"] += 1
            table[ident] = row
        facts[name] = table
    facts["endpoint_status"] = status
    facts["malformed_records"] = dict(sorted(malformed.items()))
    facts["missing_fields"] = dict(sorted(missing.items()))
    return facts


def _active_counts(table):
    if table is None:
        return None
    counts = Counter(ACTIVE_LABELS.get(r["active"], "unknown") for r in table.values())
    return dict(sorted(counts.items()))


def summarize(facts):
    mailboxes, aliases = facts["mailboxes"], facts["aliases"]
    n = lambda t: None if t is None else len(t)
    return {
        "schema_version": 1,
        "scope": "target-api-snapshot-only",
        "version": facts["version"],
        "endpoint_status": dict(sorted(facts["endpoint_status"].items())),
        "domains": n(facts["domains"]),
        "mailboxes": n(mailboxes),
        "aliases": n(aliases),
        "alias_domains": n(facts["alias_domains"]),
        "mailbox_active_counts": _active_counts(mailboxes),
        "mailboxes_unlimited_quota": None if mailboxes is None else sum(
            1 for r in mailboxes.values() if r["quota"] == 0),
        "catchall_aliases": None if aliases is None else sum(
            1 for r in aliases.values() if r["is_catch_all"] == 1),
        "sender_acl_entries": None if mailboxes is None or any(
            r["sender_acl"] is None for r in mailboxes.values()) else sum(
            len(r["sender_acl"]) for r in mailboxes.values()),
        "malformed_records": facts["malformed_records"],
        "missing_fields": facts["missing_fields"],
        "migration_ready": False,
    }


def target_inventory(directory):
    return summarize(target_facts(directory))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--api-dir", required=True, type=Path,
                        help="Private directory of saved mailcow GET responses")
    args = parser.parse_args(argv)
    if not args.api_dir.is_dir():
        print("Target inventory failed: snapshot directory unavailable.", file=sys.stderr)
        return 2
    print(json.dumps(target_inventory(args.api_dir), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
