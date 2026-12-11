"""Aggregate MIAB -> mailcow compatibility report (read-only, offline, counts only).

Compares a source users.sqlite snapshot with saved mailcow API responses.
Identities are matched in memory and never emitted. Every check reports a
status and counts; "unknown" means the evidence needed is missing. The
report never declares migration readiness.
"""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

from inventory import UnsupportedSchema, classify_aliases, inventory_with_facts, _domain
from snapshot import snapshot_checks
from storage_inventory import storage_inventory
from target_inventory import alias_domain_matches, summarize, target_facts

STATUSES = ("ok", "info", "action_required", "decision_required", "unknown", "blocker")
# Lab-verified only (docs/MAILCOW-LAB.md, CI run 48846462031, mailcow 2026-11b @ 4721f2e): a MIAB-format
# {SHA512-CRYPT} hash in mailbox.password logs in over IMAP, POP3, SMTP and DAV, and a wrong one is refused.
# Other schemes stay unverified: a prefix is not proof.
VERIFIED_IMPORT_SCHEMES = frozenset({"SHA512-CRYPT"})
# mailcow documentation (docs.mailcow.email/models/model-passwd), not lab evidence:
# schemes mailcow/Dovecot can verify from a stored hash, and which the docs mark SOGo compatible.
MAILCOW_DOC_VERIFY = frozenset({"BLF-CRYPT", "SSHA512", "SHA512-CRYPT", "SHA256-CRYPT", "ARGON2I", "ARGON2ID"})
MAILCOW_DOC_SOGO = frozenset({"SHA512-CRYPT", "SHA256-CRYPT", "ARGON2I", "ARGON2ID"})


def scheme_doc_classes(scheme_counts):
    """Aggregate source scheme counts by what mailcow documentation claims (unverified)."""
    classes = {"doc_verify_and_sogo": 0, "doc_verify_not_sogo": 0, "not_documented_or_unknown": 0}
    for scheme, count in scheme_counts.items():
        if scheme in MAILCOW_DOC_SOGO:
            classes["doc_verify_and_sogo"] += count
        elif scheme in MAILCOW_DOC_VERIFY:
            classes["doc_verify_not_sogo"] += count
        else:
            classes["not_documented_or_unknown"] += count
    return classes


def _check(checks, name, status, **counts):
    assert status in STATUSES
    checks.append({"check": name, "status": status, **counts})


def compare(src, tgt):
    """Return a list of aggregate checks. src/tgt are *_facts dicts (in memory only)."""
    checks = []
    users = src["users"]
    alias_counts, src_domain_aliases = classify_aliases(src["aliases"])
    _, auto_domain_aliases = classify_aliases(src["auto_aliases"])
    alias_sources = {(s or "").strip().lower() for s, _, _ in src["aliases"]}
    address_aliases = {a for a in alias_sources if not a.startswith("@")}
    src_domains = {_domain(u) for u in users} | {_domain(a) for a in alias_sources}
    src_domains |= {a[1:] for a in alias_sources if a.startswith("@")}
    src_domains.discard("")

    t_domains, t_mailboxes = tgt["domains"], tgt["mailboxes"]
    t_aliases, t_alias_domains = tgt["aliases"], tgt["alias_domains"]

    _check(checks, "target_version", "info" if tgt["version"] else "unknown",
           detail="recorded" if tgt["version"] else "missing_or_unrecognized")

    # Domains: everything the source serves must exist on target as domain or alias domain.
    if t_domains is None:
        _check(checks, "domains_on_target", "unknown", source_domains=len(src_domains))
    else:
        known = set(t_domains) | set(t_alias_domains or {})
        missing = src_domains - known
        _check(checks, "domains_on_target", "action_required" if missing else "ok",
               source_domains=len(src_domains), missing_on_target=len(missing),
               alias_domains_unchecked=t_alias_domains is None)

    # Mailbox collisions and destination-only mailboxes (dsync backup risk).
    if t_mailboxes is None:
        _check(checks, "mailbox_collisions", "unknown", source_users=len(users))
        _check(checks, "destination_only_mailboxes", "unknown")
    else:
        existing = set(users) & set(t_mailboxes)
        _check(checks, "mailbox_collisions", "decision_required" if existing else "ok",
               source_users=len(users), already_on_target=len(existing))
        in_scope = {m for m in t_mailboxes if _domain(m) in src_domains}
        dest_only = in_scope - set(users)
        _check(checks, "destination_only_mailboxes", "blocker" if dest_only else "ok",
               count=len(dest_only),
               note="dsync backup can delete destination-only mail; resolve before any sync")

    # Alias address collisions with target mailboxes/aliases.
    if t_mailboxes is None or t_aliases is None:
        _check(checks, "alias_collisions", "unknown", source_address_aliases=len(address_aliases))
    else:
        with_mailbox = address_aliases & set(t_mailboxes)
        with_alias = address_aliases & set(t_aliases)
        _check(checks, "alias_collisions",
               "decision_required" if with_mailbox or with_alias else "ok",
               source_address_aliases=len(address_aliases),
               collide_with_target_mailbox=len(with_mailbox),
               already_target_alias=len(with_alias))
    shadow = len(address_aliases & set(users))
    _check(checks, "alias_shadows_source_user", "decision_required" if shadow else "ok", count=shadow)

    # Catch-alls and domain aliases (mailcow: is_catch_all aliases / alias-domain objects).
    _check(checks, "catchall_aliases", "action_required" if alias_counts["catchall"] else "ok",
           source=alias_counts["catchall"])
    if t_alias_domains is None:
        _check(checks, "domain_aliases", "unknown" if src_domain_aliases else "ok",
               source=len(src_domain_aliases),
               multi_target=alias_counts["domain_alias_multi_target"])
    else:
        same = sum(1 for a, t in src_domain_aliases.items()
                   if a in t_alias_domains and alias_domain_matches(t_alias_domains[a], t))
        differ = sum(1 for a in src_domain_aliases if a in t_alias_domains) - same
        todo = len(src_domain_aliases) - same - differ
        multi = alias_counts["domain_alias_multi_target"]
        status = "blocker" if differ else "action_required" if todo or multi else "ok"
        _check(checks, "domain_aliases", status, source=len(src_domain_aliases),
               matching_on_target=same, conflicting_target=differ, to_create=todo,
               multi_target_unsupported=multi)
    _check(checks, "idna_auto_domain_aliases", "info" if auto_domain_aliases else "ok",
           count=len(auto_domain_aliases),
           note="MIAB regenerates these; decide target handling of Unicode domain forms")

    _check(checks, "multi_destination_aliases", "info", count=alias_counts["multi_destination"])
    _check(checks, "empty_alias_destinations",
           "decision_required" if alias_counts["empty_destination"] else "ok",
           count=alias_counts["empty_destination"])
    _check(checks, "permitted_senders", "action_required" if alias_counts["permitted_senders"] else "ok",
           count=alias_counts["permitted_senders"],
           note="map to mailcow sender_acl only after target behavior is verified")

    # Quotas.
    classes = [cls for cls, _ in users.values()]
    invalid = classes.count("invalid") + classes.count("bare_bytes")
    if classes and all(c == "absent" for c in classes):
        _check(checks, "quota_semantics", "unknown", detail="source quota column absent")
    else:
        _check(checks, "quota_semantics", "decision_required" if invalid else "ok",
               invalid_or_bare_bytes=invalid, unlimited=classes.count("unlimited"))
    if t_domains is None:
        _check(checks, "quota_fits_target_domain_limit", "unknown")
    else:
        over = unlimited_vs_limited = unknown_limit = 0
        for user, (cls, size) in users.items():
            dom = t_domains.get(_domain(user))
            if dom is None or cls in ("absent", "invalid"):
                continue
            limit = dom["max_quota_for_mbox"]
            if limit is None:
                unknown_limit += 1
            elif limit > 0 and size == 0:
                unlimited_vs_limited += 1
            elif limit > 0 and size > limit:
                over += 1
        bad = over + unlimited_vs_limited
        status = "decision_required" if bad else "unknown" if unknown_limit else "ok"
        _check(checks, "quota_fits_target_domain_limit", status, exceeds_limit=over,
               unlimited_source_limited_target=unlimited_vs_limited, limit_unknown=unknown_limit)

    return checks


def storage_checks(checks, storage):
    """Add checks from an aggregate storage_inventory result."""
    _check(checks, "mail_storage", "info", accounts=storage["maildir_accounts"],
           messages=storage["messages"], bytes=storage["message_bytes"], folders=storage["folders"])
    tmp = storage["accounts_with_tmp_files"]
    _check(checks, "in_flight_deliveries", "info" if tmp else "ok", accounts=tmp,
           note="tmp/ files suggest a live snapshot; take a consistent copy before sync")
    odd = storage["unreadable_entries"] + storage["symlinks_skipped"] + storage["directories_without_maildir"]
    _check(checks, "storage_anomalies", "decision_required" if odd else "ok",
           unreadable=storage["unreadable_entries"], symlinks_skipped=storage["symlinks_skipped"],
           directories_without_maildir=storage["directories_without_maildir"])
    sieve = storage["sieve"]
    if sieve is None:
        _check(checks, "sieve_filters", "unknown", detail="sieve root not provided")
        return
    active = sieve["accounts_with_active_script"]
    other = sieve["required_extension_counts"].get("other", 0)
    broken = sieve["active_links_outside_root_or_dangling"] + sieve["unreadable_entries"] + sieve["oversize_scripts_skipped"]
    status = "decision_required" if other or broken else "action_required" if active else "ok"
    _check(checks, "sieve_filters", status, accounts_with_active_script=active,
           unrecognized_extensions=other, redirecting_scripts=sieve["scripts_using_redirect"],
           broken_or_skipped=broken, note="import via ManageSieve after target verification")
    globals_ = sieve["global_before_scripts"] + sieve["global_after_scripts"]
    _check(checks, "global_sieve_scripts", "info" if globals_ else "ok", count=globals_,
           note="server-wide MIAB scripts are not migrated; compare with mailcow defaults")


def report(db, api_dir, mailboxes_root=None, sieve_root=None):
    src_summary, src = inventory_with_facts(db, mailboxes_root)  # one consistent snapshot
    tgt = target_facts(api_dir)
    checks = compare(src, tgt)
    schemes = src_summary["password_scheme_counts"]
    # A recognized prefix is classification, not import readiness.
    unknown = schemes.get("unknown", 0)
    recognized = sum(v for k, v in schemes.items() if k != "unknown")
    unverified = sum(v for k, v in schemes.items() if k != "unknown" and k not in VERIFIED_IMPORT_SCHEMES)
    _check(checks, "password_hash_import", "blocker" if unknown else "unknown" if unverified else "ok",
           recognized_prefix=recognized, unrecognized=unknown, lab_verified=recognized - unverified,
           **scheme_doc_classes(schemes),
           note="mailcow API cannot import hashes; see docs/CREDENTIALS.md. "
                "Unrecognized schemes need individual reset or approved exception")
    mfa = src_summary["mfa_records"]
    _check(checks, "mfa", "unknown" if mfa is None else "action_required" if mfa else "ok",
           records=mfa, note="MFA secrets are not migrated; plan re-enrollment")
    admins = src_summary["admin_users"]
    _check(checks, "admin_privileges", "unknown" if admins is None else "action_required" if admins else "ok",
           count=admins, note="MIAB admin is not a mailcow admin; map deliberately")
    archived = src["archived"]
    _check(checks, "archived_mailboxes",
           "unknown" if archived is None else "decision_required" if archived else "ok",
           count=None if archived is None else len(archived))
    for name, st in tgt["endpoint_status"].items():
        if st != "ok":
            _check(checks, f"target_endpoint_{name}", "unknown", detail=st)
    if tgt["malformed_records"] or tgt["missing_fields"]:
        _check(checks, "target_data_quality", "unknown",
               malformed_records=sum(tgt["malformed_records"].values()),
               missing_fields=sum(tgt["missing_fields"].values()))
    checks.extend(snapshot_checks(db, api_dir))
    storage = None
    if mailboxes_root is not None:
        storage = storage_inventory(mailboxes_root, sieve_root)
        storage_checks(checks, storage)
    totals = {s: sum(1 for c in checks if c["status"] == s) for s in STATUSES}
    return {
        "schema_version": 1,
        "scope": "offline-compatibility-report",
        "source": src_summary,
        "target": summarize(tgt),
        "storage": storage,
        "checks": checks,
        "status_totals": totals,
        "migration_ready": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", required=True, type=Path, help="Source users.sqlite snapshot")
    parser.add_argument("--api-dir", required=True, type=Path, help="Saved mailcow API responses")
    parser.add_argument("--mailboxes-root", type=Path, help="Optional source mail/mailboxes path")
    parser.add_argument("--sieve-root", type=Path, help="Optional source mail/sieve path (needs --mailboxes-root)")
    args = parser.parse_args(argv)
    if not args.api_dir.is_dir():
        print("Compatibility report failed: snapshot directory unavailable.", file=sys.stderr)
        return 2
    try:
        result = report(args.db, args.api_dir, args.mailboxes_root, args.sieve_root)
    except (OSError, sqlite3.Error, UnsupportedSchema):
        print("Compatibility report failed: unavailable source or unsupported schema.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
