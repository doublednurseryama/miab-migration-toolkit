"""Dry-run mailbox sync plan (offline; never runs dsync or imapsync).

For each selected source account, proposes initial, incremental and final
sync phases with guards and unverified command templates, using the
provisioning plan, the target snapshot and per-account Maildir metadata.

Policy (see docs/SYNC-PLAN.md):
- `doveadm backup` deletes destination-only mail, so it is proposed only for
  the initial copy into a mailbox that is new or reported empty, guarded by
  an emptiness check immediately before the run.
- Every other phase uses one-way `doveadm sync -1`, which keeps
  destination-side changes.
- Templates use placeholders, never account names, so nothing here can be
  pasted into a shell with unquoted user data.

The full plan is written only to a new private file (0600, outside Git
worktrees); standard output is an aggregate summary.
"""
import argparse
from collections import Counter
import datetime
import json
from pathlib import Path
import sqlite3
import sys

from compat import compare
from inventory import UnsupportedSchema, source_facts
from plan import MIB, InputError, PlanRefused, Planner, _snapshot_fingerprints, _route_inputs, load_inputs, write_private
from policy import PolicyError, load_policy
from storage_inventory import sieve_account_facts, storage_facts
from target_inventory import target_facts

SYNC_SCHEMA = 1
NEAR_QUOTA = 0.9
SIEVE_TEMPLATE = "doveadm sieve put -u {ACCOUNT} -a {SCRIPT_NAME} < {SCRIPT_FILE}"
SSH_OPTS = ("-i {KEY_FILE} -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes "
            "-o UserKnownHostsFile={KNOWN_HOSTS}")
PUSH_SSH_OPTS = ("-i {KEY_FILE} -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes "
                 "-o UserKnownHostsFile={KNOWN_HOSTS}")
TRANSPORTS = {
    # Native dsync over SSH (preferred). Run inside the target Dovecot, e.g. for mailcow:
    # docker compose exec -T dovecot-mailcow <command>. The source side runs
    # contrib/dsync_forced_command.py as the key's forced command.
    # Native dsync over SSH, PUSH from the source (no change to mailcow): run on the SOURCE as root;
    # the mailcow host's key entry forces contrib/dsync_forced_command.py --mailcow-dir, which runs
    # dsync-server inside dovecot-mailcow. One-way: the source's mail is not modified.
    "ssh-dsync-push": {
        "dsync_backup": "doveadm backup -u {ACCOUNT} ssh " + PUSH_SSH_OPTS +
                        " {TARGET_SSH_USER}@{TARGET_HOST} doveadm dsync-server -u {ACCOUNT}",
        "dsync_sync_one_way": "doveadm sync -1 -u {ACCOUNT} ssh " + PUSH_SSH_OPTS +
                              " {TARGET_SSH_USER}@{TARGET_HOST} doveadm dsync-server -u {ACCOUNT}",
        # Cutover rollback: one-way from mailcow back into the source (-R reverses the direction).
        "dsync_reverse_one_way": "doveadm sync -1 -R -u {ACCOUNT} ssh " + PUSH_SSH_OPTS +
                                 " {TARGET_SSH_USER}@{TARGET_HOST} doveadm dsync-server -u {ACCOUNT}",
    },
    # PULL (below) needs an SSH client inside the target Dovecot; the stock mailcow Dovecot image
    # (Alpine) has none, so it needs an image change on the mailcow host.
    "ssh-dsync": {
        "dsync_backup": "doveadm backup -R -u {ACCOUNT} ssh " + SSH_OPTS +
                        " {SOURCE_SSH_USER}@{SOURCE_HOST} doveadm dsync-server -u {ACCOUNT}",
        "dsync_sync_one_way": "doveadm sync -1 -R -u {ACCOUNT} ssh " + SSH_OPTS +
                              " {SOURCE_SSH_USER}@{SOURCE_HOST} doveadm dsync-server -u {ACCOUNT}",
        # Cutover rollback from inside the target Dovecot: one-way from mailcow (local) to the source.
        "dsync_reverse_one_way": "doveadm sync -1 -u {ACCOUNT} ssh " + SSH_OPTS +
                                 " {SOURCE_SSH_USER}@{SOURCE_HOST} doveadm dsync-server -u {ACCOUNT}",
    },
    # Fallback: consistent read-only copy of source Maildirs staged where the target Dovecot can read.
    "staged-maildir": {
        "dsync_backup": "doveadm backup -R -u {ACCOUNT} maildir:{STAGING_ROOT}/{DOMAIN}/{LOCAL_PART}",
        "dsync_sync_one_way": "doveadm sync -1 -R -u {ACCOUNT} maildir:{STAGING_ROOT}/{DOMAIN}/{LOCAL_PART}",
    },
}
# Mail restored from a verified MIAB Duplicity restore point into restricted staging OUTSIDE the
# target's mail volumes (STORAGE_ROOT layout: mail/mailboxes/<domain>/<user>), imported through Dovecot.
TRANSPORTS["restored-maildir"] = {
    "dsync_backup": "doveadm backup -R -u {ACCOUNT} maildir:{RESTORE_ROOT}/mail/mailboxes/{DOMAIN}/{LOCAL_PART}",
    "dsync_sync_one_way": "doveadm sync -1 -R -u {ACCOUNT} maildir:{RESTORE_ROOT}/mail/mailboxes/{DOMAIN}/{LOCAL_PART}",
}
TEMPLATES = TRANSPORTS["staged-maildir"]  # backward-compatible name
# Migration profiles: which transport each phase uses.
PROFILES = {
    "ssh-dsync": {"initial": "ssh-dsync", "incremental": "ssh-dsync", "final": "ssh-dsync"},
    "ssh-dsync-push": {"initial": "ssh-dsync-push", "incremental": "ssh-dsync-push", "final": "ssh-dsync-push"},
    "staged-maildir": {"initial": "staged-maildir", "incremental": "staged-maildir", "final": "staged-maildir"},
    "backup-restore": {"initial": "restored-maildir", "incremental": "restored-maildir", "final": "restored-maildir"},
    "hybrid": {"initial": "restored-maildir", "incremental": "ssh-dsync", "final": "ssh-dsync"},
    "hybrid-push": {"initial": "restored-maildir", "incremental": "ssh-dsync-push", "final": "ssh-dsync-push"},
}
PROFILE_GUARDS = {
    "restored-maildir": [
        "restore point chosen from a chain verified by duplicity_chain.py and a successful test restore",
        "restore into restricted staging outside the target mail volumes; never overlay encrypted target storage",
        "staging is read-only to the importing Dovecot and is wiped after import",
    ],
}
# Owner decision 2026-12-11: push is the recommended default (no change to mailcow; lab P9, run
# 48866190809). Pull (ssh-dsync) and every other profile stay selectable with --transport.
DEFAULT_TRANSPORT = "ssh-dsync-push"
READY = {"proposed", "exists_skip", "needs_verification"}
ROLLBACK_GUARDS = [
    "only after an owner-approved rollback decision; MX and clients point back to the source first",
    "stop new deliveries to mailcow (or keep syncing until they end); run per account, then verify on the source",
    "one-way from mailcow into the source: mailcow is not modified; source-only changes since cutover are kept",
]


def rollback_phase(profile):
    """Reverse one-way sync for a cutover rollback, or None when the profile has no live SSH path."""
    transport = PROFILES[profile]["final"] if profile in PROFILES else profile
    if "dsync_reverse_one_way" not in TRANSPORTS.get(transport, {}):
        return None
    return {"phase": "rollback", "method": "dsync_reverse_one_way", "transport": transport,
            "command_template": TRANSPORTS[transport]["dsync_reverse_one_way"], "template_status": "unverified",
            "optional": True, "guard": list(ROLLBACK_GUARDS)}


def _phase(name, method, profile=DEFAULT_TRANSPORT, **extra):
    transport = PROFILES[profile][name] if profile in PROFILES else profile
    guards = extra.pop("guard", []) + PROFILE_GUARDS.get(transport, [])
    if transport == "restored-maildir" and name == "final":
        guards.append("final restore point taken after the source freeze (backup-only profile)")
    if guards:
        extra["guard"] = guards
    return {"phase": name, "method": method, "transport": transport,
            "command_template": TRANSPORTS[transport][method],
            "template_status": "unverified",
            "lab_evidence": "dsync-server command transport and sync/backup semantics: tests/test_lab_dovecot.py",
            **extra}


def sieve_item(info, warnings):
    """Personal Sieve migration proposal for one account (never mailcow admin filters)."""
    if info is None or (not info["active"] and not info["scripts"] and not info["broken_active_link"]):
        return None
    if info["broken_active_link"]:
        warnings.append("sieve_active_link_broken")
    if "other" in info["labels"]:
        warnings.append("sieve_unrecognized_extension")
    if info["redirect"]:
        warnings.append("sieve_redirect_review")
    return {"active_script": info["active"], "personal_scripts": info["scripts"],
            "method": "doveadm_sieve_put", "command_template": SIEVE_TEMPLATE,
            "template_status": "unverified",
            "guard": ["import as the user's personal script after the mailbox exists; "
                      "do not use mailcow admin pre/post filters for personal rules",
                      "activate only the script that was active on the source"]}


def plan_account(user, action, tgt_mailbox, storage, sieve=None, transport=DEFAULT_TRANSPORT):
    reasons, warnings = [], []
    stats = storage.get(user)
    if action is None or action["status"] not in READY:
        reasons.append("target_mailbox_not_ready")
    if stats is None:
        reasons.append("no_source_maildir")
    if action and action["status"] == "exists_skip":
        target_state = "exists"
        quota = (tgt_mailbox or {}).get("quota")
        target_messages = (tgt_mailbox or {}).get("messages")
    else:
        target_state = "planned" if action and action["status"] in READY else "not_ready"
        mib = (action or {}).get("params", {}).get("quota")
        quota = None if mib is None else mib * MIB
        target_messages = 0 if target_state == "planned" else None
    source_bytes = stats["bytes"] if stats else None
    if quota is None:
        warnings.append("quota_unknown")
    elif quota > 0 and source_bytes is not None:
        if source_bytes > quota:
            reasons.append("source_exceeds_quota")
        elif source_bytes > quota * NEAR_QUOTA:
            warnings.append("near_quota")
    if stats and stats["tmp_files"]:
        warnings.append("in_flight_deliveries_in_snapshot")
    if stats and not stats["has_uidlist"]:
        warnings.append("no_dovecot_uidlist_uids_may_change")
    if target_state == "planned":
        # Lab (Dovecot 2.3.21, tests/test_lab_dovecot.py): backup -R succeeds only when the destination
        # mail storage has never been created; any existing INBOX makes it fail, and after independent
        # destination writes it fails and can leave partial state.
        initial = _phase("initial", "dsync_backup", transport, guard=[
            "destination mail storage must not exist yet (no login, delivery or INBOX autocreate); "
            "otherwise use one-way sync",
            "isolated target with exclusive control: no deliveries or logins until the initial copy completes",
            "source snapshot is consistent (no tmp/ deliveries)"])
    else:
        initial = _phase("initial", "dsync_sync_one_way", transport, guard=[
            "target mailbox already exists: never use dsync backup (lab: fails on an existing INBOX)"])
        if target_messages is None:
            warnings.append("target_message_count_unknown")
        elif target_messages == 0:
            warnings.append("existing_empty_target_uses_one_way_sync")
    phases = [
        initial,
        _phase("incremental", "dsync_sync_one_way", transport, repeatable=True,
               guard=["re-snapshot source; compare counts after each run"]),
        _phase("final", "dsync_sync_one_way", transport, guard=[
            "after MX cutover and once source delivery has stopped",
            "verify message counts, flags, folders and subscriptions on test logins"]),
    ]
    sieve_plan = sieve_item((sieve or {}).get(user), warnings) if sieve is not None else None
    status = "blocked" if "target_mailbox_not_ready" in reasons else \
        "needs_decision" if reasons else "ready_for_review"
    return {"account": user, "status": status, "reasons": reasons, "warnings": warnings,
            "sieve": sieve_plan, "rollback": rollback_phase(transport),
            "target": target_state, "target_messages": target_messages, "quota_bytes": quota,
            "source": None if stats is None else {
                k: stats[k] for k in ("messages", "bytes", "folders", "tmp_files", "has_uidlist")},
            "phases": phases}


def build_sync_plan(db, api_dir, mailboxes_root, domains=None, accounts=None, now=None, sieve_root=None,
                    transport=DEFAULT_TRANSPORT, policy=None, inputs=None):
    """Per-account sync phases. Pass the same policy and operator inputs as the provisioning plan:
    without the inputs a new domain is needs_decision and every account on it is blocked
    (rehearsal run 48878893116)."""
    if transport not in PROFILES:
        raise ValueError("unknown migration profile")
    src, tgt = source_facts(db), target_facts(api_dir)
    storage = storage_facts(mailboxes_root)
    sieve = sieve_account_facts(sieve_root) if sieve_root is not None else None
    # A finite quota conversion already applied to an existing mailbox needs
    # explicit owner approval and exact readback. Recognize it here, in the
    # offline sync planner only; never modify the source snapshot or loosen
    # provisioning's new/empty-domain restrictions.
    planner_inputs = dict(inputs or {})
    approvals = _route_inputs(planner_inputs)
    remaining = dict(approvals["unlimited_to_finite_mib"])
    planner_src = dict(src, users=dict(src["users"]))
    confirmed = {}
    selected_domains = {d.lower() for d in domains or []}
    selected_accounts = {a.lower() for a in accounts or []}
    for user, quota in list(remaining.items()):
        existing = (tgt["mailboxes"] or {}).get(user)
        if existing is None:
            continue  # retain the normal initial-provisioning approval path
        if (src["users"].get(user, (None,))[0] != "unlimited"
                or existing["quota"] != quota * MIB
                or ((selected_domains or selected_accounts)
                    and user not in selected_accounts
                    and user.rsplit("@", 1)[-1] not in selected_domains)):
            raise InputError("existing finite quota approval does not match selected source and target")
        planner_src["users"][user] = ("megabytes", quota * MIB)
        confirmed[user] = quota
        del remaining[user]
    planner_inputs["unlimited_to_finite_mib"] = remaining
    planner = Planner(planner_src, tgt, domains, accounts, policy, planner_inputs)
    actions = planner.build()
    by_obj = {a["object"]: a for a in actions if a["op"] == "create_mailbox"}
    items = [plan_account(u, by_obj.get(u), (tgt["mailboxes"] or {}).get(u), storage, sieve, transport)
             for u in sorted(src["users"]) if planner.selected(u)]
    archived = sorted(a for a in storage if a not in src["users"] and planner.selected(a))
    blockers = [c["check"] for c in compare(src, tgt) if c["status"] == "blocker"]
    counts = Counter(i["status"] for i in items)
    return {
        "sync_schema": SYNC_SCHEMA,
        "kind": "dry-run-sync-plan",
        "created": (now or datetime.datetime.now(datetime.timezone.utc)).isoformat(timespec="seconds"),
        "executable": False,
        "selection": {"domains": sorted(d.lower() for d in domains or []),
                      "accounts": sorted(a.lower() for a in accounts or [])},
        "snapshots": _snapshot_fingerprints(db, api_dir),
        "plan_blockers": blockers,
        "confirmed_existing_finite_quotas_mib": confirmed,
        "accounts": items,
        "archived_maildirs_not_planned": archived,
        "status_counts": dict(sorted(counts.items())),
        "transport": transport,
        "notes": [
            "Dry run only: nothing here runs dsync, imapsync or any network operation.",
            "Transport ssh-dsync-push (default) runs on the source against a mailcow-host forced command "
            "(contrib/dsync_forced_command.py --mailcow-dir); ssh-dsync (pull) runs inside the target "
            "Dovecot, which needs an SSH client there; staged-maildir reads a consistent read-only copy at "
            "STAGING_ROOT. See docs/SYNC-PLAN.md.",
            "Quote every substituted value; verify templates against the installed Dovecot version.",
        ],
    }


def summary(plan):
    items = plan["accounts"]
    warnings = Counter(w for i in items for w in i["warnings"])
    reasons = Counter(r for i in items for r in i["reasons"])
    methods = Counter(i["phases"][0]["method"] for i in items)
    return {
        "sync_schema": plan["sync_schema"], "kind": plan["kind"], "executable": False,
        "accounts": len(items), "status_counts": plan["status_counts"],
        "reason_counts": dict(sorted(reasons.items())), "warning_counts": dict(sorted(warnings.items())),
        "initial_method_counts": dict(sorted(methods.items())),
        "source_bytes_planned": sum((i["source"] or {}).get("bytes", 0) for i in items),
        "accounts_with_sieve_import": sum(1 for i in items if i.get("sieve")),
        "archived_maildirs_not_planned": len(plan["archived_maildirs_not_planned"]),
        "plan_blockers": plan["plan_blockers"],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--api-dir", required=True, type=Path)
    parser.add_argument("--mailboxes-root", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path,
                        help="New private file for the full plan (0600; not in a Git worktree)")
    parser.add_argument("--domain", action="append")
    parser.add_argument("--account", action="append")
    parser.add_argument("--sieve-root", type=Path, help="Optional source mail/sieve for personal script plans")
    parser.add_argument("--transport", choices=sorted(PROFILES), default=DEFAULT_TRANSPORT,
                        help="migration profile: ssh-dsync-push (default; source pushes), ssh-dsync (pull from "
                             "inside the target Dovecot), staged-maildir (fallback), backup-restore (all "
                             "phases from Duplicity restores), hybrid-push or hybrid (restore preseed, "
                             "SSH catch-up by push or pull)")
    parser.add_argument("--policy", type=Path, help="Private account policy JSON (as for plan)")
    parser.add_argument("--inputs", type=Path, help="Private operator inputs JSON (as for plan)")
    args = parser.parse_args(argv)
    if not args.api_dir.is_dir():
        print("Sync plan failed: snapshot directory unavailable.", file=sys.stderr)
        return 2
    try:
        plan = build_sync_plan(args.db, args.api_dir, args.mailboxes_root, args.domain, args.account,
                               sieve_root=args.sieve_root, transport=args.transport,
                               policy=load_policy(args.policy), inputs=load_inputs(args.inputs))
        write_private(plan, args.out)
    except PlanRefused as exc:
        print(f"Sync plan refused: {exc}.", file=sys.stderr)
        return 3
    except FileExistsError:
        print("Sync plan refused: output file already exists.", file=sys.stderr)
        return 3
    except (PolicyError, InputError, json.JSONDecodeError) as exc:
        print(f"Sync plan refused: invalid policy or inputs ({type(exc).__name__}).", file=sys.stderr)
        return 3
    except (OSError, sqlite3.Error, UnsupportedSchema):
        print("Sync plan failed: unavailable input/output or unsupported schema.", file=sys.stderr)
        return 2
    print(json.dumps(summary(plan), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
