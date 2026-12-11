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
from plan import MIB, PlanRefused, Planner, _snapshot_fingerprints, write_private
from storage_inventory import storage_facts
from target_inventory import target_facts

SYNC_SCHEMA = 1
NEAR_QUOTA = 0.9
TEMPLATES = {
    "dsync_backup": "doveadm backup -R -u {ACCOUNT} maildir:{STAGING_ROOT}/{DOMAIN}/{LOCAL_PART}",
    "dsync_sync_one_way": "doveadm sync -1 -R -u {ACCOUNT} maildir:{STAGING_ROOT}/{DOMAIN}/{LOCAL_PART}",
}
READY = {"proposed", "exists_skip", "needs_verification"}


def _phase(name, method, **extra):
    return {"phase": name, "method": method, "command_template": TEMPLATES[method],
            "template_status": "unverified", **extra}


def plan_account(user, action, tgt_mailbox, storage):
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
    if target_messages == 0:
        initial = _phase("initial", "dsync_backup", guard=[
            "verify target mailbox has zero messages immediately before running; abort otherwise",
            "source snapshot is consistent (no tmp/ deliveries)"])
    else:
        initial = _phase("initial", "dsync_sync_one_way", guard=[
            "target already has or may have mail: never use dsync backup here"])
        if target_messages is None:
            warnings.append("target_message_count_unknown")
    phases = [
        initial,
        _phase("incremental", "dsync_sync_one_way", repeatable=True,
               guard=["re-snapshot source; compare counts after each run"]),
        _phase("final", "dsync_sync_one_way", guard=[
            "after MX cutover and once source delivery has stopped",
            "verify message counts, flags, folders and subscriptions on test logins"]),
    ]
    status = "blocked" if "target_mailbox_not_ready" in reasons else \
        "needs_decision" if reasons else "ready_for_review"
    return {"account": user, "status": status, "reasons": reasons, "warnings": warnings,
            "target": target_state, "target_messages": target_messages, "quota_bytes": quota,
            "source": None if stats is None else {
                k: stats[k] for k in ("messages", "bytes", "folders", "tmp_files", "has_uidlist")},
            "phases": phases}


def build_sync_plan(db, api_dir, mailboxes_root, domains=None, accounts=None, now=None):
    src, tgt = source_facts(db), target_facts(api_dir)
    storage = storage_facts(mailboxes_root)
    planner = Planner(src, tgt, domains, accounts)
    actions = planner.build()
    by_obj = {a["object"]: a for a in actions if a["op"] == "create_mailbox"}
    items = [plan_account(u, by_obj.get(u), (tgt["mailboxes"] or {}).get(u), storage)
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
        "accounts": items,
        "archived_maildirs_not_planned": archived,
        "status_counts": dict(sorted(counts.items())),
        "notes": [
            "Dry run only: nothing here runs dsync, imapsync or any network operation.",
            "Templates assume a consistent read-only copy of source Maildirs staged where the target "
            "Dovecot can read them (STAGING_ROOT); see docs/SYNC-PLAN.md for transport options.",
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
    args = parser.parse_args(argv)
    if not args.api_dir.is_dir():
        print("Sync plan failed: snapshot directory unavailable.", file=sys.stderr)
        return 2
    try:
        plan = build_sync_plan(args.db, args.api_dir, args.mailboxes_root, args.domain, args.account)
        write_private(plan, args.out)
    except PlanRefused as exc:
        print(f"Sync plan refused: {exc}.", file=sys.stderr)
        return 3
    except FileExistsError:
        print("Sync plan refused: output file already exists.", file=sys.stderr)
        return 3
    except (OSError, sqlite3.Error, UnsupportedSchema):
        print("Sync plan failed: unavailable input/output or unsupported schema.", file=sys.stderr)
        return 2
    print(json.dumps(summary(plan), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
