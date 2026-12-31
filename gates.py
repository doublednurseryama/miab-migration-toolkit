"""Go/no-go gate evaluation for a private run directory (offline, aggregate).

Evaluates the reports in a `miabmig run` directory (integrity-checked
against its manifest), an optional operator decisions file and an
optional verify_sync details file, against the gates in docs/RUNBOOK.md.
The result is advisory: even when every gate passes, a human must
approve, and `migration_ready` stays false.

Exit codes: 0 all evaluated gates pass, 1 any gate fails or is not
evaluated, 2 unreadable input, 4 integrity failure.
"""
import argparse
import json
from pathlib import Path
import sys

from diff_runs import IntegrityError, load_run
from snapshot import ManifestKeyError, load_key

REQUIRED_DECISIONS = ("sync_transport", "credential_strategy", "nextcloud_auth_path",
                      "rollback_plan", "backup_restore_verified")
BAD_ACTIONS = ("conflict", "needs_decision", "blocked")


def _gate(name, passed, **detail):
    status = "not_evaluated" if passed is None else "pass" if passed else "fail"
    return {"gate": name, "status": status, **detail}


def _decisions(path):
    """Validate a decisions file: each required key needs non-empty choice, approved_by, date."""
    if path is None:
        return None, {"reason": "no decisions file"}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    missing = []
    for key in REQUIRED_DECISIONS:
        entry = data.get(key) if isinstance(data, dict) else None
        if not isinstance(entry, dict) or not all(
                isinstance(entry.get(f), str) and entry[f].strip() for f in ("choice", "approved_by", "date")):
            missing.append(key)
    return not missing, {"missing_or_incomplete": missing}


def evaluate(run_dir, decisions=None, verify_details=None, key=None, message_details=None):
    manifest, data = load_run(run_dir, key)
    gates = []
    env = data.get("environment_report.json")
    if env is None:
        gates.append(_gate("G0_environment_known", None, reason="no environment discovery in the run"))
    else:
        missing = [r for r in ("source", "target") if r not in env]
        open_checks = sorted(f"{r}:{c['check']}" for r in ("source", "target") for c in env.get(r, {}).get("checks", [])
                             if c.get("status") in ("blocker", "unknown", "action_required", "decision_required"))
        gates.append(_gate("G0_environment_known", not missing and not open_checks,
                           roles_missing=missing, open_checks=open_checks))
    failed_steps = [s["step"] for s in manifest.get("steps", []) if s.get("result") == "failed"]
    target = data.get("target_inventory.json", {})
    bad_endpoints = sorted(k for k, v in target.get("endpoint_status", {}).items() if v != "ok")
    gates.append(_gate("G1_inventory_complete", not failed_steps and not bad_endpoints and bool(target),
                       failed_steps=failed_steps, target_endpoints_not_ok=bad_endpoints))

    report = data.get("compat_report.json")
    if report is None:
        gates.append(_gate("G2_no_compatibility_blockers", None, reason="no compatibility report"))
    else:
        blockers = sorted(c["check"] for c in report.get("checks", []) if c.get("status") == "blocker")
        unknown = sorted(c["check"] for c in report.get("checks", []) if c.get("status") == "unknown")
        gates.append(_gate("G2_no_compatibility_blockers", not blockers and not unknown,
                           blockers=blockers, unknown=unknown))

    plan = data.get("provisioning_plan.json")
    if plan is None:
        gates.append(_gate("G3_provisioning_plan_clean", None, reason="no provisioning plan"))
    else:
        bad = {}
        for op, statuses in plan.get("action_counts", {}).items():
            n = sum(statuses.get(s, 0) for s in BAD_ACTIONS)
            if n:
                bad[op] = n
        needs_verification = sum(s.get("needs_verification", 0) for s in plan.get("action_counts", {}).values())
        readiness = plan.get("readiness")
        if readiness is None:  # plans from before readiness validation existed
            readiness = {"ready": False, "problems": {"plan_without_readiness_validation": 1}}
        gates.append(_gate("G3_provisioning_plan_clean",
                           readiness["ready"] and not bad and not plan.get("plan_blockers"),
                           unresolved_actions_by_op=bad, plan_blockers=plan.get("plan_blockers", []),
                           needs_lab_verification=needs_verification, readiness_problems=readiness["problems"]))

    sync = data.get("sync_plan.json")
    if sync is None:
        gates.append(_gate("G4_sync_plan_ready", None, reason="no sync plan (mailboxes root not given)"))
    else:
        counts = sync.get("status_counts", {})
        not_ready = sum(v for k, v in counts.items() if k != "ready_for_review")
        gates.append(_gate("G4_sync_plan_ready", not_ready == 0 and counts.get("ready_for_review", 0) > 0,
                           status_counts=counts))

    ok, detail = _decisions(decisions)
    gates.append(_gate("G5_owner_decisions_recorded", ok, **detail))

    if verify_details is None:
        gates.append(_gate("G6_post_sync_metadata_consistent", None, reason="no verification details"))
    else:
        summary = json.loads(Path(verify_details).read_text(encoding="utf-8")).get("summary", {})
        gates.append(_gate("G6_post_sync_metadata_consistent",
                           summary.get("verdict") == "consistent_metadata",
                           verdict=summary.get("verdict")))
    if message_details is None:
        gates.append(_gate("G7_message_level_consistent", None, reason="no message verification details"))
    else:
        summary = json.loads(Path(message_details).read_text(encoding="utf-8")).get("summary", {})
        gates.append(_gate("G7_message_level_consistent", summary.get("verdict") == "consistent_messages"
                           and summary.get("schema_version") == 2
                           and summary.get("comparison_mode") == "exact"
                           and summary.get("capture_formats") == ["doveadm-scoped-v1"]
                           and type(summary.get("accounts_compared")) is int
                           and summary["accounts_compared"] > 0
                           and type(summary.get("messages_compared")) is int
                           and summary["messages_compared"] >= 0
                           and summary.get("matched_messages") == summary["messages_compared"]
                           and all(summary.get(k) == 0 for k in (
                               "accounts_with_issues", "accounts_missing_export_on_source",
                               "accounts_missing_export_on_target", "accounts_unparseable_export",
                               "extra_on_target", "missing_on_target", "size_mismatch", "flag_mismatch",
                               "message_id_mismatch", "uid_changed", "ambiguous_guid")),
                           verdict=summary.get("verdict"), messages_compared=summary.get("messages_compared")))
    all_pass = all(g["status"] == "pass" for g in gates)
    return {"schema_version": 1, "scope": "advisory-go-no-go", "gates": gates,
            "manifest_authenticated": key is not None,
            "overall": "go_pending_human_approval" if all_pass else "no_go",
            "human_approval_required": True, "migration_ready": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--decisions", type=Path, help="Operator decisions JSON (see docs/RUNBOOK.md)")
    parser.add_argument("--verify-details", type=Path, help="verify_sync.py --out file")
    parser.add_argument("--manifest-key", type=Path, help="Private HMAC key; require a signed manifest")
    parser.add_argument("--message-details", type=Path, help="message_verify.py --out file")
    args = parser.parse_args(argv)
    try:
        key = load_key(args.manifest_key) if args.manifest_key else None
        result = evaluate(args.run_dir, args.decisions, args.verify_details, key, args.message_details)
    except IntegrityError as exc:
        print(f"Integrity failure: {exc}.", file=sys.stderr)
        return 4
    except ManifestKeyError as exc:
        print(f"Gate evaluation refused: {exc}.", file=sys.stderr)
        return 2
    except (OSError, ValueError, AttributeError):
        print("Gate evaluation failed: unreadable run directory or input file.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["overall"] == "go_pending_human_approval" else 1


if __name__ == "__main__":
    raise SystemExit(main())
