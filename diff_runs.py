"""Compare two private run directories made by `miabmig.py run` (aggregate drift).

Verifies each run's outputs against the SHA-256 values in its manifest,
then reports which input snapshots changed, which compatibility checks
changed status or counts, and how provisioning and sync plan counts moved.
Only check names, status labels and numbers are printed: never accounts,
domains or folder names.

Exit codes: 0 no drift, 1 drift, 2 unreadable run, 4 integrity failure.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys


class IntegrityError(Exception):
    pass


def load_run(path):
    path = Path(path)
    manifest = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
    data = {}
    for filename, digest in manifest.get("outputs", {}).items():
        if "/" in filename or filename.startswith("."):
            raise IntegrityError("unexpected output name in manifest")
        raw = (path / filename).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise IntegrityError("output does not match manifest checksum")
        data[filename] = json.loads(raw)
    return manifest, data


def _numbers(check):
    return {k: v for k, v in check.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool)}


def diff(a_manifest, a, b_manifest, b):
    out = {"schema_version": 1, "scope": "run-to-run-aggregate-drift"}
    ia, ib = a_manifest.get("inputs", {}), b_manifest.get("inputs", {})
    snaps_a, snaps_b = ia.get("target_snapshot") or {}, ib.get("target_snapshot") or {}
    out["inputs_changed"] = sorted(
        k for k in set(snaps_a) | set(snaps_b) if snaps_a.get(k) != snaps_b.get(k))
    for flag in ("mailboxes_root_given", "sieve_root_given"):
        if ia.get(flag) != ib.get(flag):
            out["inputs_changed"].append(flag)
    checks_a = {c["check"]: c for c in a.get("compat_report.json", {}).get("checks", [])}
    checks_b = {c["check"]: c for c in b.get("compat_report.json", {}).get("checks", [])}
    status_changes, count_changes = [], []
    for name in sorted(set(checks_a) & set(checks_b)):
        ca, cb = checks_a[name], checks_b[name]
        if ca["status"] != cb["status"]:
            status_changes.append({"check": name, "from": ca["status"], "to": cb["status"]})
        na, nb = _numbers(ca), _numbers(cb)
        deltas = {k: nb.get(k, 0) - na.get(k, 0) for k in sorted(set(na) | set(nb))
                  if na.get(k) != nb.get(k)}
        if deltas:
            count_changes.append({"check": name, "delta": deltas})
    out["check_status_changes"] = status_changes
    out["check_count_changes"] = count_changes
    out["checks_added"] = sorted(set(checks_b) - set(checks_a))
    out["checks_removed"] = sorted(set(checks_a) - set(checks_b))

    def nested_delta(x, y):
        keys = set(x) | set(y)
        result = {}
        for k in sorted(keys):
            vx, vy = x.get(k, {}), y.get(k, {})
            if isinstance(vx, dict) or isinstance(vy, dict):
                sub = nested_delta(vx if isinstance(vx, dict) else {}, vy if isinstance(vy, dict) else {})
                if sub:
                    result[k] = sub
            elif (vy or 0) - (vx or 0):
                result[k] = (vy or 0) - (vx or 0)
        return result

    pa = a.get("provisioning_plan.json", {})
    pb = b.get("provisioning_plan.json", {})
    out["provisioning_action_count_delta"] = nested_delta(pa.get("action_counts", {}), pb.get("action_counts", {}))
    out["plan_blockers_added"] = sorted(set(pb.get("plan_blockers", [])) - set(pa.get("plan_blockers", [])))
    out["plan_blockers_resolved"] = sorted(set(pa.get("plan_blockers", [])) - set(pb.get("plan_blockers", [])))
    out["sync_status_count_delta"] = nested_delta(
        a.get("sync_plan.json", {}).get("status_counts", {}), b.get("sync_plan.json", {}).get("status_counts", {}))
    out["drift"] = any(out[k] for k in (
        "inputs_changed", "check_status_changes", "check_count_changes", "checks_added", "checks_removed",
        "provisioning_action_count_delta", "plan_blockers_added", "plan_blockers_resolved",
        "sync_status_count_delta"))
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("before", type=Path, help="Earlier run directory")
    parser.add_argument("after", type=Path, help="Later run directory")
    args = parser.parse_args(argv)
    try:
        a_manifest, a = load_run(args.before)
        b_manifest, b = load_run(args.after)
    except IntegrityError as exc:
        print(f"Integrity failure: {exc}.", file=sys.stderr)
        return 4
    except (OSError, ValueError):
        print("Run diff failed: unreadable run directory or manifest.", file=sys.stderr)
        return 2
    result = diff(a_manifest, a, b_manifest, b)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["drift"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
