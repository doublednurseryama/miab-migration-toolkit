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

from snapshot import ManifestKeyError, load_key, verify


class IntegrityError(Exception):
    pass


SIGNATURE_FILE = "manifest.hmac"


def load_run(path, key=None):
    """Load a run directory, verifying completeness, checksums and (with key) the HMAC."""
    path = Path(path)
    raw_manifest = (path / "manifest.json").read_bytes()
    if key is not None:
        sig = path / SIGNATURE_FILE
        if not sig.is_file() or not verify(key, raw_manifest, sig.read_text(encoding="ascii", errors="replace")):
            raise IntegrityError("manifest signature missing or invalid")
    manifest = json.loads(raw_manifest)
    listed = set(manifest.get("outputs", {}))
    present = {p.name for p in path.iterdir()} - {"manifest.json", SIGNATURE_FILE}
    if present != listed:
        raise IntegrityError("run directory files do not match the manifest")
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
    parser.add_argument("--manifest-key", type=Path, help="Private HMAC key; require signed manifests")
    args = parser.parse_args(argv)
    try:
        key = load_key(args.manifest_key) if args.manifest_key else None
        a_manifest, a = load_run(args.before, key)
        b_manifest, b = load_run(args.after, key)
    except IntegrityError as exc:
        print(f"Integrity failure: {exc}.", file=sys.stderr)
        return 4
    except ManifestKeyError as exc:
        print(f"Run diff refused: {exc}.", file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print("Run diff failed: unreadable run directory or manifest.", file=sys.stderr)
        return 2
    result = diff(a_manifest, a, b_manifest, b)
    result["manifests_authenticated"] = key is not None
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["drift"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
