"""MIAB -> mailcow migration toolkit: single entry point (read-only, offline).

Subcommands forward to the individual tools:
  inventory, target, storage, compat, plan, sync-plan, verify, verify-messages, capture-messages, diff, nextcloud, gate, capture,
  backup-chain, discover, restore-stage, gate-status,
  access-restore, hash-import, provision-apply, sieve-import, inbound-smtp-test,
  nextcloud-auth-plan
plus:
  run    run every applicable read-only step into a new private run directory
  guide  ask for the inputs interactively, confirm, then do `run`

A run directory is created with mode 0700 under --run-root (never inside a
Git worktree); every file in it is written 0600. manifest.json records
input fingerprints, step results and SHA-256 of each output. Offline run/guide do not contact a server. Explicit operator capture and
guarded commands are documented separately.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys

import access_restore
import capture_target
import compat
import credential_gate
import diff_runs
import discover
import hash_import
import inbound_smtp
import duplicity_chain
import gates
import inventory
import message_verify
import nextcloud_auth_plan
import nextcloud_inventory
import plan
import provision_apply
import production_provision
import sieve_import
import restore_stage
import storage_inventory
import snapshot
import sync_plan
import target_inventory
import verify_sync
from plan import PlanRefused, _inside_git_worktree, write_private

TOOLKIT_VERSION = "0.1.0.dev0"
FORWARD = {
    "inventory": inventory.main, "target": target_inventory.main, "storage": storage_inventory.main,
    "compat": compat.main, "plan": plan.main, "sync-plan": sync_plan.main, "verify": verify_sync.main,
    "diff": diff_runs.main, "nextcloud": nextcloud_inventory.main, "gate": gates.main,
    "capture": capture_target.main, "verify-messages": message_verify.main, "capture-messages": message_verify.capture_main,
    "backup-chain": duplicity_chain.main, "discover": discover.main,
    "restore-stage": restore_stage.main, "gate-status": credential_gate.main,
    "access-restore": access_restore.main, "hash-import": hash_import.main,
    "provision-apply": provision_apply.main, "production-provision": production_provision.main, "sieve-import": sieve_import.main,
    "inbound-smtp-test": inbound_smtp.main, "nextcloud-auth-plan": nextcloud_auth_plan.main,
}


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def make_run_dir(run_root, now=None):
    root = Path(run_root).absolute()
    if _inside_git_worktree(root / "x"):
        raise PlanRefused("refusing to create a run directory inside a Git worktree")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    run = root / f"run-{stamp}"
    run.mkdir(mode=0o700)  # FileExistsError if a run with this stamp exists
    os.chmod(run, 0o700)
    return run


def run_all(db, api_dir, run_root, mailboxes_root=None, sieve_root=None, domains=None,
            accounts=None, now=None, nextcloud_db=None, policy=None, inputs=None, manifest_key=None,
            source_discovery=None, target_discovery=None):
    """Run every applicable read-only step. Returns (run_dir, manifest)."""
    run = make_run_dir(run_root, now)
    steps, outputs = [], {}

    def step(name, filename, fn):
        try:
            data = fn()
        except (OSError, ValueError, sqlite3.Error, inventory.UnsupportedSchema) as exc:
            steps.append({"step": name, "result": "failed", "error": type(exc).__name__})
            return None
        write_private(data, run / filename)
        outputs[filename] = _sha256(run / filename)
        steps.append({"step": name, "result": "ok", "output": filename})
        return data

    step("source_inventory", "source_inventory.json", lambda: inventory.inventory(db, mailboxes_root))
    step("target_inventory", "target_inventory.json", lambda: target_inventory.target_inventory(api_dir))
    if mailboxes_root is not None:
        step("storage_inventory", "storage_inventory.json",
             lambda: storage_inventory.storage_inventory(mailboxes_root, sieve_root))
    else:
        steps.append({"step": "storage_inventory", "result": "skipped", "reason": "no mailboxes root"})
    report = step("compatibility_report", "compat_report.json",
                  lambda: compat.report(db, api_dir, mailboxes_root, sieve_root))
    provisioning = step("provisioning_plan", "provisioning_plan.json",
                        lambda: plan.build_plan(db, api_dir, domains, accounts, now, policy, inputs))
    syncing = None
    if mailboxes_root is not None:
        syncing = step("sync_plan", "sync_plan.json",
                       lambda: sync_plan.build_sync_plan(db, api_dir, mailboxes_root, domains, accounts, now,
                                                         sieve_root))
    else:
        steps.append({"step": "sync_plan", "result": "skipped", "reason": "no mailboxes root"})
    if nextcloud_db is not None:
        step("nextcloud_inventory", "nextcloud_inventory.json",
             lambda: nextcloud_inventory.nextcloud_inventory(nextcloud_db, db))
    environment = None
    discoveries = {"source": source_discovery, "target": target_discovery}
    if any(discoveries.values()):
        def assess_all():
            out = {}
            for role, path in discoveries.items():
                if path is None:
                    continue
                disc = json.loads(Path(path).read_text(encoding="utf-8"))
                if not isinstance(disc, dict) or disc.get("role") != role:
                    raise ValueError(f"{role} discovery has the wrong role")
                out[role] = discover.assess(disc)
            return {"schema_version": 1, "scope": "environment-assessment", **out, "migration_ready": False}
        environment = step("environment_assessment", "environment_report.json", assess_all)
    else:
        steps.append({"step": "environment_assessment", "result": "skipped", "reason": "no discovery files"})
    manifest = {
        "manifest_schema": 1,
        "toolkit_version": TOOLKIT_VERSION,
        "created": (now or datetime.datetime.now(datetime.timezone.utc)).isoformat(timespec="seconds"),
        "read_only": True,
        "inputs": {"source_db": _sha256(db),
                   "mailboxes_root_given": mailboxes_root is not None,
                   "sieve_root_given": sieve_root is not None,
                   "nextcloud_db": _sha256(nextcloud_db) if nextcloud_db is not None and Path(nextcloud_db).is_file() else None,
                   "target_snapshot": (provisioning or {}).get("snapshots"),
                   "discovery": {r: _sha256(p) if p is not None and Path(p).is_file() else None
                                 for r, p in discoveries.items()}},
        "selection": {"domains": len(domains or []), "accounts": len(accounts or [])},
        "steps": steps,
        "outputs": outputs,
        "headline": {
            "status_totals": (report or {}).get("status_totals"),
            "plan_blockers": (provisioning or {}).get("plan_blockers"),
            "provisioning_action_counts": (provisioning or {}).get("action_counts"),
            "sync_status_counts": (syncing or {}).get("status_counts"),
            "environment_status_totals": {r: v["status_totals"] for r, v in (environment or {}).items()
                                          if isinstance(v, dict) and "status_totals" in v} or None,
        },
        "migration_ready": False,
        "signed": manifest_key is not None,
    }
    write_private(manifest, run / "manifest.json")
    if manifest_key is not None:
        fd = os.open(run / "manifest.hmac", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(snapshot.sign(manifest_key, (run / "manifest.json").read_bytes()) + "\n")
    return run, manifest


def _ask(prompt, input_fn, required=True, must_exist=True, kind="any"):
    while True:
        value = input_fn(prompt).strip()
        if not value and not required:
            return None
        if not value:
            print("  A value is required.")
            continue
        path = Path(value).expanduser()
        if must_exist and not path.exists():
            print("  That path does not exist.")
            continue
        if kind == "dir" and must_exist and not path.is_dir():
            print("  That path is not a directory.")
            continue
        if kind == "file" and must_exist and not path.is_file():
            print("  That path is not a file.")
            continue
        return path


def guide(input_fn=input):
    print("MIAB -> mailcow migration toolkit: guided read-only run.")
    print("Nothing will be changed on any server. Reports with account names stay in a private run directory.")
    db = _ask("Source users.sqlite snapshot: ", input_fn, kind="file")
    api = _ask("Saved mailcow API snapshot directory: ", input_fn, kind="dir")
    mail = _ask("Source mail/mailboxes copy (blank to skip): ", input_fn, required=False, kind="dir")
    sieve = _ask("Source mail/sieve copy (blank to skip): ", input_fn, required=False, kind="dir") if mail else None
    root = _ask("Private run root (outside any Git checkout): ", input_fn, must_exist=False)
    answer = input_fn("Run all read-only steps now? [y/N] ").strip().lower()
    if answer not in ("y", "yes"):
        print("Cancelled; nothing was written.")
        return 1
    return _run_and_report(db, api, root, mail, sieve)


def _run_and_report(db, api, root, mail=None, sieve=None, domains=None, accounts=None, nextcloud=None,
                    policy_path=None, inputs_path=None, key_path=None, source_discovery=None,
                    target_discovery=None):
    if not Path(db).is_file() or not Path(api).is_dir():
        print("Run failed: unavailable input.", file=sys.stderr)
        return 2
    try:
        policy, inputs = plan.load_policy(policy_path), plan.load_inputs(inputs_path)
        key = snapshot.load_key(key_path) if key_path else None
    except (OSError, ValueError):
        print("Run failed: invalid policy, inputs or manifest key.", file=sys.stderr)
        return 2
    try:
        run, manifest = run_all(db, api, root, mail, sieve, domains, accounts, nextcloud_db=nextcloud,
                                policy=policy, inputs=inputs, manifest_key=key,
                                source_discovery=source_discovery, target_discovery=target_discovery)
    except PlanRefused as exc:
        print(f"Run refused: {exc}.", file=sys.stderr)
        return 3
    except FileExistsError:
        print("Run refused: a run directory with this timestamp already exists.", file=sys.stderr)
        return 3
    except (OSError, sqlite3.Error, inventory.UnsupportedSchema):
        print("Run failed: unavailable input or run root.", file=sys.stderr)
        return 2
    print(json.dumps({"run_directory_created": True, "steps": manifest["steps"],
                      "headline": manifest["headline"], "migration_ready": False},
                     indent=2, sort_keys=True))
    print(f"Run directory: {run}", file=sys.stderr)
    return 0 if all(s["result"] != "failed" for s in manifest["steps"]) else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in FORWARD:
        return FORWARD[argv[0]](argv[1:])
    parser = argparse.ArgumentParser(prog="miabmig", description=__doc__.splitlines()[0],
                                     epilog="Forwarded subcommands: " + ", ".join(FORWARD))
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="run all read-only steps into a private run directory")
    r.add_argument("--db", required=True, type=Path)
    r.add_argument("--api-dir", required=True, type=Path)
    r.add_argument("--run-root", required=True, type=Path)
    r.add_argument("--mailboxes-root", type=Path)
    r.add_argument("--sieve-root", type=Path)
    r.add_argument("--domain", action="append")
    r.add_argument("--account", action="append")
    r.add_argument("--nextcloud-db", type=Path, help="Optional Nextcloud owncloud.db snapshot")
    r.add_argument("--policy", type=Path, help="Private account policy JSON")
    r.add_argument("--inputs", type=Path, help="Private operator inputs JSON")
    r.add_argument("--manifest-key", type=Path, help="Private HMAC key (>=32 bytes, mode 0600) to sign the manifest")
    r.add_argument("--source-discovery", type=Path, help="Saved `miabmig discover --role source` output")
    r.add_argument("--target-discovery", type=Path, help="Saved `miabmig discover --role target` output")
    sub.add_parser("guide", help="interactive guided run")
    sub.add_parser("version", help="print toolkit version")
    args = parser.parse_args(argv)
    if args.command == "version":
        print(TOOLKIT_VERSION)
        return 0
    if args.command == "guide":
        try:
            return guide()
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled; nothing was written.")
            return 1
    if not args.api_dir.is_dir():
        print("Run failed: snapshot directory unavailable.", file=sys.stderr)
        return 2
    return _run_and_report(args.db, args.api_dir, args.run_root, args.mailboxes_root,
                           args.sieve_root, args.domain, args.account, args.nextcloud_db,
                           args.policy, args.inputs, args.manifest_key, args.source_discovery,
                           args.target_discovery)


if __name__ == "__main__":
    raise SystemExit(main())
