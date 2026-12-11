"""Guarded provisioning executor for a reviewed plan (LAB ONLY, operator-run).

`miabmig provision-apply` applies the actions of a private provisioning plan
(`miabmig plan`) to a mailcow LAB through its API, in plan order:

- Default is a dry run: it lists what would happen. `--execute` writes.
- Refused before any write: a plan that is not 0600, a plan with structural
  problems (duplicate ids, dangling or cyclic dependencies), unresolved
  operator inputs, plan blockers not explicitly accepted (`--accept-blocker`),
  a source database that changed since the plan was made (fingerprint), a
  non-lab host, or a preserved hash that fails the strict scheme pattern.
- Only `proposed` actions run; `needs_verification` actions run only with
  `--accept-needs-verification`; every other status is skipped, and so is
  any action whose requirement did not end applied.
- Per action: read the target first. An object that already exists and matches
  is `already_applied` (re-runs are idempotent); one that exists but differs
  is `conflict_on_target` and stops the run. Otherwise write, read back, and
  require the planned values (`applied_verified`); anything else stops the run.
- Credentials: `preserve_source_hash` sends the MIAB hash pre-hashed (mailcow
  stores values with a scheme prefix verbatim; lab P8). A temporary
  credential is generated and written only to a 0600 file in
  `--temp-credential-dir` for out-of-band delivery. Coordinated-rotation
  accounts get a random unusable password that is never stored. Shared
  no-login mailboxes get no password.
- Send-as permissions are written as read, union, write (edit/mailbox
  sender_acl replaces the whole list); an approved removal as read, remove,
  write. Existing permissions are never dropped otherwise.
- An exclusive lock prevents concurrent runs; a private 0600 receipt records
  every action's result. It never contains passwords or hashes.
Production writes are not authorized and not possible here: hosts must be lab
names (.test, .invalid, .example, .localhost or loopback).
"""
import argparse
import datetime
import fcntl
import json
import os
from pathlib import Path
import secrets
import sys
import urllib.parse

from access_restore import Api, RestoreError, check_lab_host
from capture_target import CaptureError, check_base_url, read_api_key
from hash_import import ImportRefused, check_hash, load_source_hashes, private_file
from plan import MIB, PlanRefused, _fingerprint, _inside_git_worktree, validate_plan
from policy import RELEASE_FLAGS

OPS = ("create_domain", "create_alias_domain", "create_mailbox", "create_alias", "edit_mailbox_sender_acl",
       "remove_mailbox_sender_acl")
STOP = {"conflict_on_target", "readback_mismatch", "write_failed", "error"}
FOLLOW_UP = ("create_domain sent restart_sogo=1: SOGo restarts to load the new domain; wait for it before "
             "DAV/EAS or webmail checks")


class ApplyRefused(Exception):
    pass


def _s(value):
    return None if value is None else str(value)


def _ok(result):
    entries = result if isinstance(result, list) else [result]
    return bool(entries) and all(isinstance(e, dict) and e.get("type") == "success" for e in entries)


class Target:
    """mailcow API reads and writes used by the executor."""

    def __init__(self, api):
        self.api = api

    def get(self, path):
        data = self.api._call("GET", path)
        return data if isinstance(data, dict) and data else None

    def post(self, path, payload):
        return _ok(self.api._call("POST", path, payload))

    def domain(self, name):
        return self.get("/api/v1/get/domain/" + urllib.parse.quote(name))

    def alias_domain(self, name):
        return self.get("/api/v1/get/alias-domain/" + urllib.parse.quote(name))

    def mailbox(self, address):
        data = self.get("/api/v1/get/mailbox/" + urllib.parse.quote(address, safe="@"))
        return data if data and str(data.get("username", "")).lower() == address else None

    def alias(self, address):
        data = self.api._call("GET", "/api/v1/get/alias/all")
        for row in data if isinstance(data, list) else []:
            if isinstance(row, dict) and str(row.get("address", "")).lower() == address:
                return row
        return None


def _domain_matches(cur, p):
    want = {"active": _s(p["active"]), "max_quota_for_mbox": _s(p["maxquota"] * MIB),
            "def_quota_for_mbox": _s(p["defquota"] * MIB), "max_quota_for_domain": _s(p["quota"] * MIB),
            "max_num_mboxes_for_domain": _s(p["mailboxes"]), "max_num_aliases_for_domain": _s(p["aliases"])}
    return [k for k, v in want.items() if _s(cur.get(k)) != v]


def _mailbox_matches(cur, p):
    attrs = cur.get("attributes") if isinstance(cur.get("attributes"), dict) else {}
    diff = [k for k, v in (("active", p["active"]), ("quota", p["quota"] * MIB)) if _s(cur.get(k)) != _s(v)]
    for k in ("force_pw_update",) + RELEASE_FLAGS:
        if k in p and _s(attrs.get(k)) != _s(p[k]):
            diff.append(k)
    return diff


def _alias_matches(cur, p):
    goto = {g.strip().lower() for g in str(cur.get("goto") or "").split(",") if g.strip()}
    want = {g.strip().lower() for g in p["goto"].split(",")}
    diff = [] if goto == want else ["goto"]
    for k in ("active", "sender_allowed"):
        if _s(cur.get(k)) != _s(p[k]):
            diff.append(k)
    return diff


def _alias_domain_matches(cur, p):
    return [k for k in ("target_domain", "active") if str(cur.get(k) or "").lower() != str(p[k]).lower()]


class Executor:
    def __init__(self, target, hashes, temp_dir=None, execute=False):
        self.t, self.hashes, self.temp_dir, self.execute = target, hashes, temp_dir, execute

    def credential(self, address, p):
        cred = p.get("credential")
        if cred == "preserve_source_hash":
            value = self.hashes.get(address)
            if not value:
                raise ApplyRefused("source hash missing")
            check_hash(value)
            return value
        if cred == "unique_temporary_credential":
            value = secrets.token_urlsafe(18)
            if self.execute:
                path = Path(self.temp_dir) / f"{address}.txt"
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(value + "\n")
            return value
        if cred == "mailcow_shared_no_login":
            return ""
        return secrets.token_urlsafe(32)  # coordinated rotation: unusable, never stored

    def apply(self, a):
        """Returns (result, detail dict without secrets)."""
        op, obj, p = a["op"], a["object"], a["params"]
        if op == "create_domain":
            cur = self.t.domain(obj)
            check = lambda c: _domain_matches(c, p)  # noqa: E731
            write = lambda: self.t.post("/api/v1/add/domain", {k: _s(v) for k, v in p.items()})  # noqa: E731
            read = lambda: self.t.domain(obj)  # noqa: E731
        elif op == "create_alias_domain":
            cur = self.t.alias_domain(obj)
            check = lambda c: _alias_domain_matches(c, p)  # noqa: E731
            write = lambda: self.t.post("/api/v1/add/alias-domain", {k: _s(v) for k, v in p.items()})  # noqa: E731
            read = lambda: self.t.alias_domain(obj)  # noqa: E731
        elif op == "create_mailbox":
            cur = self.t.mailbox(obj)
            check = lambda c: _mailbox_matches(c, p)  # noqa: E731

            def write():
                secret = self.credential(obj, p)
                body = {"local_part": p["local_part"], "domain": p["domain"], "name": p["local_part"],
                        "quota": _s(p["quota"]), "active": _s(p["active"]), "password": secret,
                        "password2": secret, "force_pw_update": _s(p.get("force_pw_update", 0))}
                body.update({k: _s(p[k]) for k in RELEASE_FLAGS if k in p})
                if p.get("shared"):
                    body["shared"] = "1"
                return self.t.post("/api/v1/add/mailbox", body)
            read = lambda: self.t.mailbox(obj)  # noqa: E731
        elif op == "create_alias":
            cur = self.t.alias(obj)
            check = lambda c: _alias_matches(c, p)  # noqa: E731
            write = lambda: self.t.post("/api/v1/add/alias", {k: _s(v) for k, v in p.items()})  # noqa: E731
            read = lambda: self.t.alias(obj)  # noqa: E731
        elif op in ("edit_mailbox_sender_acl", "remove_mailbox_sender_acl"):
            return self.sender_acl(op, p)
        else:
            return "skipped_unknown_op", {}
        if cur is not None:
            diff = check(cur)
            return ("already_applied", {}) if not diff else ("conflict_on_target", {"fields": sorted(diff)})
        if not self.execute:
            return "would_apply", {}
        if not write():
            return "write_failed", {}
        after = read()
        if after is None:
            return "readback_mismatch", {"fields": ["missing"]}
        diff = check(after)
        return ("applied_verified", {}) if not diff else ("readback_mismatch", {"fields": sorted(diff)})

    def sender_acl(self, op, p):
        mailbox = p["mailbox"]
        cur = self.t.mailbox(mailbox)
        if cur is None:
            return ("would_apply", {}) if not self.execute else ("error", {"reason": "mailbox_missing"})
        if not isinstance(cur.get("sender_acl"), list):
            return "error", {"reason": "sender_acl_not_reported"}
        have = {str(x).lower() for x in cur["sender_acl"]}
        adding = op == "edit_mailbox_sender_acl"
        entry = (p["add_sender_acl"] if adding else p["remove_sender_acl"]).lower()
        if (entry in have) == adding:
            return "already_applied", {}
        if not self.execute:
            return "would_apply", {}
        want = sorted(have | {entry}) if adding else sorted(have - {entry})
        # An empty list and ["default"] both clear the explicit list (mailcow @ 4721f2e).
        if not self.t.post("/api/v1/edit/mailbox", {"items": [mailbox], "attr": {"sender_acl": want or ["default"]}}):
            return "write_failed", {}
        after = self.t.mailbox(mailbox) or {}
        got = sorted(str(x).lower() for x in after.get("sender_acl") or [])
        return ("applied_verified", {}) if got == want else ("readback_mismatch", {"entries": len(got)})


def check_plan(plan, source_db, accepted_blockers):
    if plan.get("kind") != "dry-run-provisioning-plan":
        raise ApplyRefused("not a provisioning plan")
    problems = validate_plan(plan)["problems"]
    structural = {k: v for k, v in problems.items() if not k.startswith("actions_") and k != "plan_blockers"}
    if structural:
        raise ApplyRefused("plan has structural problems: " + ",".join(sorted(structural)))
    open_blockers = sorted(set(plan.get("plan_blockers", [])) - set(accepted_blockers))
    if open_blockers:
        raise ApplyRefused("plan blockers not accepted: " + ",".join(open_blockers))
    if plan.get("snapshots", {}).get("source_db") != _fingerprint(source_db):
        raise ApplyRefused("source database changed since the plan was made; re-plan")


def select(plan, accept_needs_verification):
    allowed = {"proposed"} | ({"needs_verification"} if accept_needs_verification else set())
    return [a for a in plan["actions"] if a["op"] in OPS and a["status"] in allowed]


def run(target, plan, source_db, receipt_dir, execute=False, accept_needs_verification=False,
        accepted_blockers=(), temp_dir=None, now=None):
    check_plan(plan, source_db, accepted_blockers)
    actions = select(plan, accept_needs_verification)
    for a in actions:
        if a["op"] == "create_mailbox" and a["params"].get("credential") == "unique_temporary_credential":
            if temp_dir is None:
                raise ApplyRefused("temporary credentials need --temp-credential-dir")
            if _inside_git_worktree(Path(temp_dir).absolute() / "x"):
                raise ApplyRefused("refusing to write credentials inside a Git worktree")
    preserved = {a["object"] for a in actions if a["op"] == "create_mailbox"
                 and a["params"].get("credential") == "preserve_source_hash"}
    hashes = load_source_hashes(source_db, preserved) if preserved else {}
    for address in preserved:
        try:
            check_hash(hashes.get(address, ""))
        except ImportRefused:
            raise ApplyRefused("a preserved hash fails the strict scheme pattern") from None
    receipt_dir = Path(receipt_dir).absolute()
    if _inside_git_worktree(receipt_dir / "x"):
        raise PlanRefused("refusing to write receipts inside a Git worktree")
    receipt_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if temp_dir is not None and execute:
        Path(temp_dir).mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(temp_dir, 0o700)
    lock = open(receipt_dir / ".lock", "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise ApplyRefused("another provisioning run is active")
    stamp = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y%m%dT%H%M%S%fZ")
    receipt = {"schema_version": 1, "scope": "provision-apply", "executed": execute, "started": stamp,
               "plan_created": plan.get("created"), "actions": [], "stopped_early": False}
    ex = Executor(target, hashes, temp_dir, execute)
    done_ok = {a["id"] for a in plan["actions"] if a["status"] == "exists_skip"}
    counts = {}
    try:
        for a in actions:
            entry = {"id": a["id"], "op": a["op"], "object": a["object"]}
            if any(r not in done_ok for r in a.get("requires", [])):
                entry["result"] = "skipped_requirement_not_applied"
            else:
                try:
                    entry["result"], detail = ex.apply(a)
                    entry.update(detail)
                except (RestoreError, ApplyRefused, ImportRefused, OSError, ValueError) as exc:
                    entry["result"] = "error"
                    entry["error"] = type(exc).__name__
            if entry["result"] in ("applied_verified", "already_applied") or (
                    not execute and entry["result"] == "would_apply"):
                done_ok.add(a["id"])
            receipt["actions"].append(entry)
            counts[entry["result"]] = counts.get(entry["result"], 0) + 1
            if entry["result"] in STOP:
                receipt["stopped_early"] = True
                break
    finally:
        receipt["result_counts"] = counts
        path = receipt_dir / f"provision-apply-{stamp}.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2, sort_keys=True)
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    domains = any(e["op"] == "create_domain" and e["result"] == "applied_verified" for e in receipt["actions"])
    return {"schema_version": 1, "scope": "provision-apply", "executed": execute, "selected": len(actions),
            "result_counts": counts, "stopped_early": receipt["stopped_early"],
            "follow_up": FOLLOW_UP if domains else None, "migration_ready": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--plan", required=True, type=Path, help="Private provisioning plan (0600)")
    parser.add_argument("--source-db", required=True, type=Path, help="The MIAB users.sqlite the plan was made from")
    parser.add_argument("--base-url", required=True, help="https://<lab mailcow host>")
    parser.add_argument("--api-key-file", required=True, type=Path, help="Read-write LAB API key file (0600)")
    parser.add_argument("--ca-file", type=Path, help="CA certificate of the lab (self-signed)")
    parser.add_argument("--receipt-dir", required=True, type=Path, help="Private receipt directory")
    parser.add_argument("--temp-credential-dir", type=Path,
                        help="Private directory for generated temporary credentials (0700, files 0600)")
    parser.add_argument("--accept-needs-verification", action="store_true",
                        help="Also apply actions whose status is needs_verification (after review)")
    parser.add_argument("--accept-blocker", action="append", default=[],
                        help="Accept one named plan blocker after review (repeatable)")
    parser.add_argument("--execute", action="store_true", help="Write (default: dry run)")
    parser.add_argument("--allow-loopback-http", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        base = check_base_url(args.base_url, args.allow_loopback_http)
        check_lab_host(base)
        plan = json.loads(Path(private_file(args.plan)).read_text(encoding="utf-8"))
        target = Target(Api(base, read_api_key(args.api_key_file), args.ca_file))
        result = run(target, plan, args.source_db, args.receipt_dir, args.execute, args.accept_needs_verification,
                     args.accept_blocker, args.temp_credential_dir)
    except (ApplyRefused, RestoreError, CaptureError, PlanRefused, ImportRefused) as exc:
        print(f"Provisioning refused: {exc}.", file=sys.stderr)
        return 3
    except (OSError, ValueError):
        print("Provisioning failed: unreadable input or receipt directory.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if set(result["result_counts"]) & STOP else 0


if __name__ == "__main__":
    raise SystemExit(main())
