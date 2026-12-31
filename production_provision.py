"""Initial, isolated production staging candidate; never activates users or changes DNS.

Default is read-only. Execution needs an owner-approved, short-lived, private
authorization bound to the exact plan, snapshots and HTTPS origin. Only new
domains, disabled finite-quota preserved-password mailboxes and local aliases
are supported. The lab executable and other lab guards remain unchanged.
"""
import argparse
import datetime as dt
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import sys
import urllib.parse

import capture_target
import plan
import provision_apply
from access_restore import RestoreError
from hash_import import ImportRefused
from inventory import UnsupportedSchema
from policy import RELEASE_FLAGS
import sqlite3
from snapshot import snapshot_checks


class Refused(RestoreError):
    pass


def private(path):
    path = Path(path)
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise Refused("input must be an owner-only regular file")
    return path


def digest(path):
    return hashlib.sha256(private(path).read_bytes()).hexdigest()


def read(path):
    return json.loads(private(path).read_text(encoding="utf-8"))


def origin(url):
    p = urllib.parse.urlsplit(url)
    if (p.scheme != "https" or not p.hostname or not p.port or p.username or p.password
            or p.path or p.query or p.fragment or p.netloc != f"{p.hostname}:{p.port}"):
        raise Refused("require an exact HTTPS hostname and explicit port")
    return p


class LoopbackTLS(http.client.HTTPSConnection):
    """Connect only to the local staging reverse proxy; verify TLS for the approved hostname."""
    def connect(self):
        sock = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


class LocalAPI:
    def __init__(self, url, key):
        self.origin, self.key = origin(url), key

    def _call(self, method, path, payload=None):
        if method not in ("GET", "POST") or not path.startswith("/api/v1/"):
            raise Refused("unexpected API request")
        if method == "POST" and path not in ("/api/v1/add/domain", "/api/v1/add/mailbox", "/api/v1/add/alias"):
            raise Refused("only initial create operations permitted")
        c = LoopbackTLS(self.origin.hostname, self.origin.port, timeout=30,
                        context=ssl.create_default_context())
        try:
            headers = {"X-API-Key": self.key, "Accept": "application/json"}
            body = None if payload is None else json.dumps(payload).encode()
            if body is not None:
                headers["Content-Type"] = "application/json"
            c.request(method, path, body=body, headers=headers)
            with c.getresponse() as r:
                if r.status != 200:
                    raise Refused("API refused request or unexpected redirect")
                raw = r.read(capture_target.MAX_BYTES + 1)
            if len(raw) > capture_target.MAX_BYTES:
                raise Refused("API response too large")
            return json.loads(raw)
        finally:
            c.close()


def parse_time(value):
    t = dt.datetime.fromisoformat(value)
    if t.tzinfo is None:
        raise Refused("timestamps must have timezone")
    return t


def verify_plan(p, db, api_dir, inputs, policy, now, resume=False):
    if p.get("kind") != "dry-run-provisioning-plan" or p.get("executable") is not False:
        raise Refused("not the standard non-executable reviewed plan")
    resume_domain = inputs.get("resume_empty_domain")
    if resume != bool(resume_domain):
        raise Refused("empty-domain recovery needs the explicit recovery mode")
    expected = plan.build_plan(db, api_dir, domains=[resume_domain] if resume else None,
                               policy=policy, inputs=inputs)
    for field in ("actions", "owner_approvals", "snapshots", "selection", "plan_blockers"):
        if p.get(field) != expected[field]:
            raise Refused("reviewed plan differs from regeneration")
    if not plan.validate_plan(p)["ready"] or not p["actions"]:
        raise Refused("plan not fully ready")
    capture = read(api_dir / "capture.json")
    if (capture.get("method") != "GET" or capture.get("endpoints") != sorted(capture_target.PATHS)
            or not dt.timedelta(0) <= now - parse_time(capture["finished"]) <= dt.timedelta(minutes=15)):
        raise Refused("target snapshot is not a fresh complete read-only capture")
    if any(c["status"] != "ok" for c in snapshot_checks(db, api_dir)):
        raise Refused("snapshot consistency or timing check failed")
    objects = {a["object"] for a in p["actions"] if a["op"] in ("create_mailbox", "create_alias")}
    domains = {a["object"] for a in p["actions"] if a["op"] == "create_domain"}
    if not domains:
        raise Refused("domain staging plan required")
    if resume:
        if domains != {resume_domain}:
            raise Refused("recovery is restricted to one existing domain")
        saved = read(api_dir / plan.ENDPOINTS["domains"])
        matches = [r for r in saved if r.get("domain_name") == resume_domain]
        domain_action = next(a for a in p["actions"] if a["op"] == "create_domain")
        if (len(matches) != 1 or domain_action["status"] != "exists_skip"
                or provision_apply._domain_matches(matches[0], domain_action["params"])):
            raise Refused("existing domain settings do not match recovery plan")
    for domain in domains:
        limits = next(a["params"] for a in p["actions"] if a["op"] == "create_domain" and a["object"] == domain)
        quotas = [a["params"]["quota"] for a in p["actions"]
                  if a["op"] == "create_mailbox" and a["params"]["domain"] == domain]
        aliases = [a for a in p["actions"] if a["op"] == "create_alias" and a["object"].rpartition("@")[2] == domain]
        if (any(type(q) is not int or q <= 0 or q > limits["maxquota"] for q in quotas)
                or sum(quotas) > limits["quota"] or len(quotas) > limits["mailboxes"]
                or len(aliases) > limits["aliases"]):
            raise Refused("domain allocations exceed approved limits")
    for a in p["actions"]:
        if a["status"] != "proposed" and not (
                resume and a["op"] == "create_domain" and a["object"] == resume_domain
                and a["status"] == "exists_skip"):
            raise Refused("only new objects and the verified recovery domain allowed")
        q = a["params"]
        if a["op"] == "create_domain":
            if q["active"] != 1 or q["restart_sogo"] != 1:
                raise Refused("unexpected domain settings")
        elif a["op"] == "create_mailbox":
            if (q["domain"] not in domains or type(q["quota"]) is not int or q["quota"] <= 0
                    or q["active"] != 2 or q["force_pw_update"] != 0 or q["sogo_access"] != 0
                    or q["credential"] != "preserve_source_hash"
                    or q.get("shared") or any(q.get(f, 0) != 0 for f in RELEASE_FLAGS)):
                raise Refused("mailbox must be finite, credential-preserving and login-disabled")
        elif a["op"] == "create_alias":
            if (a["object"].startswith("@") or a["object"].rpartition("@")[2] not in domains
                    or not set(q["goto"].split(",")) <= objects or q["active"] != 1):
                raise Refused("only ordinary local planned alias routes allowed")
        else:
            raise Refused("operation outside initial staging scope")


def verify_authorization(a, url, files, now, resume=False):
    scope = "empty-domain-production-recovery" if resume else "initial-production-staging"
    if (a.get("scope") != scope or a.get("approved") is not True
            or a.get("origin") != url or a.get("sha256") != {k: digest(v) for k, v in files.items()}
            or not dt.timedelta(0) < parse_time(a["expires"]) - now <= dt.timedelta(minutes=30)
            or not all(isinstance(a.get(k), str) and a[k].strip()
                       for k in ("backup_receipt", "isolation_receipt", "owner_approval"))):
        raise Refused("missing, stale or mismatched owner authorization")
    # References are owner attestations, not automated proof of backup recovery or isolation.


def verify_live(api, api_dir):
    for name, path in capture_target.PATHS.items():
        saved = read(api_dir / plan.ENDPOINTS[name])
        if api._call("GET", path) != saved:
            raise Refused("live target differs from approved snapshot; recapture and re-plan")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("plan", "source-db", "api-dir", "inputs", "policy", "api-key-file", "receipt-dir"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--authorization", type=Path)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--resume-empty-domain", action="store_true",
                        help="only an explicitly approved, empty, matching existing domain")
    args = parser.parse_args(argv)
    try:
        origin(args.base_url)
        if args.execute and args.authorization is None:
            raise Refused("execution requires separate explicit owner authorization")
        files = {"plan": args.plan, "source_db": args.source_db, "inputs": args.inputs,
                 "policy": args.policy, "capture": args.api_dir / "capture.json"}
        for path in files.values():
            private(path)
        for filename in plan.ENDPOINTS.values():
            private(args.api_dir / filename)
        p = read(args.plan)
        inputs = plan.load_inputs(args.inputs)
        policy = plan.load_policy(args.policy)
        now = dt.datetime.now(dt.timezone.utc)
        verify_plan(p, args.source_db, args.api_dir, inputs, policy, now, args.resume_empty_domain)
        if any(a["op"] == "create_domain" and a["object"] == origin(args.base_url).hostname
               for a in p["actions"]):
            raise Refused("domain matches HTTPS hostname; verify configured mail hostname")
        if args.execute:
            verify_authorization(read(args.authorization), args.base_url, files, now, args.resume_empty_domain)
        api = LocalAPI(args.base_url, capture_target.read_api_key(private(args.api_key_file)))
        # Existing executor also locks its receipt directory. This lock encloses drift preflight.
        receipt_dir = args.receipt_dir
        if plan._inside_git_worktree(receipt_dir.absolute() / "x"):
            raise Refused("receipts must be outside a Git worktree")
        receipt_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if (receipt_dir.is_symlink() or receipt_dir.stat().st_uid != os.geteuid()
                or receipt_dir.stat().st_mode & 0o077):
            raise Refused("receipt directory must be private")
        import fcntl
        fd = os.open(receipt_dir / ".production-preflight.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            verify_live(api, args.api_dir)
            if args.resume_empty_domain:
                action = next(a for a in p["actions"] if a["op"] == "create_domain")
                cur = provision_apply.Target(api).domain(action["object"])
                if not cur or provision_apply._domain_matches(cur, action["params"]):
                    raise Refused("live recovery domain differs from approved settings")
            if p["snapshots"] != plan._snapshot_fingerprints(args.source_db, args.api_dir):
                raise Refused("snapshot changed during preflight")
            # Recheck expiration after live GETs; never automatically retry an interrupted run.
            if args.execute:
                verify_authorization(read(args.authorization), args.base_url, files,
                                     dt.datetime.now(dt.timezone.utc), args.resume_empty_domain)
            result = provision_apply.run(provision_apply.Target(api), p, args.source_db,
                                         receipt_dir, execute=args.execute)
        print(json.dumps(result, indent=2))
        return 1 if result["stopped_early"] else 0
    except (Refused, RestoreError, ImportRefused, UnsupportedSchema, sqlite3.Error,
            plan.PlanRefused, provision_apply.ApplyRefused, capture_target.CaptureError,
            OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
        print("Production staging refused or interrupted; review private inputs/receipt before retry.", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
