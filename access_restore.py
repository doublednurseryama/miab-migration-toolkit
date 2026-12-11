"""Restore protocol access after a confirmed forced password change (LAB ONLY, operator-run).

Applies the non-executable proposals from `miabmig gate-status --out` to a
mailcow LAB through its API, one account at a time:

1. re-read the mailbox (GET /api/v1/get/mailbox/<address>) and re-check
   that the change is recorded (force_pw_update "0", passwd_update set) and
   that every flag is a strict "0"/"1";
2. POST /api/v1/edit/mailbox with the explicit single `<proto>_access: 1`
   fields that were gated, nothing else. Never `protocol_access`: mailcow
   (source-read @ 4721f2e) treats that list as the complete set and turns
   every protocol not named in it off. Never `active`, which would change a
   login-disabled (active=2) mailbox;
3. read back and require the gated flags at "1" and every other recorded
   field (active, sogo_access, force_pw_update, other flags) unchanged. sogo_access is released
   only when the plan locked webmail for staging (policy `webmail_during_staging`).
   Any mismatch stops the run.

An exclusive lock prevents concurrent runs; a private 0600 receipt records
before/after states (no secrets). Default is a plan only; --execute writes.
Hosts must be lab names (.test, .invalid, .example, .localhost or
loopback): production writes are not authorized and not possible here.

The pattern (write, then exact read-back; strict values; lock; receipts)
follows an earlier owner-controlled account-access tool; this code was
written independently for this MIT toolkit.
"""
import argparse
import datetime
import fcntl
import json
import os
from pathlib import Path
import ssl
import sys
import urllib.parse
import urllib.request

from capture_target import CaptureError, check_base_url, read_api_key
from plan import PlanRefused, _inside_git_worktree
from policy import GATED_PROTOCOLS, RELEASE_FLAGS

LAB_SUFFIXES = (".test", ".invalid", ".example", ".localhost")
WATCHED = ("active", "sogo_access", "force_pw_update") + GATED_PROTOCOLS
MAX_BYTES = 4 * 1024 * 1024
# mailcow's Dovecot caches auth results by service, user and password (cache_key=%s:%u:%w;
# auth_cache_ttl 300 s, negative 60 s; source-read @ 4721f2e). Denials cached while gated can delay a
# release for up to 60 s; after any re-gating or credential rollback a cached SUCCESS can keep an old
# password working for up to 300 s. Flush after every gate or credential change.
FOLLOW_UP = "flush the Dovecot auth cache: docker compose exec dovecot-mailcow doveadm auth cache flush"


class RestoreError(Exception):
    pass


def check_lab_host(base_url):
    host = (urllib.parse.urlsplit(base_url).hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1") or host.endswith(LAB_SUFFIXES):
        return host
    raise RestoreError("only lab hosts (.test, .invalid, .example, .localhost, loopback) are allowed")


def strict(value):
    text = str(value)
    if text not in ("0", "1", "2"):
        raise RestoreError("unexpected flag value")
    return text


class Api:
    def __init__(self, base_url, api_key, ca_file=None, timeout=30, opener=None):
        self.base, self.key, self.timeout = base_url, api_key, timeout
        context = ssl.create_default_context(cafile=str(ca_file)) if ca_file else None
        self.opener = opener or (lambda req, timeout: urllib.request.urlopen(req, timeout=timeout, context=context))

    def _call(self, method, path, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        headers = {"X-API-Key": self.key, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        with self.opener(req, timeout=self.timeout) as resp:
            if resp.status != 200:
                raise RestoreError("unexpected HTTP status")
            body = resp.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise RestoreError("response too large")
        return json.loads(body)

    def mailbox(self, address):
        data = self._call("GET", "/api/v1/get/mailbox/" + urllib.parse.quote(address, safe="@"))
        if not isinstance(data, dict) or str(data.get("username", "")).lower() != address:
            raise RestoreError("mailbox not returned exactly")
        attrs = data.get("attributes")
        if not isinstance(attrs, dict):
            raise RestoreError("mailbox attributes missing")
        state = {"active": strict(data.get("active"))}
        for field in WATCHED[1:]:
            if field not in attrs:
                raise RestoreError("mailbox attribute missing")
            state[field] = strict(attrs[field])
        return state, bool(attrs.get("passwd_update"))

    def enable(self, address, protocols):
        result = self._call("POST", "/api/v1/edit/mailbox",
                            {"items": [address], "attr": {p: "1" for p in protocols}})
        entries = result if isinstance(result, list) else [result]
        if not entries or any(not isinstance(e, dict) or e.get("type") != "success" for e in entries):
            raise RestoreError("mailcow did not report success")


def load_proposals(gate_file):
    data = json.loads(Path(gate_file).read_text(encoding="utf-8"))
    out = []
    for d in data.get("details", []):
        action = d.get("proposed_action")
        if not action:
            continue
        protos = [p for p, v in action.get("params", {}).items() if v == 1]
        if action.get("op") != "edit_mailbox" or not protos or set(protos) - set(RELEASE_FLAGS):
            raise RestoreError("unexpected proposal in gate file")
        out.append((str(action["object"]).lower(), protos))
    return out


def run(api, proposals, receipt_dir, execute=False, now=None):
    receipt_dir = Path(receipt_dir).absolute()
    if _inside_git_worktree(receipt_dir / "x"):
        raise PlanRefused("refusing to write receipts inside a Git worktree")
    receipt_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = open(receipt_dir / ".lock", "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise RestoreError("another access restore is running")
    stamp = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    receipt = {"schema_version": 1, "scope": "access-restore", "executed": execute, "started": stamp,
               "accounts": [], "stopped_early": False, "follow_up": FOLLOW_UP}
    counts = {}
    try:
        for address, protos in proposals:
            entry = {"object": address, "protocols": protos}
            try:
                before, changed = api.mailbox(address)
                entry["before"] = before
                if before["force_pw_update"] != "0" or not changed:
                    entry["result"] = "skipped_change_not_recorded"
                elif all(before[p] == "1" for p in protos):
                    entry["result"] = "already_enabled"
                elif not execute:
                    entry["result"] = "would_enable"
                else:
                    api.enable(address, protos)
                    after, _ = api.mailbox(address)
                    entry["after"] = after
                    expected = dict(before, **{p: "1" for p in protos})
                    if after != expected:
                        entry["result"] = "readback_mismatch"
                        entry["mismatched_fields"] = sorted(k for k in expected if after.get(k) != expected[k])
                    else:
                        entry["result"] = "enabled_verified"
            except (RestoreError, OSError, ValueError) as exc:
                entry["result"] = "error"
                entry["error"] = type(exc).__name__ if not isinstance(exc, RestoreError) else str(exc)
            receipt["accounts"].append(entry)
            counts[entry["result"]] = counts.get(entry["result"], 0) + 1
            if entry["result"] in ("readback_mismatch", "error"):
                receipt["stopped_early"] = True
                break
    finally:
        receipt["result_counts"] = counts
        path = receipt_dir / f"access-restore-{stamp}.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2, sort_keys=True)
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    return {"schema_version": 1, "scope": "access-restore", "executed": execute,
            "proposals": len(proposals), "result_counts": counts, "stopped_early": receipt["stopped_early"],
            "follow_up": FOLLOW_UP if counts.get("enabled_verified") else None, "migration_ready": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gate-file", required=True, type=Path, help="Private `gate-status --out` file")
    parser.add_argument("--base-url", required=True, help="https://<lab mailcow host>")
    parser.add_argument("--api-key-file", required=True, type=Path, help="Read-write LAB API key file (0600)")
    parser.add_argument("--ca-file", type=Path, help="CA certificate of the lab (self-signed)")
    parser.add_argument("--receipt-dir", required=True, type=Path, help="Private receipt directory")
    parser.add_argument("--execute", action="store_true", help="Write (default: plan only)")
    parser.add_argument("--allow-loopback-http", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        base = check_base_url(args.base_url, args.allow_loopback_http)
        check_lab_host(base)
        api = Api(base, read_api_key(args.api_key_file), args.ca_file)
        result = run(api, load_proposals(args.gate_file), args.receipt_dir, args.execute)
    except (RestoreError, CaptureError, PlanRefused) as exc:
        print(f"Access restore refused: {exc}.", file=sys.stderr)
        return 3
    except (OSError, ValueError):
        print("Access restore failed: unreadable input or receipt directory.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    bad = {"readback_mismatch", "error"} & set(result["result_counts"])
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
