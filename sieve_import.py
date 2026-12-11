"""Optional personal Sieve import into mailcow (LAB ONLY, operator-run, opt-in per account).

`miabmig sieve-import` copies each named account's personal Sieve scripts from a
MIAB `mail/sieve` tree (`<domain>/<user>/*.sieve`, the active one linked as
`<domain>/<user>.sieve`) into mailcow's Dovecot with `doveadm sieve`:

- Accounts are imported only when named with `--account` (opt-in). Global
  scripts (global_before/global_after) are never imported; mailcow admin
  filters are not touched.
- Default is a dry run; `--execute` writes.
- A script name must match [A-Za-z0-9._-]{1,64} and a script must be at most
  256 KiB of UTF-8; a script that uses `redirect` (forwards mail elsewhere)
  is refused unless `--allow-redirect` is given after review.
- An existing target script with the same name and content is
  `already_imported`; with different content it is `conflict_on_target` and
  the account is left alone (never overwritten).
- `doveadm sieve put` compiles the script; a compile error is recorded and
  the account stops. The script that was active on the source is activated
  only if the target has no active script or already has that one active
  (a user's own active mailcow script is never replaced).
- Every write is read back (content and active state). An exclusive lock and
  a private 0600 receipt (script names and results, never script content).
The mailcow host must be a lab name (MAILCOW_HOSTNAME in mailcow.conf).
"""
import argparse
import datetime
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from hash_import import ImportRefused, check_lab_hostname, mailcow_hostname
from plan import PlanRefused, _inside_git_worktree

NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")
ADDRESS = re.compile(r"[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}")
MAX_SCRIPT = 256 * 1024
REDIRECT = re.compile(r"(^|[\s;{])redirect\b", re.M)


class SieveRefused(Exception):
    pass


def source_scripts(sieve_root, address):
    """({name: text}, active name or None) for one account; refuses unsafe input."""
    local, domain = address.split("@")
    root = Path(sieve_root)
    base = root / domain / local
    scripts = {}
    if base.is_dir() and not base.is_symlink():
        for f in sorted(base.iterdir()):
            if f.is_symlink() or not f.is_file() or not f.name.endswith(".sieve"):
                continue
            name = f.name[:-6]
            if not NAME.fullmatch(name):
                raise SieveRefused("unsafe script name")
            data = f.read_bytes()
            if len(data) > MAX_SCRIPT:
                raise SieveRefused("script too large")
            scripts[name] = data.decode("utf-8")
    active = None
    link = root / domain / f"{local}.sieve"
    if link.is_symlink() or link.is_file():
        target = Path(os.path.realpath(link))
        if target.parent == base.resolve() and target.name.endswith(".sieve") and target.name[:-6] in scripts:
            active = target.name[:-6]
        else:
            raise SieveRefused("active script link points outside the account's scripts")
    return scripts, active


class DoveadmSieve:
    """doveadm sieve inside dovecot-mailcow."""

    def __init__(self, mailcow_dir, runner=subprocess.run):
        self.dir, self.runner = Path(mailcow_dir), runner

    def _run(self, *args, stdin=None):
        return self.runner(("docker", "compose", "exec", "-T", "dovecot-mailcow", "doveadm", "sieve") + args,
                           input=stdin, text=True, capture_output=True, cwd=self.dir, timeout=120)

    def list(self, user):
        r = self._run("list", "-u", user)
        if r.returncode != 0:
            raise SieveRefused("sieve list failed")
        out = {}
        for line in r.stdout.splitlines():
            parts = line.split()
            if parts:
                out[parts[0]] = len(parts) > 1 and parts[1] == "ACTIVE"
        return out

    def get(self, user, name):
        r = self._run("get", "-u", user, name)
        if r.returncode != 0:
            raise SieveRefused("sieve get failed")
        # doveadm prints a "sieve script" header line before the content (lab run 48890493824: +14 bytes).
        out = r.stdout
        return out[len("sieve script\n"):] if out.startswith("sieve script\n") else out

    def put(self, user, name, text):
        return self._run("put", "-u", user, name, stdin=text).returncode == 0

    def activate(self, user, name):
        return self._run("activate", "-u", user, name).returncode == 0


def _same(a, b):
    return a.replace("\r\n", "\n").rstrip("\n") == b.replace("\r\n", "\n").rstrip("\n")


def import_account(target, sieve_root, address, execute, allow_redirect):
    entry = {"object": address, "scripts": []}
    scripts, active = source_scripts(sieve_root, address)
    if not scripts:
        entry["result"] = "no_source_scripts"
        return entry
    if not allow_redirect and any(REDIRECT.search(t) for t in scripts.values()):
        entry["result"] = "refused_redirect_needs_review"
        return entry
    have = target.list(address)
    for name, text in sorted(scripts.items()):
        if name in have:
            same = _same(target.get(address, name), text)
            entry["scripts"].append({"name": name, "result": "already_imported" if same else "conflict_on_target"})
            if not same:
                entry["result"] = "conflict_on_target"
                return entry
            continue
        if not execute:
            entry["scripts"].append({"name": name, "result": "would_import"})
            continue
        if not target.put(address, name, text):
            entry["scripts"].append({"name": name, "result": "compile_or_write_failed"})
            entry["result"] = "compile_or_write_failed"
            return entry
        got = target.get(address, name)
        ok = _same(got, text)
        item = {"name": name, "result": "imported_verified" if ok else "readback_mismatch"}
        if not ok:
            item.update(source_bytes=len(text.encode()), target_bytes=len(got.encode()))  # sizes only, no content
        entry["scripts"].append(item)
        if not ok:
            entry["result"] = "readback_mismatch"
            return entry
    if active:
        current = [n for n, on in target.list(address).items() if on]
        if current == [active]:
            entry["active"] = "already_active"
        elif current:
            entry["active"] = "kept_existing_target_active_script"
        elif not execute:
            entry["active"] = "would_activate"
        elif target.activate(address, active) and [n for n, on in target.list(address).items() if on] == [active]:
            entry["active"] = "activated_verified"
        else:
            entry["active"] = "activation_failed"
            entry["result"] = "activation_failed"
            return entry
    entry["result"] = "ok"
    return entry


def run(target, sieve_root, accounts, receipt_dir, execute=False, allow_redirect=False, now=None):
    accounts = [a.strip().lower() for a in accounts]
    if not accounts or not all(ADDRESS.fullmatch(a) for a in accounts):
        raise SieveRefused("name each account explicitly with --account")
    receipt_dir = Path(receipt_dir).absolute()
    if _inside_git_worktree(receipt_dir / "x"):
        raise PlanRefused("refusing to write receipts inside a Git worktree")
    receipt_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = open(receipt_dir / ".lock", "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise SieveRefused("another Sieve import is running")
    stamp = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y%m%dT%H%M%S%fZ")
    receipt = {"schema_version": 1, "scope": "sieve-import", "executed": execute, "started": stamp, "accounts": []}
    counts = {}
    try:
        for address in accounts:
            try:
                entry = import_account(target, sieve_root, address, execute, allow_redirect)
            except (SieveRefused, UnicodeDecodeError, OSError) as exc:
                entry = {"object": address, "result": "error", "error": type(exc).__name__}
            receipt["accounts"].append(entry)
            counts[entry["result"]] = counts.get(entry["result"], 0) + 1
    finally:
        receipt["result_counts"] = counts
        fd = os.open(receipt_dir / f"sieve-import-{stamp}.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2, sort_keys=True)
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    return {"schema_version": 1, "scope": "sieve-import", "executed": execute, "accounts": len(accounts),
            "result_counts": counts, "migration_ready": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sieve-root", required=True, type=Path, help="Source MIAB mail/sieve directory")
    parser.add_argument("--mailcow-dir", required=True, type=Path, help="mailcow-dockerized directory (lab)")
    parser.add_argument("--account", action="append", default=[], help="Account to import (repeatable; opt-in)")
    parser.add_argument("--receipt-dir", required=True, type=Path, help="Private receipt directory")
    parser.add_argument("--allow-redirect", action="store_true", help="Import scripts that redirect (after review)")
    parser.add_argument("--execute", action="store_true", help="Write (default: dry run)")
    args = parser.parse_args(argv)
    try:
        check_lab_hostname(mailcow_hostname(args.mailcow_dir))
        result = run(DoveadmSieve(args.mailcow_dir), args.sieve_root, args.account, args.receipt_dir, args.execute,
                     args.allow_redirect)
    except (SieveRefused, ImportRefused, PlanRefused) as exc:
        print(f"Sieve import refused: {exc}.", file=sys.stderr)
        return 3
    except OSError:
        print("Sieve import failed: unreadable input or receipt directory.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    bad = {"error", "conflict_on_target", "compile_or_write_failed", "readback_mismatch", "activation_failed"}
    return 1 if bad & set(result["result_counts"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
