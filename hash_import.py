"""Guarded import of preserved MIAB password hashes into mailcow (LAB ONLY, operator-run).

mailcow's API accepts plaintext passwords only, so a preserved hash has to be
written to `mailbox.password` in mailcow's database. This tool does that for
the mailboxes a reviewed private provisioning plan marks
`credential: preserve_source_hash` with status `proposed`:

1. Source: reads each hash from a read-only MIAB `users.sqlite` snapshot. The
   scheme must be lab-verified (compat.VERIFIED_IMPORT_SCHEMES) and the value
   must match a strict pattern for that scheme. Hashes stay in memory: they
   are never printed, written to a receipt or put on a command line.
2. Preflight (all accounts before any write): the mailbox exists with
   `authsource=mailcow`, and `force_pw_update` and every gated `*_access`
   flag the plan sets still have the planned value. One failure refuses the
   whole run; nothing is written.
3. Write (`--execute` only): one compare-and-swap UPDATE per mailbox, which
   applies only while the password fingerprint read in preflight and the
   gate attributes are unchanged. Exactly one row must change, then the
   stored value is read back. The first failure stops the run.
4. The Dovecot auth cache is flushed after any write (cached results last up
   to 300 s).

`passwd_update` is not touched, so `miabmig gate-status` still waits for the
user's own change. A mailbox that already holds the source hash is reported
as already imported (re-runs are safe). The database password never leaves
the mysql container: SQL is sent on stdin to
`docker compose exec -T mysql-mailcow`, which reads its own environment.
An exclusive lock prevents concurrent runs; a private 0600 receipt records
results per mailbox (no hashes, no fingerprints).

--rollback restores the source hash and, in the same compare-and-swap
statement, sets force_pw_update and the gated *_access flags back to the
planned values (no gate precondition: the user may already have changed
the password and been released). Afterwards the auth cache is flushed and
open IMAP/POP3 sessions of each rolled-back user are ended (doveadm kick).
Run `gate-status --changed-after <rollback time>` before releasing again.

Interruption: SIGINT/SIGTERM still write the receipt and flush the cache
if anything was written. A killed run leaves `.in-progress` in the receipt
directory; the next executing run flushes the cache first and reports it.
The database is the record of progress, so re-running resumes safely.

Lab verification: docs/MAILCOW-LAB.md. MAILCOW_HOSTNAME must be a lab name
(.test, .invalid, .example, .localhost or loopback): production writes are
not authorized and not possible here.
"""
import argparse
import contextlib
import datetime
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import stat
import subprocess
import sys

import compat
from access_restore import FOLLOW_UP, LAB_SUFFIXES
from plan import PlanRefused, _inside_git_worktree
from policy import GATED_PROTOCOLS, RELEASE_FLAGS  # noqa: F401 (GATED_PROTOCOLS re-exported for tests)

# Strict forms of the lab-verified schemes (doveadm pw / crypt(3) output as MIAB stores it).
HASH_PATTERNS = {
    "SHA512-CRYPT": re.compile(r"\{SHA512-CRYPT\}\$6\$(rounds=[0-9]{4,9}\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}"),
}
ADDRESS = re.compile(r"[a-z0-9._%+=-]{1,64}@[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+")
FINGERPRINT = re.compile(r"[0-9a-f]{64}")
GATE_KEYS = ("force_pw_update",) + RELEASE_FLAGS  # includes sogo_access when the plan locks webmail


class ImportRefused(Exception):
    pass


def check_lab_hostname(name):
    host = (name or "").strip().lower().rstrip(".")
    if host in ("127.0.0.1", "localhost", "::1") or host.endswith(LAB_SUFFIXES):
        return host
    raise ImportRefused("only lab hosts (.test, .invalid, .example, .localhost, loopback) are allowed")


def mailcow_hostname(mailcow_dir):
    conf = Path(mailcow_dir) / "mailcow.conf"
    try:
        text = conf.read_text(encoding="utf-8")
    except OSError:
        raise ImportRefused("mailcow.conf not readable")
    match = re.search(r"^MAILCOW_HOSTNAME=(.+)$", text, re.M)
    if not match:
        raise ImportRefused("MAILCOW_HOSTNAME not set in mailcow.conf")
    return match.group(1).strip().strip("'\"")


def scheme_of(value):
    for scheme in HASH_PATTERNS:
        if value.startswith("{" + scheme + "}"):
            return scheme
    return None


def check_hash(value):
    scheme = scheme_of(value)
    if scheme is None or scheme not in compat.VERIFIED_IMPORT_SCHEMES:
        raise ImportRefused("hash scheme is not lab-verified")
    if not HASH_PATTERNS[scheme].fullmatch(value):
        raise ImportRefused("hash does not match the strict pattern of its scheme")
    return value


def check_address(address):
    address = str(address).strip().lower()
    if not ADDRESS.fullmatch(address):
        raise ImportRefused("unexpected mailbox address format")
    return address


def private_file(path):
    st = Path(path).stat()
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
        raise ImportRefused(f"{Path(path).name} must be a regular file without group/other access")
    return path


def load_plan(plan_file):
    """Mailboxes to import and the gate values the plan requires: {address: {key: "0"/"1"}}."""
    data = json.loads(Path(private_file(plan_file)).read_text(encoding="utf-8"))
    out = {}
    for action in data.get("actions", []):
        params = action.get("params") or {}
        if action.get("op") != "create_mailbox" or params.get("credential") != "preserve_source_hash":
            continue
        if action.get("status") != "proposed":
            continue
        expect = {k: str(int(params[k])) for k in GATE_KEYS if k in params}
        out[check_address(action.get("object"))] = expect
    return out


def load_source_hashes(db_path, addresses):
    private_file(db_path)
    path = Path(db_path).absolute()
    hashes = {}
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
        for email, password in db.execute("SELECT email, password FROM users"):
            address = (email or "").strip().lower()
            if address in addresses:
                hashes[address] = password or ""
    return hashes


def q(text):
    """Quote a value that has already passed a strict pattern (no quotes or backslashes possible)."""
    if "'" in text or "\\" in text:
        raise ImportRefused("unsafe SQL literal")
    return "'" + text + "'"


def gate_conditions(expect):
    return "".join(f" AND JSON_UNQUOTE(JSON_EXTRACT(attributes,'$.{k}'))={q(v)}" for k, v in sorted(expect.items())
                   if k in GATE_KEYS and v in ("0", "1"))


def read_sql(addresses, hashes):
    rows = []
    for a in addresses:
        rows.append("SELECT JSON_OBJECT('username',username,'authsource',authsource,"
                    f"'pw_fp',SHA2(password,256),'imported',password={q(hashes[a])},"
                    f"'attributes',attributes) FROM mailbox WHERE username={q(a)};")
    return "\n".join(rows) + "\n"


def update_sql(address, value, fingerprint, expect, regate=False):
    """Compare-and-swap write. Import: only while the gate state is still the planned one.
    Rollback (regate): restore the source hash and set the planned gate values in the same statement."""
    if not FINGERPRINT.fullmatch(fingerprint):
        raise ImportRefused("unexpected fingerprint")
    gate = {k: v for k, v in sorted(expect.items()) if k in GATE_KEYS and v in ("0", "1")}
    setter = f"password={q(value)}"
    if regate and gate:
        setter += ", attributes=JSON_SET(attributes" + "".join(f",'$.{k}',{q(v)}" for k, v in gate.items()) + ")"
    guard = "" if regate else gate_conditions(gate)
    return (f"UPDATE mailbox SET {setter} WHERE username={q(address)} AND authsource='mailcow'"
            f" AND SHA2(password,256)={q(fingerprint)}{guard};\n"
            f"SELECT ROW_COUNT();\n"
            f"SELECT COUNT(*) FROM mailbox WHERE username={q(address)} AND password={q(value)}"
            f"{gate_conditions(gate)};\n")


class ComposeTarget:
    """mailcow database and Dovecot through `docker compose exec` in the mailcow directory."""

    MYSQL = ("sh", "-c", 'MYSQL_PWD="$MYSQL_PASSWORD" exec mysql --batch --raw --skip-column-names '
                         '-u "$MYSQL_USER" "$MYSQL_DATABASE"')

    def __init__(self, mailcow_dir, runner=subprocess.run):
        self.dir, self.runner = Path(mailcow_dir), runner

    def _run(self, service, *cmd, stdin=None):
        return self.runner(("docker", "compose", "exec", "-T", service) + tuple(cmd), input=stdin, text=True,
                           capture_output=True, cwd=self.dir, timeout=300)

    def _exec(self, service, *cmd, stdin=None):
        r = self._run(service, *cmd, stdin=stdin)
        if r.returncode != 0:
            raise ImportRefused(f"{service} command failed (exit {r.returncode})")
        return r.stdout

    def sql(self, statements):
        return [line for line in self._exec("mysql-mailcow", *self.MYSQL, stdin=statements).splitlines()
                if line.strip()]

    def read(self, addresses, hashes):
        out = {}
        for line in self.sql(read_sql(addresses, hashes)):
            row = json.loads(line)
            attrs = row.get("attributes")
            if isinstance(attrs, str):
                attrs = json.loads(attrs)
            out[str(row["username"]).lower()] = {
                "authsource": row.get("authsource"), "pw_fp": str(row.get("pw_fp") or ""),
                "imported": str(row.get("imported")) in ("1", "true", "True"),
                "attributes": {k: str(attrs.get(k)) for k in GATE_KEYS if k in (attrs or {})}}
        return out

    def swap(self, address, value, fingerprint, expect, regate=False):
        lines = self.sql(update_sql(address, value, fingerprint, expect, regate))
        if len(lines) != 2:
            raise ImportRefused("unexpected database answer")
        return int(lines[0]), int(lines[1])

    def flush(self):
        self._exec("dovecot-mailcow", "doveadm", "auth", "cache", "flush")

    def kick(self, address):
        """End open IMAP/POP3 sessions of one user; True if doveadm accepted the request."""
        return self._run("dovecot-mailcow", "doveadm", "kick", check_address(address)).returncode == 0


def check_inputs(plan, hashes):
    missing = sorted(set(plan) - set(hashes))
    if missing:
        raise ImportRefused(f"{len(missing)} planned mailbox(es) missing from the source database")
    for a in plan:
        check_hash(hashes[a])


def open_receipt(receipt_dir, stamp, scope):
    """Create a new 0600 receipt file; never overwrite one from an earlier run."""
    for n in range(100):
        path = receipt_dir / (f"{scope}-{stamp}.json" if n == 0 else f"{scope}-{stamp}-{n}.json")
        try:
            return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
    raise ImportRefused("too many receipts with the same timestamp")


def preflight(target, plan, hashes, mode="import"):
    """Return ({address: (status, fingerprint)}, {address: problem}); any problem refuses the run.

    import:   the gate state must still be the planned one; a mailbox already holding the source hash is
              reported as already imported.
    rollback: no gate precondition (the user may have changed the password and been released); a mailbox
              that already holds the source hash with the planned gate state is already rolled back."""
    check_inputs(plan, hashes)
    state = target.read(sorted(plan), hashes)
    problems, ready = {}, {}
    for a, expect in sorted(plan.items()):
        row = state.get(a)
        gate_ok = row is not None and all(row["attributes"].get(k) == v for k, v in expect.items())
        if row is None:
            problems[a] = "not_on_target"
        elif row["authsource"] != "mailcow":
            problems[a] = "not_mailcow_authsource"
        elif mode == "import" and row["imported"]:
            ready[a] = ("already_imported", None)
        elif mode == "rollback" and row["imported"] and gate_ok:
            ready[a] = ("already_rolled_back", None)
        elif mode == "import" and not gate_ok:
            problems[a] = "gate_state_differs_from_plan"
        elif not FINGERPRINT.fullmatch(row["pw_fp"]):
            problems[a] = "unreadable_password_state"
        else:
            ready[a] = ("ready", row["pw_fp"])
    return ready, problems


class Interrupted(BaseException):
    """SIGTERM during a run: unwinds like KeyboardInterrupt so the receipt and cache flush still happen."""


MARKER = ".in-progress"
STOP_RESULTS = ("changed_concurrently", "readback_mismatch", "error")


def run(target, plan, hashes, receipt_dir, execute=False, now=None, mode="import"):
    """Import (default) or roll back preserved hashes; see the module docstring.

    Interruption recovery: an execute run leaves a marker file until it ends. If a later run finds it
    (the earlier process was killed), it reports previous_run_interrupted and, when executing, flushes the
    auth cache first, because the killed run may have written without flushing. The database itself is
    the record of progress: compare-and-swap writes make a re-run resume safely (already_* results)."""
    if mode not in ("import", "rollback"):
        raise ImportRefused("unknown mode")
    check_inputs(plan, hashes)
    receipt_dir = Path(receipt_dir).absolute()
    if _inside_git_worktree(receipt_dir / "x"):
        raise PlanRefused("refusing to write receipts inside a Git worktree")
    receipt_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = open(receipt_dir / ".lock", "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise ImportRefused("another hash import or rollback is running")
    scope = "hash-import" if mode == "import" else "hash-rollback"
    done = "imported_verified" if mode == "import" else "rolled_back_verified"
    stamp = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    marker = receipt_dir / MARKER
    receipt = {"schema_version": 1, "scope": scope, "executed": execute, "started": stamp, "accounts": [],
               "refused": None, "stopped_early": False, "interrupted": False, "cache_flushed": False,
               "previous_run_interrupted": marker.exists(), "recovery_flush": False, "kicked": 0}
    counts, wrote = {}, []
    try:
        if execute:
            if receipt["previous_run_interrupted"]:
                target.flush()
                receipt["recovery_flush"] = True
            marker.write_text(json.dumps({"scope": scope, "started": stamp}))
            os.chmod(marker, 0o600)
        ready, problems = preflight(target, plan, hashes, mode)
        if problems:
            receipt["refused"] = "preflight"
            receipt["accounts"] = [{"object": a, "result": r} for a, r in sorted(problems.items())]
            counts = {r: sum(1 for x in problems.values() if x == r) for r in set(problems.values())}
            counts["not_attempted"] = len(ready)
        else:
            for a, (status, fp) in sorted(ready.items()):
                entry = {"object": a}
                if status != "ready":
                    entry["result"] = status
                elif not execute:
                    entry["result"] = "would_import" if mode == "import" else "would_roll_back"
                else:
                    try:
                        changed, matches = target.swap(a, hashes[a], fp, plan[a], regate=(mode == "rollback"))
                        if changed > 0:
                            wrote.append(a)
                        entry["result"] = (done if (changed, matches) == (1, 1)
                                           else "changed_concurrently" if changed == 0 else "readback_mismatch")
                    except (ImportRefused, OSError, ValueError) as exc:
                        entry["result"] = "error"
                        entry["error"] = str(exc) if isinstance(exc, ImportRefused) else type(exc).__name__
                receipt["accounts"].append(entry)
                counts[entry["result"]] = counts.get(entry["result"], 0) + 1
                if entry["result"] in STOP_RESULTS:
                    receipt["stopped_early"] = True
                    break
    except (KeyboardInterrupt, Interrupted):
        receipt["interrupted"] = True
        raise
    finally:
        try:
            if wrote:
                target.flush()  # also after an interruption: a cached success must not outlive a write
                receipt["cache_flushed"] = True
                if mode == "rollback":
                    receipt["kicked"] = sum(1 for a in wrote if target.kick(a))
            if execute and not receipt["interrupted"] and marker.exists():
                marker.unlink()
        finally:
            receipt["result_counts"] = counts
            fd = open_receipt(receipt_dir, stamp, scope)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(receipt, f, indent=2, sort_keys=True)
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()
    return {"schema_version": 1, "scope": scope, "executed": execute, "planned": len(plan),
            "refused": receipt["refused"], "result_counts": counts, "stopped_early": receipt["stopped_early"],
            "cache_flushed": receipt["cache_flushed"], "kicked": receipt["kicked"],
            "previous_run_interrupted": receipt["previous_run_interrupted"],
            "recovery_flush": receipt["recovery_flush"],
            "follow_up": None if receipt["cache_flushed"] or not counts.get(done) else FOLLOW_UP,
            "migration_ready": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--plan", required=True, type=Path, help="Private provisioning plan (0600)")
    parser.add_argument("--source-db", required=True, type=Path, help="Private MIAB users.sqlite snapshot (0600)")
    parser.add_argument("--mailcow-dir", required=True, type=Path, help="mailcow-dockerized directory of the LAB")
    parser.add_argument("--receipt-dir", required=True, type=Path, help="Private receipt directory")
    parser.add_argument("--execute", action="store_true", help="Write (default: preflight only)")
    parser.add_argument("--rollback", action="store_true",
                        help="Restore the source hash and re-apply the planned gate (force_pw_update, *_access)")
    args = parser.parse_args(argv)

    def on_term(signum, frame):
        raise Interrupted()
    signal.signal(signal.SIGTERM, on_term)
    try:
        check_lab_hostname(mailcow_hostname(args.mailcow_dir))
        plan = load_plan(args.plan)
        if not plan:
            raise ImportRefused("the plan has no proposed preserve_source_hash mailboxes")
        hashes = load_source_hashes(args.source_db, set(plan))
        result = run(ComposeTarget(args.mailcow_dir), plan, hashes, args.receipt_dir, args.execute,
                     mode="rollback" if args.rollback else "import")
    except (KeyboardInterrupt, Interrupted):
        print("Hash import interrupted: receipt written; re-run to resume (cache flushed if anything was written).",
              file=sys.stderr)
        return 130
    except (ImportRefused, PlanRefused, sqlite3.Error, json.JSONDecodeError, OSError) as exc:
        detail = str(exc) if isinstance(exc, (ImportRefused, PlanRefused)) else type(exc).__name__
        print(f"Hash import refused: {detail}.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["refused"] or result["stopped_early"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
