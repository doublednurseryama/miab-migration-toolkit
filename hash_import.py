"""Guarded import of preserved MIAB password hashes into mailcow (LAB ONLY, operator-run).

This command writes directly to `mailbox.password` and checks for
concurrent changes. It acts on mailboxes a reviewed private plan marks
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
as already imported after the gate is verified. SQL goes on stdin to the
pinned synthetic MySQL container, which reads its own database credentials.
An exclusive lock prevents concurrent runs; a private 0600 receipt records
results per mailbox (no hashes, no fingerprints).

--rollback restores the source hash and, in the same compare-and-swap
statement, sets force_pw_update and the gated *_access flags back to the
planned values, provided the observed gate has not changed. Afterwards the auth cache is flushed and
open IMAP/POP3 sessions of each rolled-back user are ended (doveadm kick).
Run `gate-status --changed-after <rollback time>` before releasing again.

Recovery records each write intent before sending SQL and retains uncertainty
until guarded read-back, cache flush and required session kicks are resolved.
Retry with the original mode, plan, source and bound containers.

Lab verification: docs/MAILCOW-LAB.md. The disposable harness provisions the
required local Docker engine, Compose project and container binding.
"""
import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import stat
import subprocess
import sys
from uuid import uuid4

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
        expect = {k: str(params[k]) for k in GATE_KEYS if k in params}
        address = check_address(action.get("object"))
        if address in out:
            raise ImportRefused("duplicate planned mailbox")
        out[address] = expect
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
                    f"'pw_fp',SHA2(password,256),'imported',BINARY password=BINARY {q(hashes[a])},"
                    f"'attributes',attributes) FROM mailbox WHERE username={q(a)};")
    return "\n".join(rows) + "\n"


def update_sql(address, value, fingerprint, expect, regate=False, observed=None):
    """Compare-and-swap write. Import: only while the gate state is still the planned one.
    Rollback (regate): restore the source hash and set the planned gate values in the same statement."""
    if not FINGERPRINT.fullmatch(fingerprint):
        raise ImportRefused("unexpected fingerprint")
    gate = {k: v for k, v in sorted(expect.items()) if k in GATE_KEYS and v in ("0", "1")}
    setter = f"password={q(value)}"
    if regate and gate:
        setter += ", attributes=JSON_SET(attributes" + "".join(f",'$.{k}',{q(v)}" for k, v in gate.items()) + ")"
    guard = gate_conditions(gate)
    if regate:
        if observed is None or any(v not in ("0", "1") for v in observed.values()):
            raise ImportRefused("rollback requires observed gate state")
        guard = "".join(
            f" AND JSON_UNQUOTE(JSON_EXTRACT(attributes,'$.{key}')) <=> "
            + (q(observed[key]) if key in observed else "NULL")
            for key in GATE_KEYS
        )
    return (f"UPDATE mailbox SET {setter} WHERE username={q(address)} AND authsource='mailcow'"
            f" AND SHA2(password,256)={q(fingerprint)}{guard};\n"
            f"SELECT ROW_COUNT();\n"
            f"SELECT COUNT(*) FROM mailbox WHERE username={q(address)} AND authsource='mailcow'"
            f" AND BINARY password=BINARY {q(value)}"
            f"{gate_conditions(gate)};\n")


LAB_BINDING = ".miab-synthetic-lab.json"
LAB_OVERRIDE = "miab-synthetic.compose.json"
LAB_SERVICES = ("mysql-mailcow", "dovecot-mailcow")
LAB_FILES = ("docker-compose.yml", LAB_OVERRIDE, "mailcow.conf")
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
LAB_LABEL = "org.miab-migration-toolkit.synthetic-lab"


def lab_file_digests(directory):
    return {name: hashlib.sha256((directory / name).read_bytes()).hexdigest() for name in LAB_FILES}


def lab_compose(directory, project):
    return DOCKER + ("compose", "--project-directory", str(directory), "--env-file", str(directory / "mailcow.conf"),
                     "-p", project, "-f", "docker-compose.yml", "-f", LAB_OVERRIDE)


def check_docker_environment():
    if any(key.startswith(("DOCKER_", "COMPOSE_")) for key in os.environ):
        raise ImportRefused("Docker context and Compose environment overrides are forbidden")


class ComposeTarget:
    """Resolve a harness-created synthetic project to its exact local container IDs."""

    MYSQL = ("sh", "-c", 'MYSQL_PWD="$MYSQL_PASSWORD" exec mysql --protocol=SOCKET --batch --raw --skip-column-names '
                         '-u "$MYSQL_USER" "$MYSQL_DATABASE"')

    def __init__(self, mailcow_dir, runner=subprocess.run):
        self.dir, self.runner = Path(mailcow_dir).resolve(), runner
        self.containers = None
        self.identity = None

    def _probe(self, args):
        result = self.runner(args, text=True, capture_output=True, cwd=self.dir, timeout=60)
        if result.returncode != 0:
            raise ImportRefused("synthetic Docker identity probe failed")
        return result.stdout

    def recovery_identity(self):
        check_docker_environment()
        if self.identity is not None:
            return self.identity
        binding_file = self.dir / LAB_BINDING
        try:
            info = binding_file.lstat()
        except FileNotFoundError:
            raise ImportRefused("missing synthetic lab binding") from None
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ImportRefused("unsafe synthetic lab binding")
        binding = json.loads(binding_file.read_text())
        project = binding.get("project", "")
        if (not re.fullmatch(r"miablab-[0-9a-f]{32}", project)
                or binding.get("files") != lab_file_digests(self.dir)
                or not (self.dir / ".env").is_symlink()
                or (self.dir / ".env").resolve() != self.dir / "mailcow.conf"):
            raise ImportRefused("synthetic Compose configuration does not match its binding")
        check_lab_hostname(mailcow_hostname(self.dir))
        compose = lab_compose(self.dir, project)
        config = json.loads(self._probe(compose + ("config", "--format", "json")))
        if (config.get("name") != project or digest(config) != binding.get("config")
                or any(v.get("external") for v in config.get("volumes", {}).values())):
            raise ImportRefused("resolved Compose configuration does not match the provisioned synthetic lab")
        engine = self._probe(DOCKER + ("info", "--format", "{{.ID}}")).strip()
        if not engine or engine != binding.get("engine"):
            raise ImportRefused("Docker engine does not match the provisioned synthetic lab")
        containers = {}
        for service in LAB_SERVICES:
            service_config = config.get("services", {}).get(service, {})
            if service_config.get("labels", {}).get(LAB_LABEL) != project:
                raise ImportRefused("synthetic service label is missing from resolved Compose configuration")
            container = self._probe(compose + ("ps", "--no-trunc", "-q", service)).strip()
            if not re.fullmatch(r"[0-9a-f]{64}", container):
                raise ImportRefused("expected one full synthetic container ID")
            if container != binding.get("containers", {}).get(service):
                raise ImportRefused("container ID does not match the provisioned synthetic lab")
            record, = json.loads(self._probe(DOCKER + ("inspect", "--type", "container", container)))
            labels = record.get("Config", {}).get("Labels") or {}
            expected = {LAB_LABEL: project, "com.docker.compose.project": project,
                        "com.docker.compose.service": service, "com.docker.compose.project.working_dir": str(self.dir),
                        "com.docker.compose.project.config_files": ",".join(
                            str(self.dir / name) for name in LAB_FILES[:2])}
            if (record.get("Id") != container or not record.get("State", {}).get("Running")
                    or any(labels.get(k) != v for k, v in expected.items())):
                raise ImportRefused("running container does not match the synthetic Compose binding")
            for mount in record.get("Mounts", []):
                if mount["Type"] == "volume" and not mount.get("Name", "").startswith(project + "_"):
                    raise ImportRefused("synthetic container uses an unbound volume")
                if (mount["Type"] == "bind" and mount.get("RW")
                        and not Path(mount["Source"]).resolve().is_relative_to(self.dir)):
                    raise ImportRefused("synthetic container uses an external writable bind")
            containers[service] = container
        self.containers = containers
        self.identity = [engine, project, containers]
        return self.identity

    def _run(self, service, *cmd, stdin=None):
        self.recovery_identity()
        return self.runner(DOCKER + ("exec", "-i", self.containers[service]) + tuple(cmd), input=stdin, text=True,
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

    def swap(self, address, value, fingerprint, expect, regate=False, observed=None):
        lines = self.sql(update_sql(address, value, fingerprint, expect, regate, observed))
        if len(lines) != 2:
            raise ImportRefused("unexpected database answer")
        return int(lines[0]), int(lines[1])

    def flush(self):
        self._exec("dovecot-mailcow", "doveadm", "auth", "cache", "flush")

    def kick(self, address):
        """End open IMAP/POP3 sessions or confirm that no matching sessions exist."""
        address = check_address(address)
        result = self._run("dovecot-mailcow", "doveadm", "kick", address)
        if result.stderr.strip():
            return False
        # Dovecot 2.3 uses DOVEADM_EX_NOTFOUND (EX_NOHOST) for an empty kick result.
        if result.returncode == os.EX_NOHOST:
            return result.stdout.strip() == "no users kicked"
        lines = result.stdout.strip().splitlines()
        return (result.returncode == 0 and bool(lines)
                and lines[0] == "kicked connections from the following users:"
                and address in " ".join(lines[1:]).split())


def check_inputs(plan, hashes):
    missing = sorted(set(plan) - set(hashes))
    if missing:
        raise ImportRefused(f"{len(missing)} planned mailbox(es) missing from the source database")
    for a in plan:
        if check_address(a) != a:
            raise ImportRefused("plan mailbox must be canonical")
        gate = plan[a]
        if (gate.get("force_pw_update") not in ("0", "1")
                or any(k not in GATE_KEYS or v not in ("0", "1") for k, v in gate.items())
                or (gate["force_pw_update"] == "1" and any(gate.get(k) != "0" for k in GATED_PROTOCOLS))):
            raise ImportRefused("missing or unsafe planned credential gate")
        check_hash(hashes[a])


def open_receipt(directory, stamp, scope):
    """Create a new 0600 receipt file; never overwrite one from an earlier run."""
    for n in range(100):
        name = f"{scope}-{stamp}.json" if n == 0 else f"{scope}-{stamp}-{n}.json"
        try:
            return os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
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
        elif mode == "import" and not gate_ok:
            problems[a] = "gate_state_differs_from_plan"
        elif mode == "import" and row["imported"]:
            ready[a] = ("already_imported", None)
        elif mode == "rollback" and row["imported"] and gate_ok:
            ready[a] = ("already_rolled_back", None)
        elif mode == "rollback" and any(v not in ("0", "1") for v in row["attributes"].values()):
            problems[a] = "unreadable_gate_state"
        elif not FINGERPRINT.fullmatch(row["pw_fp"]):
            problems[a] = "unreadable_password_state"
        else:
            ready[a] = ("ready", row)
    return ready, problems


class Interrupted(BaseException):
    """SIGTERM during a run: unwinds like KeyboardInterrupt so the receipt and cache flush still happen."""


MARKER = ".in-progress"
STOP_RESULTS = ("changed_concurrently", "readback_mismatch", "error")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def row_digest(row):
    return digest({k: row[k] for k in ("authsource", "pw_fp", "attributes")}) if row else None


def private_fd(directory, name, flags):
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        os.close(fd)
        raise ImportRefused("unsafe recovery or lock file")
    return fd


@contextlib.contextmanager
def private_directory(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:]:
            info = os.fstat(directory)
            if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
                raise ImportRefused("receipt path crosses a writable non-sticky directory")
            try:
                child = os.open(part, flags, dir_fd=directory)
            except FileNotFoundError:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=directory)
                except FileExistsError:
                    pass
                os.fsync(directory)
                child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ImportRefused("receipt directory must be owner-only (0700)")
        yield directory
    finally:
        os.close(directory)


def save_marker(directory, journal):
    name = f".recovery-{uuid4().hex}"
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(journal, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, MARKER, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(name, dir_fd=directory)
        except FileNotFoundError:
            pass


def load_marker(directory, binding, plan):
    try:
        fd = private_fd(directory, MARKER, os.O_RDONLY)
    except FileNotFoundError:
        return {"binding": binding, "operations": {}}, False
    with os.fdopen(fd, encoding="utf-8") as f:
        journal = json.load(f)
    if (not isinstance(journal, dict) or journal.get("binding") != binding
            or not isinstance(journal.get("operations"), dict)):
        raise ImportRefused("recovery marker is legacy, invalid, or belongs to a different operation")
    for address, op in journal["operations"].items():
        if (address not in plan or not isinstance(op, dict)
                or any(not FINGERPRINT.fullmatch(str(op.get(k))) for k in ("before", "after"))
                or op.get("outcome") not in ("pending", "verified", "no_write")):
            raise ImportRefused("invalid recovery operation")
    return journal, True


def swap(target, address, value, row, gate, mode):
    return target.swap(address, value, row["pw_fp"], gate, regate=(mode == "rollback"),
                       observed=row["attributes"])


def recover_operations(target, plan, hashes, mode, operations, done):
    replayed = {}
    affected = [a for a, op in operations.items() if op["outcome"] != "no_write"]
    if not affected:
        return replayed
    rows = target.read(affected, hashes)
    for address in affected:
        operation = operations[address]
        row = rows.get(address)
        current = row_digest(row)
        if current == operation["after"]:
            operation["outcome"] = "verified"
        elif operation["outcome"] == "verified":
            raise ImportRefused("confirmed write drifted before recovery")
        elif current == operation["before"]:
            # Retry only the original CAS. A late original write and this retry
            # have the same postcondition and cannot overwrite a changed state.
            if swap(target, address, hashes[address], row, plan[address], mode) == (1, 1):
                operation["outcome"] = "verified"
                replayed[address] = done
    return replayed


def finish_operations(target, mode, operations, receipt):
    affected = [a for a, op in operations.items() if op["outcome"] != "no_write"]
    if not affected:
        return True
    try:
        target.flush()
    except (ImportRefused, OSError, ValueError, subprocess.SubprocessError):
        receipt["cache_flushed"] = False
        return False
    receipt["cache_flushed"] = True
    if mode != "rollback":
        return True
    complete = True
    for address in affected:
        op = operations[address]
        if op.get("revocation") == "verified" and op["outcome"] == "verified":
            continue
        try:
            accepted = target.kick(address)
        except (ImportRefused, OSError, ValueError, subprocess.SubprocessError):
            accepted = False
        receipt["revocations"][address] = "verified" if accepted else "pending"
        if accepted:
            receipt["kicked"] += 1
            # A still-uncertain write may finish after this kick. Repeat on recovery.
            if op["outcome"] == "verified":
                op["revocation"] = "verified"
        complete = complete and accepted
    return complete


def run(target, plan, hashes, receipt_dir, execute=False, now=None, mode="import"):
    """Run a hash import or rollback with durable intent and guarded recovery."""
    if mode not in ("import", "rollback"):
        raise ImportRefused("unknown mode")
    check_inputs(plan, hashes)
    receipt_dir = Path(receipt_dir).absolute()
    if receipt_dir.resolve() != receipt_dir:
        raise ImportRefused("receipt path may not contain symbolic links")
    if _inside_git_worktree(receipt_dir / "x"):
        raise PlanRefused("refusing to write receipts inside a Git worktree")
    with private_directory(receipt_dir) as directory:
        lock = private_fd(directory, ".lock", os.O_WRONLY | os.O_CREAT)
        try:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ImportRefused("another hash import or rollback is running") from None
            return _run_locked(target, plan, hashes, directory, execute, now, mode)
        finally:
            os.close(lock)


def _run_locked(target, plan, hashes, directory, execute, now, mode):
    scope = "hash-import" if mode == "import" else "hash-rollback"
    done = "imported_verified" if mode == "import" else "rolled_back_verified"
    stamp = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    identity = target.recovery_identity() if hasattr(target, "recovery_identity") else "synthetic"
    binding = digest([identity, mode, plan, {a: digest(hashes[a]) for a in plan}])
    journal, previous = load_marker(directory, binding, plan)
    operations = journal["operations"]
    counts = {}
    receipt = {"schema_version": 1, "scope": scope, "executed": execute, "started": stamp, "accounts": [],
               "refused": None, "stopped_early": False, "interrupted": False, "cache_flushed": False,
               "previous_run_interrupted": previous, "recovery_flush": False, "kicked": 0, "revocations": {}}
    recovery_complete = not previous
    cleanup_complete = True
    replayed = {}
    recovered = set()
    try:
        if execute and previous:
            try:
                replayed = recover_operations(target, plan, hashes, mode, operations, done)
            except (ImportRefused, OSError, ValueError, subprocess.SubprocessError):
                receipt["refused"] = "unresolved_recovery"
            save_marker(directory, journal)
            recovery_complete = finish_operations(target, mode, operations, receipt)
            receipt["recovery_flush"] = receipt["cache_flushed"]
            recovery_complete = (receipt["refused"] is None and recovery_complete
                                 and all(op["outcome"] != "pending" for op in operations.values()))
            if recovery_complete:
                recovered = {a for a, op in operations.items() if op["outcome"] == "verified"}
                operations.clear()
                save_marker(directory, journal)
            else:
                receipt["refused"] = "unresolved_recovery"
        elif previous:
            receipt["refused"] = "recovery_required"
        if receipt["refused"] is None:
            ready, problems = preflight(target, plan, hashes, mode)
            if problems:
                receipt["refused"] = "preflight"
                receipt["accounts"] = [{"object": a, "result": r} for a, r in sorted(problems.items())]
                counts = {r: sum(1 for x in problems.values() if x == r) for r in set(problems.values())}
                counts["not_attempted"] = len(ready)
            else:
                for address, (status, row) in sorted(ready.items()):
                    result = replayed.get(address, status)
                    if status == "ready" and not execute:
                        result = "would_import" if mode == "import" else "would_roll_back"
                    elif status == "ready" and address in recovered:
                        result = "changed_concurrently"
                    elif status == "ready":
                        after = {"authsource": "mailcow",
                                 "pw_fp": hashlib.sha256(hashes[address].encode()).hexdigest(),
                                 "attributes": dict(row["attributes"])}
                        if mode == "rollback":
                            after["attributes"].update(plan[address])
                        op = {"before": row_digest(row), "after": row_digest(after), "outcome": "pending"}
                        operations[address] = op
                        save_marker(directory, journal)
                        try:
                            changed, matches = swap(target, address, hashes[address], row, plan[address], mode)
                            if (changed, matches) == (1, 1):
                                op["outcome"], result = "verified", done
                            elif changed == 0:
                                op["outcome"], result = "no_write", "changed_concurrently"
                            else:
                                result = "readback_mismatch"
                            save_marker(directory, journal)
                        except (ImportRefused, OSError, ValueError, subprocess.SubprocessError):
                            result = "error"
                    receipt["accounts"].append({"object": address, "result": result})
                    counts[result] = counts.get(result, 0) + 1
                    if result in STOP_RESULTS:
                        receipt["stopped_early"] = True
                        break
    except (KeyboardInterrupt, Interrupted):
        receipt["interrupted"] = True
        raise
    finally:
        if execute and operations:
            try:
                if recovery_complete:
                    cleanup_complete = finish_operations(target, mode, operations, receipt)
                    if not cleanup_complete:
                        receipt["stopped_early"] = True
            finally:
                save_marker(directory, journal)
        receipt["result_counts"] = counts
        fd = open_receipt(directory, stamp, scope)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        if (execute and recovery_complete and cleanup_complete and not receipt["interrupted"]
                and all(op["outcome"] != "pending" for op in operations.values())):
            try:
                os.unlink(MARKER, dir_fd=directory)
            except FileNotFoundError:
                pass
            os.fsync(directory)
    return {**{k: receipt[k] for k in ("scope", "executed", "refused", "stopped_early", "result_counts",
                                       "cache_flushed", "kicked", "previous_run_interrupted", "recovery_flush")},
            "schema_version": 1, "planned": len(plan),
            "follow_up": FOLLOW_UP if receipt["stopped_early"] or receipt["refused"] == "unresolved_recovery" else None,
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
        print("Hash import interrupted. Check the private receipt and recovery marker before retrying.",
              file=sys.stderr)
        return 130
    except (ImportRefused, PlanRefused, sqlite3.Error, ValueError, OSError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, (ImportRefused, PlanRefused)) else type(exc).__name__
        print(f"Hash import refused: {detail}.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["refused"] or result["stopped_early"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
