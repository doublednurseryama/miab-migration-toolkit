"""Guarded test restore of a MIAB Duplicity backup into private staging (operator-run).

Steps 2-3 of docs/BACKUP-MIGRATION.md: the key recovery test (restore the
tiny `mailinabox.version` file) and the restore of the mail subtree for a
chosen restore point into staging, from which a lab or target Dovecot
imports (never a file copy into mailcow's volume).

Guards:
- prints the plan only, unless --execute is given;
- restore point (-t) is required and explicit; paths are allowlisted;
- staging must be new or empty, is created 0700, and is refused inside a Git
  worktree or under target mail storage (Docker volumes, mailcow, vmail);
- the passphrase comes from a key file without group/other access (first
  line, at least 43 characters as MIAB requires), is passed to Duplicity in
  its environment only, and is never printed; the backup URL is never
  printed (its scheme only);
- a private, temporary GnuPG home and archive directory are used and removed;
- on failure, staging created by this tool is removed (no partial plaintext).

Output is aggregate counts only. Real backups are out of scope until the
owner approves each step.
"""
import argparse
import datetime
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

from plan import _inside_git_worktree

ALLOWED_PATHS = ("mailinabox.version", "mail", "mail/mailboxes", "mail/sieve", "mail/users.sqlite")
DENY_PREFIXES = ("/var/lib/docker", "/opt/mailcow-dockerized", "/var/vmail")
MIN_KEY_LENGTH = 43  # management/backup.py refuses shorter passphrases


class RestoreRefused(ValueError):
    pass


def read_key(path):
    st = os.stat(path)
    if st.st_mode & 0o077:
        raise RestoreRefused("key file must not be readable by group or others")
    with open(path, encoding="utf-8") as f:
        key = f.readline().strip()
    if len(key) < MIN_KEY_LENGTH:
        raise RestoreRefused("key file's first line is too short for a MIAB backup key")
    return key


def restore_time(point):
    """Chain-check restore point (YYYYMMDDTHHMMSSZ) -> epoch seconds, accepted by every Duplicity version."""
    t = datetime.datetime.strptime(point, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
    return str(int(t.timestamp()))


def check_staging(staging, deny=DENY_PREFIXES):
    staging = Path(staging).absolute()
    resolved = staging.resolve()
    for prefix in deny:
        if resolved == Path(prefix) or Path(prefix) in resolved.parents:
            raise RestoreRefused("staging is inside target mail storage")
    if "vmail" in resolved.parts:
        raise RestoreRefused("staging is inside target mail storage")
    if _inside_git_worktree(staging):
        raise RestoreRefused("staging is inside a Git worktree")
    if staging.exists() and (not staging.is_dir() or any(staging.iterdir())):
        raise RestoreRefused("staging exists and is not an empty directory")
    if not staging.parent.is_dir():
        raise RestoreRefused("staging parent directory does not exist")
    return staging


def build_command(duplicity, url, point, path):
    if path not in ALLOWED_PATHS:
        raise RestoreRefused("path not allowlisted")
    return [*duplicity, "restore", "--verbosity", "warning", "-t", restore_time(point), "-r", path, url]


def summarize(staging, path):
    files = bytes_ = accounts = 0
    for dirpath, dirnames, filenames in os.walk(staging):
        if "cur" in dirnames and "new" in dirnames:
            accounts += 1
        for name in filenames:
            p = os.path.join(dirpath, name)
            if os.path.isfile(p) and not os.path.islink(p):
                files += 1
                bytes_ += os.path.getsize(p)
    out = {"files": files, "bytes": bytes_, "maildir_folders": accounts}
    if path == "mailinabox.version":
        text = Path(staging).read_text(encoding="utf-8", errors="replace").strip() if Path(staging).is_file() \
            else ""
        out["key_test"] = "pass" if text.isdigit() else "unexpected_content"
    return out


def restore(url, key_file, point, path, staging, duplicity=("duplicity",), execute=False, pass_env=(),
            deny=DENY_PREFIXES, timeout=None):
    key = read_key(key_file)
    staging = check_staging(staging, deny)
    cmd = build_command(list(duplicity), url, point, path)
    scheme = url.split(":", 1)[0] if ":" in url else "unknown"
    shown = ["<duplicity>", *cmd[len(duplicity):-1], f"<{scheme} backup target>", "<staging>"]
    result = {"schema_version": 1, "scope": "duplicity-test-restore", "path": path, "restore_point": point,
              "command": shown, "executed": False, "migration_ready": False}
    if not execute:
        return result
    created = not staging.exists()
    # Duplicity will not restore into an existing path: restore into a new child of staging.
    target = staging / Path(path).name
    staging.mkdir(mode=0o700, exist_ok=True)
    os.chmod(staging, 0o700)
    work = Path(tempfile.mkdtemp(prefix="miabmig-restore-"))
    try:
        (work / "gnupg").mkdir(mode=0o700)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "PASSPHRASE": key,
               "GNUPGHOME": str(work / "gnupg"), "HOME": str(work)}
        for name in pass_env:  # e.g. backend credentials; values never printed
            if name in os.environ:
                env[name] = os.environ[name]
        run = subprocess.run([*cmd[:-1], "--archive-dir", str(work / "archive"), cmd[-1], str(target)],
                             env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE, timeout=timeout)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    result["executed"] = True
    result["duplicity_exit"] = run.returncode
    if run.returncode != 0:
        if created:
            shutil.rmtree(staging, ignore_errors=True)
        else:
            for child in staging.iterdir():
                shutil.rmtree(child) if child.is_dir() and not child.is_symlink() else child.unlink()
        result["result"] = "failed"
        result["staging_removed"] = True
        result["hint"] = "wrong key, incomplete chain or unreachable target (details withheld: may name paths)"
        return result
    for dirpath, dirnames, filenames in os.walk(staging):
        os.chmod(dirpath, 0o700)
        for name in filenames:
            p = os.path.join(dirpath, name)
            if not os.path.islink(p):
                os.chmod(p, stat.S_IMODE(os.stat(p).st_mode) & 0o700)
    result["result"] = "ok"
    result["restored"] = summarize(target, path)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target-url", required=True, help="Duplicity backup URL (never printed)")
    parser.add_argument("--key-file", required=True, type=Path, help="Private copy of backup/secret_key.txt (0600)")
    parser.add_argument("--restore-point", required=True, help="YYYYMMDDTHHMMSSZ from `miabmig backup-chain`")
    parser.add_argument("--path", default="mail/mailboxes", choices=ALLOWED_PATHS)
    parser.add_argument("--key-test", action="store_true", help="Restore only mailinabox.version (key recovery test)")
    parser.add_argument("--staging", required=True, type=Path, help="New or empty private directory")
    parser.add_argument("--duplicity", default="duplicity", help="Duplicity command (split like a shell would)")
    parser.add_argument("--pass-env", action="append", default=[], help="Environment variable to pass (backend)")
    parser.add_argument("--execute", action="store_true", help="Run the restore (default: print the plan)")
    args = parser.parse_args(argv)
    try:
        result = restore(args.target_url, args.key_file, args.restore_point,
                         "mailinabox.version" if args.key_test else args.path, args.staging,
                         shlex.split(args.duplicity), args.execute, args.pass_env)
    except RestoreRefused as exc:
        print(f"Restore refused: {exc}.", file=sys.stderr)
        return 3
    except ValueError:
        print("Restore refused: invalid restore point.", file=sys.stderr)
        return 3
    except (OSError, subprocess.SubprocessError):
        print("Restore failed: unreadable key file, staging or Duplicity command.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("result", "ok") == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
