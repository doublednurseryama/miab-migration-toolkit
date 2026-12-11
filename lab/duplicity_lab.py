"""Synthetic MIAB-style Duplicity backups for integration tests (no real data).

`backup()` uses the same arguments as mail-in-a-box management/backup.py
@ b71c2e1 (full/incr, --volsize 250, AES256 symmetric GnuPG, passphrase in
the PASSPHRASE environment variable, backup/ excluded), against a synthetic
STORAGE_ROOT and a local file:// target. The Duplicity command comes from
MIAB_LAB_DUPLICITY_CMD (split like a shell would), default `duplicity`.
"""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile


def command():
    return shlex.split(os.environ.get("MIAB_LAB_DUPLICITY_CMD", "duplicity"))


def available():
    cmd = command()
    if not cmd or not shutil.which(cmd[0]) or not shutil.which("gpg"):
        return False
    try:
        r = subprocess.run([*cmd, "--version"], capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def version():
    r = subprocess.run([*command(), "--version"], capture_output=True, text=True, timeout=300)
    return r.stdout.split()[1] if r.returncode == 0 and len(r.stdout.split()) > 1 else None


def backup(storage_root, target_dir, passphrase, full, cache_dir):
    storage_root = Path(storage_root)
    gnupg = Path(tempfile.mkdtemp(prefix="lab-gnupg-"))
    os.chmod(gnupg, 0o700)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PASSPHRASE": passphrase,
           "GNUPGHOME": str(gnupg), "HOME": str(gnupg), "LC_ALL": "C"}
    try:
        return subprocess.run([
            *command(), "full" if full else "incr",
            "--verbosity", "warning", "--no-print-statistics",
            "--archive-dir", str(cache_dir),
            "--exclude", str(storage_root / "backup"),
            "--exclude", str(storage_root / "owncloud-backup"),
            "--volsize", "250",
            "--gpg-options", "'--cipher-algo=AES256'",
            "--allow-source-mismatch",
            str(storage_root), f"file://{Path(target_dir).absolute()}",
        ], env=env, capture_output=True, text=True, timeout=600)
    finally:
        shutil.rmtree(gnupg, ignore_errors=True)
