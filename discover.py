"""Read-only environment and version discovery for a MIAB source or mailcow target host.

Run on the host (as root, read-only) or against a mounted copy with --root.
It reads a few fixed files and runs a few fixed, allowlisted version
commands (no shell, short timeout). Output is labels, versions and counts:

- never the host name, IP addresses, domains, account names or paths
  (`/etc/mailinabox.conf` holds PRIMARY_HOSTNAME and PUBLIC_IP; only
  STORAGE_ROOT is read from it, and only used internally);
- never the backup target URL or credentials (only its type, e.g. `s3`);
- never the content of `backup/secret_key.txt` (only presence and mode).

Facts used, from mail-in-a-box @ b71c2e1: setup/start.sh writes
/etc/mailinabox.conf and $STORAGE_ROOT/mailinabox.version (migration id);
management/status_checks.py takes the version from
`git describe --always --abbrev=0` in the install directory;
management/backup.py reads backup/custom.yaml (`target`, `min_age_in_days`;
"local" means backup/encrypted) and the passphrase from backup/secret_key.txt.

`assess()` turns a discovery into counts-only checks with the compat
statuses. Lab evidence so far covers Dovecot 2.3 only.
"""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

import duplicity_chain

SAFE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+~:_-]{0,47}$")
COMMANDS = {
    "dovecot": ["dovecot", "--version"],
    "doveadm_pw_schemes": ["doveadm", "pw", "-l"],
    "postfix": ["postconf", "-h", "mail_version"],
    "duplicity": ["duplicity", "--version"],
    "docker": ["docker", "version", "--format", "{{.Server.Version}}"],
    "docker_compose": ["docker", "compose", "version", "--short"],
}
ROLE_COMMANDS = {"source": ("dovecot", "doveadm_pw_schemes", "postfix", "duplicity"),
                 "target": ("docker", "docker_compose")}
BACKUP_TYPES = ("off", "local", "file", "rsync", "s3", "b2")
LAB_TESTED_DOVECOT = ("2.3",)


def _safe(text):
    """A version token (first numeric token of the first few, else the first) or a label."""
    if text is None:
        return None
    tokens = text.split()
    numeric = [t for t in tokens[:3] if t[:1].isdigit()]
    token = numeric[0] if numeric else (tokens[0] if tokens else "")
    return token if SAFE.match(token) else "unrecognized"


def run_command(argv, timeout=10):
    """Run one allowlisted command; return stdout text or None."""
    if argv not in COMMANDS.values():
        raise ValueError("command not allowlisted")
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def _read(path, limit=65536):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return None


def _kv(text):
    out = {}
    for line in (text or "").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def _inside(root, path):
    """Map an absolute host path into the inspected root."""
    return Path(root) / str(path).lstrip("/")


def _os_release(root):
    kv = _kv(_read(_inside(root, "/etc/os-release")))
    return {"id": _safe(kv.get("ID")), "version_id": _safe(kv.get("VERSION_ID"))}


def _git_tag(root, repo, runner_git):
    git_dir = _inside(root, repo) / ".git"
    if not git_dir.is_dir():
        return None
    return _safe(runner_git(git_dir))


def _default_git(git_dir):
    try:
        r = subprocess.run(["git", "describe", "--always", "--abbrev=0"], capture_output=True, text=True,
                           timeout=10, stdin=subprocess.DEVNULL,
                           env={"PATH": "/usr/bin:/bin", "GIT_DIR": str(git_dir), "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def _backup(storage):
    backup_root = storage / "backup"
    custom = _read(backup_root / "custom.yaml") or ""
    target = re.search(r"^target:\s*['\"]?([^'\"\s]+)", custom, re.M)
    min_age = re.search(r"^min_age_in_days:\s*(\d+)\s*$", custom, re.M)
    raw = target.group(1) if target else ("local" if (backup_root / "secret_key.txt").exists() else None)
    if raw is None:
        kind = None
    else:
        scheme = raw.split(":", 1)[0].lower()
        kind = scheme if scheme in BACKUP_TYPES else "other"
    info = {"target_type": kind, "min_age_in_days": int(min_age.group(1)) if min_age else None}
    key = backup_root / "secret_key.txt"
    try:
        st = key.stat()  # never opened
        info["secret_key"] = {"present": True, "mode": oct(stat.S_IMODE(st.st_mode)),
                              "group_or_other_access": bool(st.st_mode & 0o077), "owner_is_root": st.st_uid == 0}
    except OSError:
        info["secret_key"] = {"present": False}
    local = backup_root / "encrypted"
    if kind == "local" and local.is_dir():
        chain = duplicity_chain.analyze([p.name for p in local.iterdir()])
        info["local_chain"] = {k: chain[k] for k in ("full_sets", "incremental_sets", "chains", "problems",
                                                     "encrypted_names_only", "latest_restore_point")}
    return info


def discover(role="source", root="/", miab_dir="/root/mailinabox", mailcow_dir="/opt/mailcow-dockerized",
             runner=run_command, git=_default_git, commands=True):
    if role not in ROLE_COMMANDS:
        raise ValueError("role must be source or target")
    root = Path(root)
    result = {"schema_version": 1, "scope": f"{role}-environment", "role": role, "os": _os_release(root)}
    tools = {}
    for name in ROLE_COMMANDS[role]:
        out = runner(COMMANDS[name]) if commands else None
        if name == "doveadm_pw_schemes":
            tokens = sorted({t for t in (out or "").split() if SAFE.match(t)})
            tools[name] = tokens or None
        else:
            tools[name] = _safe(out) if out is not None else None
    result["tools"] = tools
    if role == "source":
        conf = _kv(_read(_inside(root, "/etc/mailinabox.conf")))
        storage_path = conf.get("STORAGE_ROOT")
        result["miab"] = {
            "conf_present": bool(conf),
            "storage_root_is_default": None if not storage_path else storage_path == "/home/user-data",
            "version": _git_tag(root, miab_dir, git),
        }
        if storage_path:
            storage = _inside(root, storage_path)
            mid = (_read(storage / "mailinabox.version") or "").strip()
            result["miab"]["migration_id"] = int(mid) if mid.isdigit() else None
            result["miab"]["users_sqlite_present"] = (storage / "mail" / "users.sqlite").is_file()
            result["miab"]["nextcloud_db_present"] = (storage / "owncloud" / "owncloud.db").is_file()
            result["backup"] = _backup(storage)
    else:
        result["mailcow"] = {"present": _inside(root, mailcow_dir).is_dir(),
                             "version": _git_tag(root, mailcow_dir, git)}
    result["migration_ready"] = False
    return result


def _major_minor(version):
    m = re.match(r"^(\d+)\.(\d+)", version or "")
    return f"{m.group(1)}.{m.group(2)}" if m else None


def assess(disc):
    """Counts-only checks (compat statuses) from one discovery."""
    checks = []

    def check(name, status, **extra):
        checks.append({"check": name, "status": status, **extra})

    tools = disc.get("tools") or {}
    if disc.get("role") == "source":
        mm = _major_minor(tools.get("dovecot"))
        check("source_dovecot_version", "unknown" if mm is None else "ok" if mm in LAB_TESTED_DOVECOT
              else "action_required", major_minor=mm, lab_tested=list(LAB_TESTED_DOVECOT))
        schemes = tools.get("doveadm_pw_schemes")
        check("source_sha512_crypt", "unknown" if schemes is None else "info" if "SHA512-CRYPT" in schemes
              else "decision_required", detail="Dovecot can produce/verify the MIAB default scheme"
              if schemes and "SHA512-CRYPT" in schemes else None)
        miab = disc.get("miab") or {}
        check("miab_version", "info" if miab.get("version") else "unknown", version=miab.get("version"),
              migration_id=miab.get("migration_id"))
        backup = disc.get("backup")
        if backup is None:
            check("backup_configuration", "unknown")
        else:
            kind, key = backup.get("target_type"), backup.get("secret_key") or {}
            check("backup_configuration", "decision_required" if kind in (None, "off") else "info",
                  target_type=kind, duplicity=tools.get("duplicity"))
            if not key.get("present"):
                status = "decision_required"  # backup-restore/hybrid impossible without the key
            elif key.get("group_or_other_access") or not key.get("owner_is_root"):
                status = "action_required"
            else:
                status = "ok"
            check("backup_key_file", status, present=bool(key.get("present")), mode=key.get("mode"),
                  note="presence and mode only; recover and test the key before relying on backups")
            chain = backup.get("local_chain")
            if chain is not None:
                check("backup_local_chain", "ok" if chain["latest_restore_point"] and not chain["problems"]
                      else "action_required", full_sets=chain["full_sets"],
                      incremental_sets=chain["incremental_sets"], problems=chain["problems"])
    else:
        mailcow = disc.get("mailcow") or {}
        check("mailcow_install", "info" if mailcow.get("present") else "unknown", version=mailcow.get("version"))
        check("docker", "info" if tools.get("docker") else "unknown", version=tools.get("docker"),
              compose=tools.get("docker_compose"))
    totals = {}
    for c in checks:
        totals[c["status"]] = totals.get(c["status"], 0) + 1
    return {"schema_version": 1, "scope": "environment-assessment", "role": disc.get("role"),
            "checks": checks, "status_totals": totals, "migration_ready": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--role", choices=("source", "target"), default="source")
    parser.add_argument("--root", type=Path, default=Path("/"), help="Inspect a mounted copy instead of /")
    parser.add_argument("--miab-dir", default="/root/mailinabox", help="MIAB install directory (host path)")
    parser.add_argument("--mailcow-dir", default="/opt/mailcow-dockerized", help="mailcow directory (host path)")
    parser.add_argument("--no-commands", action="store_true", help="Read files only; run no version commands")
    parser.add_argument("--assess", type=Path, help="Assess a saved discovery JSON instead of discovering")
    args = parser.parse_args(argv)
    if args.assess:
        try:
            disc = json.loads(args.assess.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            print("Assessment failed: unreadable discovery file.", file=sys.stderr)
            return 2
        print(json.dumps(assess(disc), indent=2, sort_keys=True))
        return 0
    if not args.root.is_dir():
        print("Discovery failed: root unavailable.", file=sys.stderr)
        return 2
    if os.name == "posix" and args.root == Path("/") and os.geteuid() != 0:
        print("Note: not root; some files may be unreadable and will show as absent.", file=sys.stderr)
    print(json.dumps(discover(args.role, args.root, args.miab_dir, args.mailcow_dir,
                              commands=not args.no_commands), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
