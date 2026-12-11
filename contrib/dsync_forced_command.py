#!/usr/bin/env python3
"""SSH forced command for temporary, restricted dsync access to a source server.

Install on the SOURCE (only after approval) and reference it from the
migration key's authorized_keys entry, for example:

  restrict,from="<target address>",command="/usr/local/sbin/dsync-forced-command --allowlist /etc/dsync-migration/allowlist.json" ssh-ed25519 <public key> migration-<date>

It accepts exactly `doveadm dsync-server -u <account>` (optionally followed
by `-U`) from SSH_ORIGINAL_COMMAND, for accounts listed in an allowlist
that expires, and execs doveadm directly (no shell). Everything else is
refused with exit status 1. The allowlist is JSON:

  {"expires": "2026-12-31T23:59:00+00:00", "accounts": ["<account>", ...]}

and must not be writable by group or others.

Two placements (both lab-tested against mailcow, docs/SYNC-PLAN.md):
- SOURCE (pull): the target's Dovecot runs `doveadm sync -1 -R ... ssh
  <source> doveadm dsync-server -u <account>`; this wrapper execs the
  source's doveadm. Needs an SSH client inside the target Dovecot, which the
  stock mailcow Dovecot image does not ship.
- TARGET (push, `--mailcow-dir`): the source runs `doveadm sync -1 -u
  <account> ssh <mailcow host> doveadm dsync-server -u <account>`; this
  wrapper, installed on the mailcow host, runs dsync-server inside the
  dovecot-mailcow container (`docker compose exec -T`). Nothing in mailcow
  changes. The mailcow directory must hold docker-compose.yml and must not
  be writable by group or others.
"""
import argparse
import datetime
import json
import os
import re
import stat
import sys

ACCOUNT_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}$")


class Denied(Exception):
    pass


def load_allowlist(path, now=None):
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022:
        raise Denied("allowlist must be a regular file not writable by group or others")
    if st.st_uid not in (0, os.geteuid()):
        raise Denied("allowlist owner not trusted")
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    expires = datetime.datetime.fromisoformat(str(data.get("expires", "")).replace("Z", "+00:00"))
    if expires.tzinfo is None:
        raise Denied("allowlist expiry needs a time zone")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if now >= expires:
        raise Denied("allowlist expired")
    accounts = data.get("accounts")
    if not isinstance(accounts, list) or not all(isinstance(a, str) and ACCOUNT_RE.match(a) for a in accounts):
        raise Denied("allowlist accounts malformed")
    return {a.lower() for a in accounts}


def parse_command(original):
    """Return the account from an allowed command, else raise Denied."""
    if not original or any(c in original for c in "\n\r;&|`$<>\\\"'(){}*?[]~"):
        raise Denied("command refused")
    tokens = original.split()
    # Over SSH, Dovecot 2.3 appends "dsync-server" to the remote command, so it arrives as
    # "doveadm dsync-server -u <account> dsync-server" (mailcow lab run 48864422876). Accept exactly
    # one such trailing token, then an optional -U, and nothing else.
    if tokens[-1:] == ["dsync-server"] and len(tokens) > 3:
        tokens = tokens[:-1]
    if tokens[-1:] == ["-U"]:
        tokens = tokens[:-1]
    if len(tokens) == 3 and tokens[:2] == ["doveadm", "dsync-server"] and tokens[2].startswith("-u"):
        tokens = tokens[:2] + ["-u", tokens[2][2:]]
    if len(tokens) != 4 or tokens[:3] != ["doveadm", "dsync-server", "-u"]:
        raise Denied("command refused")
    account = tokens[3]
    if not ACCOUNT_RE.match(account):
        raise Denied("command refused")
    return account.lower()


def trusted_mailcow_dir(path):
    """The compose project the push wrapper enters: a real directory, owned by root or this user, not
    writable by group or others, holding docker-compose.yml."""
    st = os.stat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o022 or st.st_uid not in (0, os.geteuid()):
        raise Denied("mailcow directory not trusted")
    if not os.path.isfile(os.path.join(path, "docker-compose.yml")):
        raise Denied("not a mailcow-dockerized directory")
    return path


def authorize(original, allowlist_path, now=None):
    account = parse_command(original)
    if account not in load_allowlist(allowlist_path, now):
        raise Denied("account not allowed")
    return account


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--allowlist", required=True)
    parser.add_argument("--doveadm", default="/usr/bin/doveadm")
    parser.add_argument("--doveadm-config", help="Lab only: pass -c <config> to doveadm")
    parser.add_argument("--mailcow-dir", help="Target-side (push) mode: mailcow-dockerized directory")
    parser.add_argument("--docker", default="/usr/bin/docker", help="docker binary for --mailcow-dir")
    # doveadm appends "dsync-server" to a remote command that lacks it (seen with Dovecot 2.3.21
    # when this wrapper is the remote command in the lab). Accept exactly that token, nothing else.
    parser.add_argument("trailing", nargs="*", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.trailing not in ([], ["dsync-server"]):
        print("dsync access denied", file=sys.stderr)
        return 1
    try:
        account = authorize(os.environ.get("SSH_ORIGINAL_COMMAND", ""), args.allowlist)
    except (Denied, OSError, ValueError):
        print("dsync access denied", file=sys.stderr)
        return 1
    if args.mailcow_dir:
        try:
            mailcow_dir = trusted_mailcow_dir(args.mailcow_dir)
        except (Denied, OSError):
            print("dsync access denied", file=sys.stderr)
            return 1
        os.chdir(mailcow_dir)
        os.execv(args.docker, [args.docker, "compose", "exec", "-T", "dovecot-mailcow",
                               "doveadm", "dsync-server", "-u", account])
    command = [args.doveadm] + (["-c", args.doveadm_config] if args.doveadm_config else [])
    os.execv(args.doveadm, command + ["dsync-server", "-u", account])


if __name__ == "__main__":
    raise SystemExit(main())
