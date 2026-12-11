#!/usr/bin/env python3
"""SSH forced command for temporary, restricted dsync access to a source server.

Install on the SOURCE (only after approval) and reference it from the
migration key's authorized_keys entry, for example:

  restrict,from="<target address>",command="/usr/local/sbin/dsync-forced-command --allowlist /etc/dsync-migration/allowlist.json" ssh-ed25519 <public key> migration-<date>

It accepts `doveadm dsync-server -u <account>` (optionally followed by
`-U` or the single extra `dsync-server` token emitted by Dovecot 2.3)
from SSH_ORIGINAL_COMMAND, for accounts listed in an allowlist
that expires, and execs doveadm directly (no shell). Everything else is
refused with exit status 1. The allowlist is JSON:

  {"expires": "2026-12-31T23:59:00+00:00", "accounts": ["<account>", ...]}

and must not be writable by group or others.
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
    if len(tokens) == 5 and tokens[-1] == "dsync-server":
        # Dovecot 2.3 appends this exact token to the SSH remote command.
        tokens = tokens[:-1]
    elif tokens[-1:] == ["-U"]:
        tokens = tokens[:-1]
    if len(tokens) == 3 and tokens[:2] == ["doveadm", "dsync-server"] and tokens[2].startswith("-u"):
        tokens = tokens[:2] + ["-u", tokens[2][2:]]
    if len(tokens) != 4 or tokens[:3] != ["doveadm", "dsync-server", "-u"]:
        raise Denied("command refused")
    account = tokens[3]
    if not ACCOUNT_RE.match(account):
        raise Denied("command refused")
    return account.lower()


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
    command = [args.doveadm] + (["-c", args.doveadm_config] if args.doveadm_config else [])
    os.execv(args.doveadm, command + ["dsync-server", "-u", account])


if __name__ == "__main__":
    raise SystemExit(main())
