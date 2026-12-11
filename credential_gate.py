"""Which gated accounts finished their forced password change? (offline, read-only)

Human accounts are provisioned with force_pw_update=1 and every per-service
`*_access` flag at 0 (policy.py): mailcow (source-read @ 4721f2e) blocks
only its UI/API/SOGo until the change, not IMAP, POP3, SMTP, Sieve, DAV or
EAS. When the user changes the password in the mailcow UI, mailcow sets
attributes.force_pw_update to "0" and attributes.passwd_update to the time.
This report compares a saved read-only `get/mailbox/all` capture with the
private provisioning plan and lists per gated account:

  pending_change         force_pw_update still 1
  release_candidate      change recorded (passwd_update at/after the
                         required --changed-after), flags still 0
  released               all gated flags 1 again
  partially_released     some flags 1, some 0
  needs_review           force_pw_update 0 without a recorded change, or
                         flags opened before the change
  not_on_target          planned but absent

Proposed `edit/mailbox` re-enable actions go to a private --out file
(0600, never in a Git worktree) and are NOT executable: an operator applies
them after review. stdout carries counts only.

--changed-after is required: mailcow also sets passwd_update when it creates
a mailbox (epoch seconds; functions.mailbox.inc.php L977) and on any API
password edit, so a recorded time only proves a change made after the
import or rollback the operator names (mailcow server time).
"""
import argparse
import datetime
import json
import re
from pathlib import Path
import sys

from plan import PlanRefused, write_private
from policy import GATED_PROTOCOLS, WEBMAIL_FLAG
from target_inventory import _load, _records


def _when(text):
    """Normalize epoch and ISO timestamps. Offset-free lab database times are UTC."""
    text = str(text).strip()
    try:
        if re.fullmatch(r"[0-9]+", text):
            return datetime.datetime.fromtimestamp(int(text), datetime.timezone.utc)
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}"
                            r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?", text):
            return None
        if text.endswith("-00:00"):  # RFC 3339 unknown local offset
            return None
        value = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
        return (value.replace(tzinfo=datetime.timezone.utc) if value.tzinfo is None
                else value.astimezone(datetime.timezone.utc))
    except (ValueError, OverflowError, OSError):
        return None


def gated_accounts(plan):
    out = {}
    for action in plan.get("actions", []):
        params = action.get("params") or {}
        locked_webmail = params.get("webmail_gate") == "enable_at_release" and params.get(WEBMAIL_FLAG) == 0
        if action.get("op") == "create_mailbox" and (params.get("protocol_gate") or locked_webmail):
            flags = [p for p in GATED_PROTOCOLS if p in params] if params.get("protocol_gate") else []
            if locked_webmail:
                flags.append(WEBMAIL_FLAG)
            out[str(action.get("object", "")).lower()] = (flags, bool(params.get("protocol_gate")))
    return out


def evaluate(plan, mailboxes, changed_after, release_webmail_only=False):
    """Per-account gate states. Accounts gated only by a locked webmail (no forced change, e.g. service
    accounts) stay `webmail_locked_until_cutover` unless the operator passes release_webmail_only."""
    gated = gated_accounts(plan)
    by_user = {}
    for m in mailboxes if isinstance(mailboxes, list) else []:
        if isinstance(m, dict) and m.get("username"):
            by_user[str(m["username"]).lower()] = m
    threshold = _when(changed_after) if changed_after else None
    if threshold is None:
        raise ValueError("changed_after must be a valid time (the import or rollback time)")
    details, counts = [], {}
    for address, (protos, password_gated) in sorted(gated.items()):
        m = by_user.get(address)
        if m is None:
            state = "not_on_target"
        else:
            attrs = m.get("attributes") if isinstance(m.get("attributes"), dict) else {}
            forced = str(attrs.get("force_pw_update", "")) == "1"
            changed_at = _when(attrs.get("passwd_update")) if attrs.get("passwd_update") else None
            changed = changed_at is not None and changed_at >= threshold
            flags = [str(attrs.get(p, "")) == "1" for p in protos]
            values = [str(attrs.get(p, "")) for p in protos] + [str(attrs.get("force_pw_update", ""))]
            if any(v not in ("0", "1") for v in values):
                state = "needs_review"  # strict: never read an unknown value as "off"
            elif not password_gated:
                state = ("released" if all(flags) else "needs_review" if forced
                         else "release_candidate" if release_webmail_only else "webmail_locked_until_cutover")
            elif forced:
                state = "needs_review" if any(flags) else "pending_change"
            elif not changed:
                state = "needs_review"
            elif all(flags):
                state = "released"
            elif any(flags):
                state = "partially_released"
            else:
                state = "release_candidate"
        counts[state] = counts.get(state, 0) + 1
        entry = {"object": address, "state": state}
        if state in ("release_candidate", "partially_released"):
            entry["proposed_action"] = {"op": "edit_mailbox", "object": address, "executable": False,
                                        "params": {p: 1 for p in protos}}
        details.append(entry)
    summary = {"schema_version": 1, "scope": "credential-gate-status", "gated_accounts": len(gated),
               "state_counts": dict(sorted(counts.items())), "changed_after_given": threshold is not None,
               "note": "re-enable only after review; prove gating and release in a mailcow lab first",
               "migration_ready": False}
    return summary, details


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--plan", required=True, type=Path, help="Private provisioning_plan.json from a run")
    parser.add_argument("--api-dir", required=True, type=Path, help="Saved read-only capture (mailbox_all.json)")
    parser.add_argument("--changed-after", required=True,
                        help="Only count changes at/after this time: the hash import or rollback time "
                             "(use an explicit offset for non-UTC times)")
    parser.add_argument("--out", type=Path, help="Private 0600 file for per-account states and proposed actions")
    parser.add_argument("--release-webmail-only", action="store_true",
                        help="Also propose webmail release for accounts gated only by a locked webmail "
                             "(service or other accounts without a forced change); use at cutover")
    args = parser.parse_args(argv)
    try:
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        status, payload = _load(args.api_dir, "mailboxes")
        mailboxes = _records(payload) if status == "ok" else None
    except (OSError, ValueError, KeyError):
        print("Gate status failed: unreadable plan or capture.", file=sys.stderr)
        return 2
    if mailboxes is None:
        print("Gate status failed: mailbox capture unavailable or malformed.", file=sys.stderr)
        return 2
    try:
        summary, details = evaluate(plan, mailboxes, args.changed_after, args.release_webmail_only)
    except ValueError as exc:
        print(f"Gate status refused: {exc}.", file=sys.stderr)
        return 2
    if args.out:
        try:
            write_private({"summary": summary, "details": details}, args.out)
        except PlanRefused as exc:
            print(f"Gate status refused: {exc}.", file=sys.stderr)
            return 3
        except FileExistsError:
            print("Gate status refused: output file exists.", file=sys.stderr)
            return 3
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
