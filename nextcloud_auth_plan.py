"""Nextcloud authentication-path plan (optional module, read-only, dry run).

MIAB's Nextcloud logs users in through user_external against the mail
server's IMAP, so moving mail changes how Nextcloud logins are checked. This
plan does not decide the path; the operator selects one with `--path`:

- `user_external_imap`: keep user_external and repoint it to mailcow IMAP
  (`--imap-host`, `--imap-port`, `--imap-tls`). User IDs stay the mail
  addresses. user_external looks users up by (uid, backend), where the backend
  is the IMAP host string (lib/Base.php), so a changed host string needs the
  users_external.backend rows updated in the same maintenance window or
  logins create new rows beside the old ones (documented, not lab-verified).
- `oidc`: central identity provider (e.g. mailcow's own identity provider or
  another one) through user_oidc. Existing user IDs are kept only if the
  provider maps the uid claim (`--oidc-uid-claim`, default email) to the
  existing ID without hashing and links to existing users (documented
  user_oidc options; not lab-verified). Separate project; this only checks
  that every login has a mapping.
- `unchanged`: Nextcloud keeps authenticating against the old mail server
  (only while it keeps running; not valid after decommissioning).

Per login it reports, from the private provisioning plan: whether a mailcow
mailbox is planned or present, the credential method (a changed password also
invalidates Nextcloud app passwords that clients stored), whether the account
is gated while staged (Nextcloud logins through mailcow IMAP fail until
`access-restore`), and blockers (shared no-login mailboxes, logins without a
mail account). Details go only to a new 0600 `--out` file; stdout has counts.
Nothing is written to Nextcloud or mailcow.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys

from inventory import UnsupportedSchema, source_facts
from nextcloud_inventory import nextcloud_facts
from plan import PlanRefused, _inside_git_worktree

PATHS = ("user_external_imap", "oidc", "unchanged")
KEEPS_PASSWORD = {"preserve_source_hash"}


class AuthPlanRefused(Exception):
    pass


def _mailboxes(plan):
    out = {}
    for a in plan.get("actions", []):
        if a.get("op") == "create_mailbox":
            out[a["object"]] = a
    return out


def build(nc_db, miab_db, plan, path, imap_host=None, imap_port=993, imap_tls="ssl", oidc_uid_claim="email"):
    if path not in PATHS:
        raise AuthPlanRefused("unknown --path")
    if path == "user_external_imap" and not imap_host:
        raise AuthPlanRefused("user_external_imap needs --imap-host")
    f = nextcloud_facts(nc_db)
    miab = set(source_facts(miab_db)["users"])
    boxes = _mailboxes(plan)
    logins = sorted(set(f["external_users"]) | f["local_users"])
    details, counts, blockers = [], Counter(), Counter()
    for uid in logins:
        d = {"uid": uid, "backend": "user_external" if uid in f["external_users"] else "local"}
        a = boxes.get(uid)
        params = (a or {}).get("params", {})
        if d["backend"] == "local":
            d["result"] = "not_mail_dependent"
        elif uid not in miab:
            d["result"] = "blocked_no_mail_account"
        elif a is None:
            d["result"] = "blocked_not_in_provisioning_plan"
        elif params.get("credential") == "mailcow_shared_no_login":
            d["result"] = "blocked_shared_mailbox_cannot_log_in"
        elif a.get("status") not in ("proposed", "exists_skip", "needs_verification"):
            d["result"] = "blocked_mailbox_action_" + str(a.get("status"))
        else:
            d["result"] = "ok"
            d["credential"] = params.get("credential")
            d["password_changes"] = params.get("credential") not in KEEPS_PASSWORD
            d["gated_while_staged"] = bool(params.get("protocol_gate"))
            if path == "user_external_imap":
                d["requires"] = ["mailbox active and imap_access released before repointing"
                                 if d["gated_while_staged"] else "mailbox active before repointing"]
        if path == "unchanged" and d["result"] == "ok":
            d["requires"] = ["old mail server kept running for Nextcloud logins"]
        counts[d["result"]] += 1
        if d["result"].startswith("blocked"):
            blockers[d["result"]] += 1
        details.append(d)
    hosts = sorted({b for b in f["external_users"].values()})
    steps = []
    if path == "user_external_imap":
        steps = [
            {"step": "maintenance_mode_on", "template": "occ maintenance:mode --on"},
            {"step": "repoint_user_backend", "template": "set config.php user_backends to "
             f"\\OCA\\UserExternal\\IMAP with arguments ['{imap_host}', {int(imap_port)}, '{imap_tls}', null, "
             "false, false]"},
            {"step": "update_users_external_backend", "template": "UPDATE <prefix>users_external SET backend = "
             f"'{imap_host}' WHERE backend = '<old backend>' (reviewed, on a copy first)",
             "old_backend_count": len(hosts)},
            {"step": "maintenance_mode_off", "template": "occ maintenance:mode --off"},
            {"step": "verify", "template": "log in as one released test account; files, shares and DAV attached"},
        ]
    elif path == "oidc":
        steps = [
            {"step": "provider", "template": "occ user_oidc:provider <name> --mapping-uid="
             f"{oidc_uid_claim} --unique-uid=0 (keep existing user IDs)"},
            {"step": "link_existing_users", "template": "allow user_oidc to link logins to existing user IDs "
             "(soft auto-provisioning); verify on a copy"},
            {"step": "retire_user_external", "template": "remove user_external from user_backends after all "
             "users have logged in once"},
        ]
    tf = sum((f["twofactor"] or {}).values())
    summary = {
        "schema_version": 1, "scope": "nextcloud-auth-plan", "path": path, "logins": len(logins),
        "result_counts": dict(sorted(counts.items())),
        "password_changes_for_logins": sum(1 for d in details if d.get("password_changes")),
        "gated_while_staged": sum(1 for d in details if d.get("gated_while_staged")),
        "app_passwords_total": f["app_passwords"],
        "app_passwords_note": "app passwords stored by clients stop working for logins whose password changes",
        "twofactor_enabled_logins": tf,
        "old_backend_identifiers": len(hosts),
        "steps": steps, "plan_blockers": sorted(blockers),
        "verification": "unverified: no Nextcloud in the lab; templates are documentation-based",
        "migration_ready": False,
    }
    return summary, details


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--nextcloud-db", required=True, type=Path, help="Nextcloud SQLite snapshot (read-only)")
    parser.add_argument("--miab-db", required=True, type=Path, help="MIAB users.sqlite snapshot")
    parser.add_argument("--plan", required=True, type=Path, help="Private provisioning plan (`miabmig plan`)")
    parser.add_argument("--path", required=True, choices=PATHS, help="Authentication path (owner decision)")
    parser.add_argument("--imap-host", help="mailcow IMAP host for user_external_imap")
    parser.add_argument("--imap-port", type=int, default=993)
    parser.add_argument("--imap-tls", choices=("ssl", "tls"), default="ssl",
                        help="user_external: ssl = implicit TLS, tls = STARTTLS")
    parser.add_argument("--oidc-uid-claim", default="email")
    parser.add_argument("--out", type=Path, help="New private 0600 file for per-login details")
    args = parser.parse_args(argv)
    try:
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        summary, details = build(args.nextcloud_db, args.miab_db, plan, args.path, args.imap_host, args.imap_port,
                                 args.imap_tls, args.oidc_uid_claim)
        if args.out:
            if _inside_git_worktree(args.out.absolute()):
                raise PlanRefused("refusing to write identity details inside a Git worktree")
            fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"summary": summary, "details": details}, fh, indent=2, sort_keys=True)
    except (AuthPlanRefused, PlanRefused, UnsupportedSchema) as exc:
        print(f"Nextcloud auth plan refused: {exc}.", file=sys.stderr)
        return 3
    except (OSError, ValueError, KeyError):
        print("Nextcloud auth plan failed: unreadable input.", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if summary["plan_blockers"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
