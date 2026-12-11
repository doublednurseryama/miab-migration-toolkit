"""Read-only, aggregate inventory of a MIAB Nextcloud SQLite snapshot (optional module).

MIAB installs Nextcloud with SQLite (owncloud/owncloud.db) and logs users in
through the user_external IMAP backend against the local mail server
(mail-in-a-box setup/nextcloud.sh), so Nextcloud user IDs are mail logins.
Moving mail changes that authentication path; this inventory measures what
depends on it.

Schema basis: nextcloud/server core and dav migrations; nextcloud/
user_external users_external(backend, uid, displayname). Only counts and
allowlisted labels are emitted. Password, token, share-token, calendar and
card data columns are never selected.
"""
import argparse
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import sys

from inventory import UnsupportedSchema, source_facts

APPS_OF_INTEREST = ("user_external", "contacts", "calendar", "files_external", "files_sharing",
                    "twofactor_totp", "twofactor_backupcodes", "twofactor_webauthn", "encryption",
                    "user_oidc", "oidc_login", "mail", "tasks", "notes", "deck", "spreed")
SHARE_TYPES = {0: "user", 1: "group", 3: "link", 4: "email", 6: "federated", 7: "circle",
               10: "talk_room", 12: "deck", 13: "science_mesh"}
TWOFACTOR_PROVIDERS = {"totp", "backup_codes", "webauthn", "email", "u2f", "twofactor_nextcloud_notification"}
_IDENT = re.compile(r"^[A-Za-z0-9_]{0,32}$")
_VERSION = re.compile(r"^[0-9][0-9A-Za-z.+-]{0,31}$")


def _open(path):
    path = Path(path).resolve(strict=True)
    if not path.is_file():
        raise UnsupportedSchema()
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)
    db.execute("PRAGMA query_only=ON")
    db.execute("BEGIN")
    return db


def _prefix(tables):
    for name in tables:
        if name.endswith("appconfig"):
            prefix = name[: -len("appconfig")]
            if _IDENT.match(prefix) and f"{prefix}users" in tables:
                return prefix
    raise UnsupportedSchema()


def nextcloud_facts(path):
    """Identity-bearing facts for in-memory comparison only. Never print."""
    with closing(_open(path)) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        p = _prefix(tables)
        has = lambda t: f"{p}{t}" in tables
        q = lambda sql, *a: db.execute(sql.replace("{p}", p), a)
        facts = {"tables": {t: has(t) for t in (
            "users_external", "group_user", "share", "calendars", "calendarobjects", "addressbooks",
            "cards", "calendarsubscriptions", "authtoken", "twofactor_providers", "storages", "filecache")}}
        facts["local_users"] = {(u or "").lower() for (u,) in q("SELECT uid FROM {p}users")}
        facts["external_users"] = {}
        if has("users_external"):
            for backend, uid in q("SELECT backend, uid FROM {p}users_external"):
                facts["external_users"][(uid or "").lower()] = backend or ""
        apps = {}
        for appid, key, value in q("SELECT appid, configkey, configvalue FROM {p}appconfig "
                                   "WHERE configkey IN ('enabled', 'installed_version')"):
            if appid in APPS_OF_INTEREST:
                apps.setdefault(appid, {})[key] = value
        facts["apps"] = apps
        facts["admins"] = {(u or "").lower() for (u,) in q(
            "SELECT uid FROM {p}group_user WHERE gid='admin'")} if has("group_user") else None
        count = lambda t: q(f"SELECT count(*) FROM {{p}}{t}").fetchone()[0] if has(t) else None
        for t in ("calendars", "calendarobjects", "addressbooks", "cards", "calendarsubscriptions"):
            facts[t] = count(t)
        facts["dav_principals"] = set()
        for t in ("calendars", "addressbooks"):
            if has(t):
                facts["dav_principals"] |= {
                    (u or "").lower()[len("principals/users/"):] for (u,) in q(
                        f"SELECT DISTINCT principaluri FROM {{p}}{t} WHERE principaluri LIKE 'principals/users/%'")}
        facts["share_types"] = Counter()
        if has("share"):
            for share_type, n in q("SELECT share_type, count(*) FROM {p}share GROUP BY share_type"):
                facts["share_types"][SHARE_TYPES.get(share_type, "other")] += n
        facts["app_passwords"] = q("SELECT count(*) FROM {p}authtoken WHERE type=1").fetchone()[0] \
            if has("authtoken") else None
        facts["twofactor"] = None
        if has("twofactor_providers"):
            facts["twofactor"] = Counter()
            for provider, n in q("SELECT provider_id, count(DISTINCT uid) FROM {p}twofactor_providers "
                                 "WHERE enabled=1 GROUP BY provider_id"):
                facts["twofactor"][provider if provider in TWOFACTOR_PROVIDERS else "other"] += n
        facts["home_storages"] = q("SELECT count(*) FROM {p}storages WHERE id LIKE 'home::%'").fetchone()[0] \
            if has("storages") else None
        facts["home_bytes"] = None
        if has("storages") and has("filecache"):
            facts["home_bytes"] = q(
                "SELECT coalesce(sum(f.size), 0) FROM {p}filecache f JOIN {p}storages s "
                "ON f.storage = s.numeric_id WHERE s.id LIKE 'home::%' AND f.path = 'files' AND f.size > 0"
            ).fetchone()[0]
    return facts


LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}


def _backend_class(backend):
    """user_external stores the IMAP host as the backend identifier (lib/IMAP.php)."""
    value = (backend or "").strip().lower()
    if value in LOOPBACK or value.split(":", 1)[0] in LOOPBACK:
        return "loopback_imap"
    return "other" if value else "unspecified"


def nextcloud_inventory(path, miab_db=None):
    f = nextcloud_facts(path)
    ext = f["external_users"]
    apps = {}
    for app in APPS_OF_INTEREST:
        info = f["apps"].get(app)
        if info:
            version = info.get("installed_version")
            apps[app] = {"enabled": info.get("enabled") not in (None, "no"),
                         "version": version if version and _VERSION.match(version) else None}
    result = {
        "schema_version": 1,
        "scope": "nextcloud-database-snapshot-only",
        "local_users": len(f["local_users"]),
        "external_users": len(ext),
        "external_backend_classes": dict(sorted(Counter(_backend_class(b) for b in ext.values()).items())),
        "users_in_both_local_and_external": len(f["local_users"] & set(ext)),
        "admin_users": None if f["admins"] is None else len(f["admins"]),
        "apps": apps,
        "calendars": f["calendars"], "calendar_objects": f["calendarobjects"],
        "calendar_subscriptions": f["calendarsubscriptions"],
        "addressbooks": f["addressbooks"], "cards": f["cards"],
        "dav_principals": len(f["dav_principals"]),
        "share_type_counts": dict(sorted(f["share_types"].items())),
        "app_passwords": f["app_passwords"],
        "twofactor_enabled_counts": None if f["twofactor"] is None else dict(sorted(f["twofactor"].items())),
        "home_storages": f["home_storages"],
        "home_files_bytes": f["home_bytes"],
        "identity_mapping": None,
        "checks": [],
        "migration_ready": False,
    }
    checks = result["checks"]
    add = lambda name, status, **kw: checks.append({"check": name, "status": status, **kw})
    imap = apps.get("user_external", {}).get("enabled") and ext
    add("nextcloud_mail_dependent_login", "decision_required" if imap else "ok",
        external_users=len(ext),
        note="logins validated against the mail server; repoint, bridge or migrate identity before mail cutover")
    add("nextcloud_app_passwords", "unknown" if f["app_passwords"] is None
        else "action_required" if f["app_passwords"] else "ok", count=f["app_passwords"])
    tf = sum((f["twofactor"] or {}).values())
    add("nextcloud_twofactor", "unknown" if f["twofactor"] is None else "action_required" if tf else "ok",
        enabled=tf)
    links = f["share_types"].get("link", 0) + f["share_types"].get("email", 0)
    add("nextcloud_public_shares", "info" if links else "ok", count=links,
        note="share tokens and URLs must keep working if the host name changes")
    if miab_db is not None:
        miab_users = set(source_facts(miab_db)["users"])
        nc_users = f["local_users"] | set(ext)
        mapping = {"matched_mail_accounts": len(nc_users & miab_users),
                   "nextcloud_only": len(nc_users - miab_users),
                   "mail_only": len(miab_users - nc_users),
                   "dav_principals_without_mail_account": len(f["dav_principals"] - miab_users)}
        result["identity_mapping"] = mapping
        add("nextcloud_identity_mapping", "decision_required" if mapping["nextcloud_only"] else "ok",
            **mapping)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", required=True, type=Path, help="Nextcloud owncloud.db snapshot")
    parser.add_argument("--miab-db", type=Path, help="Optional MIAB users.sqlite for identity mapping")
    args = parser.parse_args(argv)
    try:
        result = nextcloud_inventory(args.db, args.miab_db)
    except (OSError, sqlite3.Error, UnsupportedSchema):
        print("Nextcloud inventory failed: unavailable database or unsupported schema.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
