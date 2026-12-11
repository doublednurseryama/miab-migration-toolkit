"""Nextcloud SQLite snapshot inventory (synthetic, schema per Nextcloud migrations)."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from inventory import UnsupportedSchema
from nextcloud_inventory import _backend_class, nextcloud_inventory
import synthetic

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = """
CREATE TABLE oc_users (uid TEXT, displayname TEXT, password TEXT, uid_lower TEXT);
CREATE TABLE oc_users_external (backend TEXT, uid TEXT, displayname TEXT);
CREATE TABLE oc_group_user (gid TEXT, uid TEXT);
CREATE TABLE oc_appconfig (appid TEXT, configkey TEXT, configvalue TEXT);
CREATE TABLE oc_share (id INTEGER, share_type INTEGER, share_with TEXT, password TEXT, uid_owner TEXT, token TEXT);
CREATE TABLE oc_calendars (id INTEGER, principaluri TEXT, displayname TEXT, uri TEXT);
CREATE TABLE oc_calendarobjects (id INTEGER, calendardata BLOB, calendarid INTEGER);
CREATE TABLE oc_calendarsubscriptions (id INTEGER, principaluri TEXT, source TEXT);
CREATE TABLE oc_addressbooks (id INTEGER, principaluri TEXT, displayname TEXT);
CREATE TABLE oc_cards (id INTEGER, addressbookid INTEGER, carddata BLOB);
CREATE TABLE oc_authtoken (id INTEGER, uid TEXT, password TEXT, token TEXT, type INTEGER);
CREATE TABLE oc_twofactor_providers (provider_id TEXT, uid TEXT, enabled INTEGER);
CREATE TABLE oc_storages (id TEXT, numeric_id INTEGER);
CREATE TABLE oc_filecache (fileid INTEGER, storage INTEGER, path TEXT, size INTEGER);
"""
DATA = """
INSERT INTO oc_users VALUES ('synthadmin', 'Synth Admin', 'synthpwhash', 'synthadmin');
INSERT INTO oc_users_external VALUES ('127.0.0.1', 'alpha@one.invalid', 'Alpha');
INSERT INTO oc_users_external VALUES ('127.0.0.1', 'bravo@one.invalid', 'Bravo');
INSERT INTO oc_users_external VALUES ('synth-imap.invalid', 'zulu@one.invalid', 'Zulu');
INSERT INTO oc_group_user VALUES ('admin', 'synthadmin');
INSERT INTO oc_appconfig VALUES ('user_external', 'enabled', 'yes');
INSERT INTO oc_appconfig VALUES ('user_external', 'installed_version', '3.4.0');
INSERT INTO oc_appconfig VALUES ('calendar', 'enabled', 'no');
INSERT INTO oc_appconfig VALUES ('calendar', 'installed_version', 'synth; DROP');
INSERT INTO oc_appconfig VALUES ('synthprivateapp', 'enabled', 'yes');
INSERT INTO oc_share VALUES (1, 3, NULL, 'synthsharepw', 'alpha@one.invalid', 'synthtoken');
INSERT INTO oc_share VALUES (2, 0, 'bravo@one.invalid', NULL, 'alpha@one.invalid', NULL);
INSERT INTO oc_share VALUES (3, 99, NULL, NULL, 'alpha@one.invalid', NULL);
INSERT INTO oc_calendars VALUES (1, 'principals/users/alpha@one.invalid', 'Synthcal', 'personal');
INSERT INTO oc_calendars VALUES (2, 'principals/users/zulu@one.invalid', 'Synthcal', 'personal');
INSERT INTO oc_calendarobjects VALUES (1, 'BEGIN:VCALENDAR synth', 1);
INSERT INTO oc_addressbooks VALUES (1, 'principals/users/alpha@one.invalid', 'Contacts');
INSERT INTO oc_cards VALUES (1, 1, 'BEGIN:VCARD synth');
INSERT INTO oc_cards VALUES (2, 1, 'BEGIN:VCARD synth');
INSERT INTO oc_authtoken VALUES (1, 'alpha@one.invalid', 'synthenc', 'synthtok', 1);
INSERT INTO oc_authtoken VALUES (2, 'alpha@one.invalid', 'synthenc', 'synthtok2', 0);
INSERT INTO oc_twofactor_providers VALUES ('totp', 'alpha@one.invalid', 1);
INSERT INTO oc_twofactor_providers VALUES ('synthcustom', 'bravo@one.invalid', 1);
INSERT INTO oc_twofactor_providers VALUES ('totp', 'bravo@one.invalid', 0);
INSERT INTO oc_storages VALUES ('home::alpha@one.invalid', 1);
INSERT INTO oc_storages VALUES ('local::/synth/path/', 2);
INSERT INTO oc_filecache VALUES (1, 1, 'files', 4096);
INSERT INTO oc_filecache VALUES (2, 1, 'files/synth.txt', 4096);
INSERT INTO oc_filecache VALUES (3, 2, 'files', 999);
"""


class NextcloudTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.nc = self.dir / "owncloud.db"
        with sqlite3.connect(self.nc) as db:
            db.executescript(SCHEMA + DATA)
        db.close()
        self.miab = synthetic.make_miab(self.dir / "users.sqlite")

    def assertNoLeak(self, text):
        for s in synthetic.SENTINELS + ["Synthcal", "synthtoken", "synthpw", "VCARD", "VCALENDAR",
                                        "synthprivateapp", "/synth/path", "DROP", "127.0.0.1"]:
            self.assertNotIn(s, text)

    def test_inventory(self):
        r = nextcloud_inventory(self.nc)
        self.assertEqual((r["local_users"], r["external_users"], r["admin_users"]), (1, 3, 1))
        self.assertEqual(r["external_backend_classes"], {"loopback_imap": 2, "other": 1})
        self.assertEqual(r["apps"], {"user_external": {"enabled": True, "version": "3.4.0"},
                                     "calendar": {"enabled": False, "version": None}})
        self.assertEqual((r["calendars"], r["calendar_objects"], r["addressbooks"], r["cards"]), (2, 1, 1, 2))
        self.assertEqual(r["dav_principals"], 2)
        self.assertEqual(r["share_type_counts"], {"link": 1, "other": 1, "user": 1})
        self.assertEqual(r["app_passwords"], 1)
        self.assertEqual(r["twofactor_enabled_counts"], {"other": 1, "totp": 1})
        self.assertEqual((r["home_storages"], r["home_files_bytes"]), (1, 4096))
        checks = {c["check"]: c["status"] for c in r["checks"]}
        self.assertEqual(checks, {"nextcloud_mail_dependent_login": "decision_required",
                                  "nextcloud_app_passwords": "action_required",
                                  "nextcloud_twofactor": "action_required",
                                  "nextcloud_public_shares": "info"})
        self.assertIsNone(r["identity_mapping"])
        self.assertNoLeak(json.dumps(r))

    def test_identity_mapping(self):
        r = nextcloud_inventory(self.nc, self.miab)
        self.assertEqual(r["identity_mapping"], {"matched_mail_accounts": 2, "nextcloud_only": 2,
                                                 "mail_only": 3, "dav_principals_without_mail_account": 1})
        self.assertNoLeak(json.dumps(r))

    def test_custom_prefix_and_minimal_schema(self):
        minimal = self.dir / "min.db"
        with sqlite3.connect(minimal) as db:
            db.executescript("CREATE TABLE nc_users (uid TEXT, displayname TEXT, password TEXT);"
                             "CREATE TABLE nc_appconfig (appid TEXT, configkey TEXT, configvalue TEXT);"
                             "INSERT INTO nc_users VALUES ('synthadmin','S','synthpwhash');")
        db.close()
        r = nextcloud_inventory(minimal)
        self.assertEqual((r["local_users"], r["external_users"]), (1, 0))
        for key in ("calendars", "cards", "app_passwords", "twofactor_enabled_counts", "home_files_bytes",
                    "admin_users"):
            self.assertIsNone(r[key], key)
        self.assertEqual({c["check"]: c["status"] for c in r["checks"]}["nextcloud_app_passwords"], "unknown")

    def test_unsupported_and_backend_classes(self):
        bad = self.dir / "bad.db"
        with sqlite3.connect(bad) as db:
            db.execute("CREATE TABLE something (x)")
        db.close()
        with self.assertRaises(UnsupportedSchema):
            nextcloud_inventory(bad)
        self.assertEqual(_backend_class("::1"), "loopback_imap")
        self.assertEqual(_backend_class("localhost:143"), "loopback_imap")
        self.assertEqual(_backend_class(""), "unspecified")

    def test_cli(self):
        run = lambda *a: subprocess.run([sys.executable, str(ROOT / "miabmig.py"), "nextcloud", *map(str, a)],
                                        capture_output=True, text=True, cwd=ROOT)
        r = run("--db", self.nc, "--miab-db", self.miab)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNoLeak(r.stdout)
        bad = run("--db", str(self.nc) + "private")
        self.assertEqual((bad.returncode, bad.stdout), (2, ""))
        self.assertNotIn(self.tmp.name, bad.stderr)

    def test_run_includes_nextcloud(self):
        import datetime
        import miabmig
        api = synthetic.make_target(self.dir / "api")
        now = datetime.datetime(2026, 12, 10, tzinfo=datetime.timezone.utc)
        run, manifest = miabmig.run_all(self.miab, api, self.dir / "runs", now=now, nextcloud_db=self.nc)
        self.assertIn("nextcloud_inventory.json", manifest["outputs"])
        self.assertIsNotNone(manifest["inputs"]["nextcloud_db"])
        self.assertEqual(json.loads((run / "nextcloud_inventory.json").read_text())["identity_mapping"]
                         ["matched_mail_accounts"], 2)


if __name__ == "__main__":
    unittest.main()
