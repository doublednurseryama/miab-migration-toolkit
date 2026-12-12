"""Nextcloud authentication-path plan (synthetic)."""
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest

import miabmig
import nextcloud_auth_plan as nap
import synthetic
from test_nextcloud import DATA, SCHEMA

PLAN = {"actions": [
    {"op": "create_mailbox", "object": "alpha@one.invalid", "status": "proposed",
     "params": {"credential": "preserve_source_hash", "protocol_gate": True}},
    {"op": "create_mailbox", "object": "bravo@one.invalid", "status": "proposed",
     "params": {"credential": "mailcow_shared_no_login"}},
    {"op": "create_mailbox", "object": "charlie@one.invalid", "status": "proposed",
     "params": {"credential": "unique_temporary_credential", "protocol_gate": True}}]}


class NextcloudAuthPlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.nc = self.dir / "owncloud.db"
        with sqlite3.connect(self.nc) as db:
            db.executescript(SCHEMA + DATA + "INSERT INTO oc_users_external VALUES "
                             "('127.0.0.1', 'charlie@one.invalid', 'C');")
        db.close()
        self.miab = synthetic.make_miab(self.dir / "users.sqlite")

    def test_user_external_imap(self):
        s, d = nap.build(self.nc, self.miab, PLAN, "user_external_imap", "mail.lab.test")
        by = {x["uid"]: x for x in d}
        self.assertEqual(by["alpha@one.invalid"]["result"], "ok")
        self.assertFalse(by["alpha@one.invalid"]["password_changes"])
        self.assertTrue(by["charlie@one.invalid"]["password_changes"])
        self.assertIn("imap_access released", by["alpha@one.invalid"]["requires"][0])
        self.assertEqual(by["bravo@one.invalid"]["result"], "blocked_shared_mailbox_cannot_log_in")
        self.assertEqual(by["zulu@one.invalid"]["result"], "blocked_no_mail_account")
        self.assertEqual(by["synthadmin"]["result"], "not_mail_dependent")
        self.assertEqual(s["old_backend_identifiers"], 2)
        self.assertIn("update_users_external_backend", [x["step"] for x in s["steps"]])
        self.assertEqual(s["password_changes_for_logins"], 1)
        text = json.dumps(s)
        for leak in ("alpha@", "synthenc", "synthtok", "synthpwhash"):
            self.assertNotIn(leak, text)

    def test_paths_selectable_and_guards(self):
        for path in ("oidc", "unchanged"):
            s, _ = nap.build(self.nc, self.miab, PLAN, path)
            self.assertEqual(s["path"], path)
        with self.assertRaises(nap.AuthPlanRefused):
            nap.build(self.nc, self.miab, PLAN, "user_external_imap")

    def test_cli_private_out(self):
        plan = self.dir / "plan.json"
        plan.write_text(json.dumps(PLAN))
        out = self.dir / "o.json"
        rc = miabmig.main(["nextcloud-auth-plan", "--nextcloud-db", str(self.nc), "--miab-db", str(self.miab),
                           "--plan", str(plan), "--path", "oidc", "--out", str(out)])
        self.assertEqual(rc, 1)  # blockers present
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
