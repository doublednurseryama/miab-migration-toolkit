"""End-to-end synthetic rehearsal: every tool chained over one clean fixture set.

Shows that a clean source and target reach every gate except the ones that
need lab evidence or owner decisions, and that only lab evidence (a
verified hash scheme) separates the run from `go_pending_human_approval`.
"""
import datetime
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

import compat
import diff_runs
import gates
import miabmig
from verify_sync import compare_trees
from plan import write_private
import synthetic

NOW = datetime.datetime(2026, 12, 10, tzinfo=datetime.timezone.utc)
LATER = datetime.datetime(2026, 12, 11, tzinfo=datetime.timezone.utc)
USERS = [("alpha@one.invalid", "{SHA512-CRYPT}$6$synth$synth", "admin", "1G"),
         ("bravo@one.invalid", "{SHA512-CRYPT}$6$synth$synth", "", "500M")]
ALIASES = [("sales@one.invalid", "alpha@one.invalid,bravo@one.invalid", None),
           ("@one.invalid", "alpha@one.invalid", None)]
TARGET = {
    "version.json": {"version": "2026-11"},
    "domain_all.json": [{"domain_name": "one.invalid", "max_quota_for_mbox": 2147483648, "active": 1}],
    "mailbox_all.json": {}, "alias_all.json": {}, "alias_domain_all.json": {},
}


def maildir(path, names):
    for sub in ("cur", "new", "tmp"):
        (path / sub).mkdir(parents=True, exist_ok=True)
    for n in names:
        (path / "cur" / n).write_bytes(b"synth")
    (path / "dovecot-uidlist").write_text("3 V1700000000 N5\n")


class RehearsalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.dir = Path(self.tmp.name)
        self.db = synthetic.make_miab(d / "users.sqlite", users=USERS, aliases=ALIASES, auto=[], mfa=[])
        self.api = d / "api"
        self.api.mkdir()
        for name, payload in TARGET.items():
            (self.api / name).write_text(json.dumps(payload))
        self.mail = d / "mailboxes"
        for user in ("alpha", "bravo"):
            maildir(self.mail / "one.invalid" / user, ["m1:2,S", "m2:2,RS"])
            maildir(self.mail / "one.invalid" / user / ".Sent", ["s1:2,S"])
            (self.mail / "one.invalid" / user / "subscriptions").write_text("V\t2\n\nSent\n")
            (self.mail / "one.invalid" / user / "maildirsize").write_text("0S\n")
        self.sieve = d / "sieve"
        (self.sieve / "global_before").mkdir(parents=True)
        (self.sieve / "global_after").mkdir()
        self.decisions = d / "decisions.json"
        self.decisions.write_text(json.dumps({k: {"choice": "synthetic", "approved_by": "owner",
                                                  "date": "2026-12-10"} for k in gates.REQUIRED_DECISIONS}))

    def rehearse(self):
        src, tgt = synthetic.write_discoveries(self.dir / "disc")
        run, manifest = miabmig.run_all(self.db, self.api, self.dir / "runs", self.mail, self.sieve, now=NOW,
                                        source_discovery=src, target_discovery=tgt)
        self.assertTrue(all(s["result"] == "ok" for s in manifest["steps"]), manifest["steps"])
        # Simulated sync: the target vmail tree becomes an exact metadata copy.
        target_vmail = self.dir / "vmail"
        shutil.copytree(self.mail, target_vmail)
        summary, details = compare_trees(self.mail, target_vmail)
        verify = self.dir / "verify.json"
        write_private({"summary": summary, "details": details}, verify)
        # Message-level exports as the two Dovecots would produce them (format proven in the lab tests).
        exports = self.dir / "exports"
        for side in ("s", "t"):
            (exports / side).mkdir(parents=True, exist_ok=True)
            for user in ("alpha@one.invalid", "bravo@one.invalid"):
                (exports / side / f"{user}.json").write_text(json.dumps({
                    "format": "doveadm-scoped-v1", "account": user, "count": 1, "records": [{
                        "mailbox": "INBOX", "uid": 1, "guid": "g1", "size.virtual": 10,
                        "flags": "\\Seen", "message_id_sha256": "a" * 64}]}))
        from message_verify import compare_dirs as compare_messages
        m_summary, m_details = compare_messages(exports / "s", exports / "t")
        messages = self.dir / "messages.json"
        write_private({"summary": m_summary, "details": m_details}, messages)
        return run, gates.evaluate(run, self.decisions, verify, message_details=messages)

    @mock.patch.object(compat, "VERIFIED_IMPORT_SCHEMES", frozenset())  # pin the unverified path
    def test_only_lab_evidence_remains(self):
        run, result = self.rehearse()
        g = {x["gate"]: x for x in result["gates"]}
        self.assertEqual(g["G3_provisioning_plan_clean"]["readiness_problems"],
                         {"actions_needs_verification": 2})
        for name in ("G0_environment_known", "G1_inventory_complete", "G4_sync_plan_ready",
                     "G5_owner_decisions_recorded", "G6_post_sync_metadata_consistent",
                     "G7_message_level_consistent"):
            self.assertEqual(g[name]["status"], "pass", (name, g[name]))
        self.assertEqual(g["G2_no_compatibility_blockers"]["blockers"], [])
        self.assertEqual(g["G2_no_compatibility_blockers"]["unknown"], ["password_hash_import"])
        self.assertEqual(result["overall"], "no_go")
        plan = json.loads((run / "provisioning_plan.json").read_text())
        ops = {(a["op"], a["object"]): a for a in plan["actions"]}
        self.assertEqual(ops["create_mailbox", "alpha@one.invalid"]["params"]["quota"], 1024)
        self.assertEqual(ops["create_mailbox", "alpha@one.invalid"]["reason"], "hash_scheme_not_lab_verified")
        self.assertEqual(ops["create_alias", "@one.invalid"]["status"], "proposed")
        sync = json.loads((run / "sync_plan.json").read_text())
        self.assertEqual({i["phases"][0]["method"] for i in sync["accounts"]}, {"dsync_backup"})

    def test_lab_verification_flips_to_pending_human(self):
        with mock.patch.object(compat, "VERIFIED_IMPORT_SCHEMES", frozenset({"SHA512-CRYPT"})):
            _, result = self.rehearse()
        self.assertEqual({g["status"] for g in result["gates"]}, {"pass"})
        self.assertEqual(result["overall"], "go_pending_human_approval")
        self.assertTrue(result["human_approval_required"])
        self.assertFalse(result["migration_ready"])

    def test_drift_after_new_target_mailbox(self):
        run_a, _ = miabmig.run_all(self.db, self.api, self.dir / "runs", self.mail, self.sieve, now=NOW)
        (self.api / "mailbox_all.json").write_text(json.dumps(
            [{"username": "zulu@one.invalid", "quota": 0, "active": 1, "messages": 1}]))
        run_b, _ = miabmig.run_all(self.db, self.api, self.dir / "runs", self.mail, self.sieve, now=LATER)
        a_m, a = diff_runs.load_run(run_a)
        b_m, b = diff_runs.load_run(run_b)
        d = diff_runs.diff(a_m, a, b_m, b)
        self.assertTrue(d["drift"])
        self.assertEqual(d["plan_blockers_added"], ["destination_only_mailboxes"])


if __name__ == "__main__":
    unittest.main()
