"""Advisory go/no-go gates over run directories."""
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from gates import REQUIRED_DECISIONS, evaluate
import miabmig
import synthetic

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime.datetime(2026, 12, 10, tzinfo=datetime.timezone.utc)


def fake_run(path, files):
    """Write a run directory whose manifest matches the given outputs."""
    path.mkdir(parents=True)
    outputs = {}
    for name, payload in files.items():
        raw = json.dumps(payload).encode()
        (path / name).write_bytes(raw)
        outputs[name] = hashlib.sha256(raw).hexdigest()
    steps = [{"step": n, "result": "ok", "output": n} for n in files]
    (path / "manifest.json").write_text(json.dumps({"steps": steps, "outputs": outputs, "inputs": {}}))
    return path


CLEAN = {
    "environment_report.json": {"source": {"checks": [{"check": "a", "status": "ok"}]},
                                "target": {"checks": [{"check": "b", "status": "info"}]}},
    "target_inventory.json": {"endpoint_status": {"version": "ok", "domains": "ok"}},
    "compat_report.json": {"checks": [{"check": "x", "status": "ok"}, {"check": "y", "status": "info"}]},
    "provisioning_plan.json": {"action_counts": {"create_mailbox": {"proposed": 2, "needs_verification": 0}},
                               "plan_blockers": [], "readiness": {"ready": True, "problems": {}}},
    "sync_plan.json": {"status_counts": {"ready_for_review": 2}},
}
DECISIONS = {k: {"choice": "synthetic choice", "approved_by": "owner", "date": "2026-12-10"}
             for k in REQUIRED_DECISIONS}


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.decisions = self.dir / "decisions.json"
        self.decisions.write_text(json.dumps(DECISIONS))
        self.verify = self.dir / "verify.json"
        self.verify.write_text(json.dumps({"summary": {"verdict": "consistent_metadata"}, "details": []}))
        self.messages = self.dir / "messages.json"
        self.messages.write_text(json.dumps({"summary": {
            "verdict": "consistent_messages", "schema_version": 2, "comparison_mode": "exact",
            "capture_formats": ["doveadm-scoped-v1"], "accounts_compared": 2,
            "messages_compared": 4, "matched_messages": 4,
            **{k: 0 for k in ("accounts_with_issues", "accounts_missing_export_on_source",
                               "accounts_missing_export_on_target", "accounts_unparseable_export",
                               "extra_on_target", "missing_on_target", "size_mismatch", "flag_mismatch",
                               "message_id_mismatch", "uid_changed", "ambiguous_guid")}}}))

    def test_all_pass_still_needs_human(self):
        run = fake_run(self.dir / "run", CLEAN)
        r = evaluate(run, self.decisions, self.verify, message_details=self.messages)
        self.assertEqual({g["status"] for g in r["gates"]}, {"pass"})
        self.assertEqual(len(r["gates"]), 8)
        self.assertEqual(evaluate(run, self.decisions, self.verify)["overall"], "no_go")
        self.assertEqual(r["overall"], "go_pending_human_approval")
        self.assertTrue(r["human_approval_required"])
        self.assertFalse(r["migration_ready"])

    def test_g7_refuses_legacy_incremental_and_incomplete_reports(self):
        run = fake_run(self.dir / "run", CLEAN)
        original = json.loads(self.messages.read_text())
        for changes in ({"schema_version": 1}, {"capture_formats": ["legacy-tsv-unverified"]},
                        {"comparison_mode": "incremental"}, {"extra_on_target": 1},
                        {"matched_messages": 3}, {"ambiguous_guid": 1}):
            with self.subTest(changes=changes):
                self.messages.write_text(json.dumps({"summary": dict(original["summary"], **changes)}))
                self.assertEqual(evaluate(run, self.decisions, self.verify, message_details=self.messages)["overall"], "no_go")

    def test_missing_inputs_not_evaluated(self):
        run = fake_run(self.dir / "run", {k: v for k, v in CLEAN.items() if k != "sync_plan.json"})
        r = evaluate(run)
        status = {g["gate"]: g["status"] for g in r["gates"]}
        self.assertEqual(status["G4_sync_plan_ready"], "not_evaluated")
        self.assertEqual(status["G5_owner_decisions_recorded"], "not_evaluated")
        self.assertEqual(status["G6_post_sync_metadata_consistent"], "not_evaluated")
        self.assertEqual(r["overall"], "no_go")

    def test_incomplete_decisions_and_bad_verify(self):
        partial = dict(DECISIONS, rollback_plan={"choice": "x", "approved_by": "", "date": "2026-12-10"})
        del partial["sync_transport"]
        self.decisions.write_text(json.dumps(partial))
        self.verify.write_text(json.dumps({"summary": {"verdict": "mismatch"}}))
        r = evaluate(fake_run(self.dir / "run", CLEAN), self.decisions, self.verify)
        g = {x["gate"]: x for x in r["gates"]}
        self.assertEqual(g["G5_owner_decisions_recorded"]["missing_or_incomplete"],
                         ["sync_transport", "rollback_plan"])
        self.assertEqual(g["G6_post_sync_metadata_consistent"]["status"], "fail")

    def test_real_run_is_no_go(self):
        db = synthetic.make_miab(self.dir / "users.sqlite")
        api = synthetic.make_target(self.dir / "api")
        run, _ = miabmig.run_all(db, api, self.dir / "runs", now=NOW)
        r = evaluate(run, self.decisions)
        g = {x["gate"]: x for x in r["gates"]}
        self.assertEqual(g["G1_inventory_complete"]["status"], "pass")
        self.assertIn("destination_only_mailboxes", g["G2_no_compatibility_blockers"]["blockers"])
        self.assertIn("password_hash_import", g["G2_no_compatibility_blockers"]["blockers"])
        self.assertEqual(g["G3_provisioning_plan_clean"]["status"], "fail")
        self.assertEqual(r["overall"], "no_go")
        text = json.dumps(r)
        for sentinel in synthetic.SENTINELS:
            self.assertNotIn(sentinel, text)

    def test_environment_gate(self):
        g = lambda files: {x["gate"]: x for x in evaluate(fake_run(self.dir / str(len(files)) / "r", files))["gates"]}
        absent = g({k: v for k, v in CLEAN.items() if k != "environment_report.json"})
        self.assertEqual(absent["G0_environment_known"]["status"], "not_evaluated")
        one_role = dict(CLEAN, **{"environment_report.json": {"source": CLEAN["environment_report.json"]["source"]}})
        r = g(one_role)["G0_environment_known"]
        self.assertEqual((r["status"], r["roles_missing"]), ("fail", ["target"]))
        bad = {"source": {"checks": [{"check": "source_dovecot_version", "status": "action_required"}]},
               "target": {"checks": []}}
        r = g(dict(CLEAN, **{"environment_report.json": bad, "x.json": {}}))["G0_environment_known"]
        self.assertEqual(r["open_checks"], ["source:source_dovecot_version"])

    def test_cli_codes(self):
        run = fake_run(self.dir / "run", CLEAN)
        cli = lambda *a: subprocess.run([sys.executable, str(ROOT / "miabmig.py"), "gate", *map(str, a)],
                                        capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(cli(run, "--decisions", self.decisions, "--verify-details", self.verify,
                             "--message-details", self.messages).returncode, 0)
        self.assertEqual(cli(run).returncode, 1)
        (run / "sync_plan.json").write_text("{}")
        self.assertEqual(cli(run).returncode, 4)
        self.assertEqual(cli(self.dir / "missing").returncode, 2)
        self.decisions.write_text("[1, 2]")
        self.assertEqual(cli(fake_run(self.dir / "run2", CLEAN), "--decisions", self.decisions).returncode, 1)


if __name__ == "__main__":
    unittest.main()
