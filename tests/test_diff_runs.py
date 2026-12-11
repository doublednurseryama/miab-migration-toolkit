"""Run-to-run drift and manifest integrity."""
import datetime
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import miabmig
import synthetic

ROOT = Path(__file__).resolve().parent.parent
T1 = datetime.datetime(2026, 12, 10, 12, 0, tzinfo=datetime.timezone.utc)
T2 = datetime.datetime(2026, 12, 11, 12, 0, tzinfo=datetime.timezone.utc)


class DiffRunsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = synthetic.make_miab(self.dir / "users.sqlite")
        self.api = synthetic.make_target(self.dir / "api")
        self.runs = self.dir / "runs"
        self.a, _ = miabmig.run_all(self.db, self.api, self.runs, now=T1)

    def cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "miabmig.py"), "diff", *map(str, args)],
                              capture_output=True, text=True, cwd=ROOT)

    def test_no_drift(self):
        b, _ = miabmig.run_all(self.db, self.api, self.runs, now=T2)
        r = self.cli(self.a, b)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(json.loads(r.stdout)["drift"])

    def test_drift_after_target_cleanup(self):
        mailboxes = [m for m in synthetic.TARGET["mailbox_all.json"] if m["username"] != "zulu@one.invalid"]
        synthetic.make_target(self.api, {"mailbox_all.json": mailboxes})
        b, _ = miabmig.run_all(self.db, self.api, self.runs, now=T2)
        r = self.cli(self.a, b)
        self.assertEqual(r.returncode, 1)
        d = json.loads(r.stdout)
        self.assertEqual(d["inputs_changed"], ["target_mailboxes"])
        self.assertIn({"check": "destination_only_mailboxes", "from": "blocker", "to": "ok"},
                      d["check_status_changes"])
        self.assertEqual(d["plan_blockers_resolved"], ["destination_only_mailboxes"])
        # "delta" is also a report key here; check the synthetic user by address instead.
        for sentinel in [x for x in synthetic.SENTINELS if x != "delta"] + ["delta@"]:
            self.assertNotIn(sentinel, r.stdout)

    def test_integrity_failure(self):
        b, _ = miabmig.run_all(self.db, self.api, self.runs, now=T2)
        target = b / "compat_report.json"
        target.write_text(target.read_text().replace('"blocker"', '"ok"'))
        r = self.cli(self.a, b)
        self.assertEqual((r.returncode, r.stdout), (4, ""))
        manifest = json.loads((b / "manifest.json").read_text())
        manifest["outputs"]["../escape.json"] = "0" * 64
        (b / "manifest.json").chmod(0o600)
        (b / "manifest.json").write_text(json.dumps(manifest))
        self.assertEqual(self.cli(self.a, b).returncode, 4)
        self.assertEqual(self.cli(self.a, self.dir / "nope").returncode, 2)


if __name__ == "__main__":
    unittest.main()
