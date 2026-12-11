"""Unified CLI: forwarding, private run directory, manifest, guided mode."""
import datetime
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

import miabmig
from plan import PlanRefused
import synthetic

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime.datetime(2026, 12, 10, 12, 0, tzinfo=datetime.timezone.utc)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = synthetic.make_miab(self.dir / "users.sqlite")
        self.api = synthetic.make_target(self.dir / "api")
        self.mail = synthetic.make_mailboxes_root(self.dir / "mailboxes")
        for user in ("alpha", "bravo"):
            for sub in ("cur", "new", "tmp"):
                (self.mail / "one.invalid" / user / sub).mkdir(parents=True, exist_ok=True)
        self.runs = self.dir / "runs"

    def test_run_all_private_outputs(self):
        src, tgt = synthetic.write_discoveries(self.dir / "disc")
        run, manifest = miabmig.run_all(self.db, self.api, self.runs, self.mail, now=NOW,
                                        source_discovery=src, target_discovery=tgt)
        self.assertEqual(run.name, "run-20261210T120000Z")
        self.assertEqual(stat.S_IMODE(os.stat(run).st_mode), 0o700)
        expected = {"source_inventory.json", "target_inventory.json", "storage_inventory.json",
                    "compat_report.json", "provisioning_plan.json", "sync_plan.json", "environment_report.json",
                    "manifest.json"}
        self.assertEqual({p.name for p in run.iterdir()}, expected)
        for p in run.iterdir():
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600, p.name)
        self.assertTrue(all(s["result"] == "ok" for s in manifest["steps"]))
        self.assertEqual(set(manifest["outputs"]), expected - {"manifest.json"})
        self.assertIn("destination_only_mailboxes", manifest["headline"]["plan_blockers"])
        self.assertEqual(manifest["headline"]["environment_status_totals"]["target"], {"info": 2})
        self.assertEqual(len(manifest["inputs"]["discovery"]["source"]), 64)
        self.assertFalse(manifest["migration_ready"])
        manifest_text = json.dumps(manifest)
        for sentinel in synthetic.SENTINELS:
            self.assertNotIn(sentinel, manifest_text)
        with self.assertRaises(FileExistsError):
            miabmig.run_all(self.db, self.api, self.runs, now=NOW)

    def test_skips_without_mailboxes(self):
        run, manifest = miabmig.run_all(self.db, self.api, self.runs, now=NOW)
        skipped = {s["step"] for s in manifest["steps"] if s["result"] == "skipped"}
        self.assertEqual(skipped, {"storage_inventory", "sync_plan", "environment_assessment"})
        self.assertFalse((run / "sync_plan.json").exists())

    def test_refuses_git_worktree(self):
        repo = self.dir / "repo"
        (repo / ".git").mkdir(parents=True)
        with self.assertRaises(PlanRefused):
            miabmig.run_all(self.db, self.api, repo / "runs", now=NOW)
        self.assertFalse((repo / "runs").exists())

    def test_guide_cancel_and_confirm(self):
        answers = iter([str(self.dir / "missing.sqlite"), str(self.db), str(self.api), "", str(self.runs), "n"])
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(miabmig.guide(lambda _: next(answers)), 1)
        self.assertIn("does not exist", out.getvalue())
        self.assertFalse(self.runs.exists())
        answers = iter([str(self.db), str(self.api), str(self.mail), "", str(self.runs), "yes"])
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(miabmig.guide(lambda _: next(answers)), 0)
        printed = out.getvalue()
        self.assertEqual(len(list(self.runs.iterdir())), 1)
        for sentinel in synthetic.SENTINELS:
            self.assertNotIn(sentinel, printed)

    def run_cli(self, *args, stdin=None):
        return subprocess.run([sys.executable, str(ROOT / "miabmig.py"), *map(str, args)],
                              capture_output=True, text=True, cwd=ROOT, input=stdin)

    def test_forwarding_and_run_cli(self):
        r = self.run_cli("inventory", "--db", self.db)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["users"], 5)
        self.assertEqual(self.run_cli("version").stdout.strip(), miabmig.TOOLKIT_VERSION)
        r = self.run_cli("run", "--db", self.db, "--api-dir", self.api, "--run-root", self.runs)
        self.assertEqual(r.returncode, 0, r.stderr)
        for sentinel in synthetic.SENTINELS:
            self.assertNotIn(sentinel, r.stdout)
        inside = self.run_cli("run", "--db", self.db, "--api-dir", self.api, "--run-root", ROOT / "reports")
        self.assertEqual(inside.returncode, 3)
        self.assertEqual(list((ROOT / "reports").glob("run-*")) if (ROOT / "reports").exists() else [], [])
        missing = self.run_cli("run", "--db", str(self.db) + "x", "--api-dir", self.api,
                               "--run-root", self.dir / "r2")
        self.assertEqual(missing.returncode, 2)
        self.assertFalse((self.dir / "r2").exists())
        eof = self.run_cli("guide", stdin="")
        self.assertEqual(eof.returncode, 1)



class PackagingTests(unittest.TestCase):
    def test_every_top_level_module_is_packaged(self):
        import re
        text = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text()
        listed = set(re.findall(r'"([a-z_]+)"', text.split("py-modules", 1)[1].split("]", 1)[0]))
        present = {p.stem for p in (Path(__file__).resolve().parent.parent).glob("*.py")}
        self.assertEqual(present - listed, set())


if __name__ == "__main__":
    unittest.main()
