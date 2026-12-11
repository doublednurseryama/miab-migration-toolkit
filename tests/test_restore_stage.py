"""Guarded Duplicity test restore: refusals, redaction and cleanup (fake Duplicity, no real backups)."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

import restore_stage
from restore_stage import RestoreRefused, restore

KEY = "synthetic-backup-passphrase-" + "q" * 40
URL = "s3://synthregion@objects.synthhost.invalid/synthbucket/miab"
FAKE = r'''
import os, sys
from pathlib import Path
args = sys.argv[1:]
assert args[0] == "restore", args
path = args[args.index("-r") + 1]
target = Path(args[-1])
if os.environ.get("PASSPHRASE") != os.environ.get("FAKE_EXPECT"):
    target.mkdir(parents=True)            # partial output before failing, as a real failure might leave
    (target / "partial").write_text("x")
    sys.exit(31)
if path == "mailinabox.version":
    target.write_text("68\n")
else:
    for user in ("alpha", "bravo"):
        for sub in ("cur", "new", "tmp"):
            (target / "one.invalid" / user / sub).mkdir(parents=True, exist_ok=True)
        (target / "one.invalid" / user / "cur" / "1.synth:2,S").write_text("Subject: s\r\n\r\nb\r\n")
print("argv-env-check", os.environ.get("BACKEND_TOKEN", "absent"))
'''


class RestoreStageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.key = self.dir / "secret_key.txt"
        self.key.write_text(KEY + "\nsecond line ignored\n")
        os.chmod(self.key, 0o600)
        self.fake = self.dir / "fake_duplicity.py"
        self.fake.write_text(FAKE)
        self.dup = (sys.executable, str(self.fake))
        os.environ["FAKE_EXPECT"] = KEY
        self.addCleanup(os.environ.pop, "FAKE_EXPECT", None)

    def run_restore(self, staging=None, **kw):
        kw.setdefault("duplicity", self.dup)
        kw.setdefault("execute", True)
        kw.setdefault("pass_env", ("FAKE_EXPECT",))
        return restore(URL, self.key, "20261201T030000Z", kw.pop("path", "mail/mailboxes"),
                       staging or self.dir / "staging", **kw)

    def test_plan_only_by_default_and_redacted(self):
        r = self.run_restore(execute=False)
        self.assertFalse(r["executed"])
        self.assertFalse((self.dir / "staging").exists())
        text = json.dumps(r)
        for leak in (KEY, "synthhost", "synthbucket", "synthregion", str(self.dir)):
            self.assertNotIn(leak, text)
        self.assertIn("<s3 backup target>", r["command"])
        self.assertEqual(r["command"][0], "<duplicity>")
        self.assertEqual(r["command"][r["command"].index("-t") + 1], "1796094000")

    def test_execute_restores_privately_with_aggregate_summary(self):
        r = self.run_restore()
        self.assertEqual((r["result"], r["duplicity_exit"]), ("ok", 0))
        self.assertEqual(r["restored"], {"files": 2, "bytes": 34, "maildir_folders": 2})
        staging = self.dir / "staging"
        self.assertEqual(stat.S_IMODE(os.stat(staging).st_mode), 0o700)
        for dirpath, _, files in os.walk(staging):
            self.assertEqual(stat.S_IMODE(os.stat(dirpath).st_mode) & 0o077, 0)
            for f in files:
                self.assertEqual(stat.S_IMODE(os.stat(Path(dirpath) / f).st_mode) & 0o077, 0)
        self.assertNotIn("alpha", json.dumps(r))

    def test_environment_is_minimal(self):
        os.environ["BACKEND_TOKEN"] = "synthetic-token"
        self.addCleanup(os.environ.pop, "BACKEND_TOKEN", None)
        os.environ["FAKE_EXPECT"] = "not the key"  # not passed through, so PASSPHRASE != FAKE_EXPECT (None) ...
        self.assertEqual(self.run_restore(pass_env=())["result"], "failed")
        os.environ["FAKE_EXPECT"] = KEY  # ... and passing it through explicitly works
        self.assertEqual(self.run_restore(pass_env=("FAKE_EXPECT",), staging=self.dir / "s3")["result"], "ok")

    def test_key_test(self):
        r = self.run_restore(path="mailinabox.version")
        self.assertEqual(r["restored"]["key_test"], "pass")

    def test_wrong_key_removes_partial_staging(self):
        os.environ["FAKE_EXPECT"] = "something else"
        r = self.run_restore()
        self.assertEqual((r["result"], r["staging_removed"]), ("failed", True))
        self.assertFalse((self.dir / "staging").exists())
        pre = self.dir / "pre"
        pre.mkdir()
        self.assertEqual(self.run_restore(staging=pre)["result"], "failed")
        self.assertEqual(list(pre.iterdir()), [])

    def test_refusals(self):
        os.chmod(self.key, 0o640)
        with self.assertRaises(RestoreRefused):
            self.run_restore()
        os.chmod(self.key, 0o600)
        self.key.write_text("short\n")
        with self.assertRaises(RestoreRefused):
            self.run_restore()
        self.key.write_text(KEY + "\n")
        busy = self.dir / "busy"
        busy.mkdir()
        (busy / "x").write_text("x")
        for staging in (busy, self.dir / "missing-parent" / "s", self.dir / "vmail" / "s"):
            with self.assertRaises(RestoreRefused, msg=str(staging)):
                self.run_restore(staging=staging)
        (self.dir / "vmail").mkdir()
        with self.assertRaises(RestoreRefused):
            self.run_restore(staging=self.dir / "vmail" / "s")
        with self.assertRaises(RestoreRefused):
            self.run_restore(staging=self.dir / "s", deny=(str(self.dir),))
        with self.assertRaises(RestoreRefused):
            self.run_restore(path="mail/../../etc")
        with self.assertRaises(ValueError):
            restore(URL, self.key, "yesterday", "mail", self.dir / "s2", self.dup)
        repo = self.dir / "repo"
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        with self.assertRaises(RestoreRefused):
            self.run_restore(staging=repo / "staging")

    def test_cli(self):
        base = ["--target-url", URL, "--key-file", str(self.key), "--restore-point", "20261201T030000Z",
                "--duplicity", f"{sys.executable} {self.fake}", "--pass-env", "FAKE_EXPECT"]
        self.assertEqual(restore_stage.main(base + ["--staging", str(self.dir / "a")]), 0)
        self.assertFalse((self.dir / "a").exists())
        self.assertEqual(restore_stage.main(base + ["--staging", str(self.dir / "b"), "--key-test", "--execute"]), 0)
        self.assertEqual(restore_stage.main(base + ["--staging", str(self.dir / "b")]), 3)  # not empty now
        os.environ["FAKE_EXPECT"] = "other"
        self.assertEqual(restore_stage.main(base + ["--staging", str(self.dir / "c"), "--execute"]), 1)


if __name__ == "__main__":
    unittest.main()
