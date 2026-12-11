"""Post-sync Maildir metadata verification on synthetic trees."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from verify_sync import compare_trees
import synthetic

ROOT = Path(__file__).resolve().parent.parent


def folder(path, names, uidvalidity=1700000000):
    for sub in ("cur", "new", "tmp"):
        (path / sub).mkdir(parents=True, exist_ok=True)
    for name in names:
        (path / ("cur" if ":2," in name else "new") / name).write_bytes(b"synth")
    if uidvalidity is not None:
        (path / "dovecot-uidlist").write_text(f"3 V{uidvalidity} N9 Gsynth\n1 :synth\n")


def account(path, subs=("Sent", "Synthsecret")):
    folder(path, ["a1:2,S", "a2:2,RS", "a3"])
    folder(path / ".Sent", ["s1:2,S", "s2:2,Fa"])
    folder(path / ".Synthsecret", ["x1:2,ST"])
    (path / "subscriptions").write_text("V\t2\n\n" + "\n".join(subs) + "\n")


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.src, self.tgt = self.base / "src", self.base / "tgt"
        for user in ("alpha", "bravo"):
            account(self.src / "one.invalid" / user)
        shutil.copytree(self.src, self.tgt, symlinks=True)

    def test_identical_is_consistent(self):
        summary, details = compare_trees(self.src, self.tgt)
        self.assertEqual(summary["verdict"], "consistent_metadata")
        self.assertEqual((summary["accounts_compared"], summary["folders_compared"]), (2, 6))
        self.assertEqual(details, [])
        self.assertFalse(summary["migration_ready"])

    def test_mismatches(self):
        bravo_t = self.tgt / "one.invalid" / "bravo"
        alpha_t = self.tgt / "one.invalid" / "alpha"
        (alpha_t / "new" / "a3").unlink()                               # INBOX short
        (alpha_t / ".Sent" / "cur" / "s1:2,S").rename(alpha_t / ".Sent" / "cur" / "s1:2,")  # flags
        shutil.rmtree(alpha_t / ".Synthsecret")                         # folder missing
        (alpha_t / "subscriptions").write_text("V\t2\n\nSent\n")         # subscription missing
        folder(alpha_t / ".Extra", ["e1:2,S"])                           # target-only folder
        (bravo_t / "dovecot-uidlist").write_text("3 V42 N9\n")          # UIDVALIDITY changed
        (bravo_t / ".Sent" / "dovecot-uidlist").unlink()                # unknown
        (bravo_t / ".Sent" / "new" / "s3").write_bytes(b"synth")        # target extra
        summary, details = compare_trees(self.src, self.tgt)
        self.assertEqual(summary["verdict"], "mismatch")
        expect = {"folders_target_short": 1, "folders_flag_mismatch": 1, "folders_missing_on_target": 1,
                  "accounts_subscriptions_missing": 1, "folders_only_on_target": 1,
                  "folders_uidvalidity_changed": 1, "folders_uidvalidity_unknown": 1,
                  "folders_target_extra": 1, "accounts_with_issues": 2}
        for key, value in expect.items():
            self.assertEqual(summary[key], value, key)
        issues = {(d["account"], i.get("folder"), i["issue"]) for d in details for i in d["issues"]}
        self.assertIn(("alpha@one.invalid", ".Synthsecret", "missing_on_target"), issues)
        self.assertIn(("alpha@one.invalid", "INBOX", "target_short"), issues)
        text = json.dumps(summary)
        for sentinel in synthetic.SENTINELS + ["Synthsecret", "Sent"]:
            self.assertNotIn(sentinel, text)

    def test_missing_account_and_unknowns(self):
        shutil.rmtree(self.tgt / "one.invalid" / "bravo")
        summary, details = compare_trees(self.src, self.tgt)
        self.assertEqual(summary["accounts_missing_on_target"], 1)
        self.assertEqual(details, [{"account": "bravo@one.invalid", "issues": ["missing_on_target"]}])
        for user in ("alpha",):
            (self.tgt / "one.invalid" / user / "subscriptions").unlink()
        only_alpha, _ = compare_trees(self.src, self.tgt, accounts=["ALPHA@one.invalid"])
        self.assertEqual((only_alpha["verdict"], only_alpha["accounts_subscriptions_unknown"]),
                         ("incomplete", 1))

    def test_cli_exit_codes_and_private_details(self):
        run = lambda *a: subprocess.run([sys.executable, str(ROOT / "verify_sync.py"), *map(str, a)],
                                        capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(run("--source-root", self.src, "--target-root", self.tgt).returncode, 0)
        (self.tgt / "one.invalid" / "alpha" / "new" / "a3").unlink()
        out = self.base / "details.json"
        r = run("--source-root", self.src, "--target-root", self.tgt, "--out", out)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(oct(out.stat().st_mode & 0o777), "0o600")
        self.assertEqual(json.loads(out.read_text())["details"][0]["account"], "alpha@one.invalid")
        self.assertNotIn("alpha", r.stdout)
        bad = run("--source-root", str(self.src) + "private", "--target-root", self.tgt)
        self.assertEqual((bad.returncode, bad.stdout), (2, ""))
        self.assertNotIn(self.tmp.name, bad.stderr)


if __name__ == "__main__":
    unittest.main()
