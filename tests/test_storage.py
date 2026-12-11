"""Mail storage and Sieve inventory on a synthetic Maildir++ tree."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from compat import report
from storage_inventory import sieve_features, storage_inventory
import synthetic

ROOT = Path(__file__).resolve().parent.parent


def maildir(path, cur=0, new=0, tmp=0, size=10):
    for sub, n in (("cur", cur), ("new", new), ("tmp", tmp)):
        (path / sub).mkdir(parents=True, exist_ok=True)
        for i in range(n):
            (path / sub / f"synth{i}.msg:2,S").write_bytes(b"x" * size)


def make_tree(base):
    mail, sieve = base / "mailboxes", base / "sieve"
    alpha = mail / "one.invalid" / "alpha"
    maildir(alpha, cur=3, new=1, size=100)
    maildir(alpha / ".Sent", cur=2, size=50)
    maildir(alpha / ".Synthsecretfolder", new=1, size=7)
    (alpha / "dovecot-uidlist").write_text("synth")
    (alpha / "subscriptions").write_text("Synthsecretfolder\n")
    (alpha / "maildirsize").write_text("0S\n")
    bravo = mail / "one.invalid" / "bravo"
    maildir(bravo, cur=1, tmp=2, size=10)
    outside = base / "outside-secret.txt"
    outside.write_text("synth outside")
    os.symlink(outside, bravo / "cur" / "synthlink")
    os.symlink(outside, mail / "one.invalid" / "linked-account")
    (mail / "two.invalid" / "notamaildir").mkdir(parents=True)
    (mail / "stray-file").write_text("synth")

    (sieve / "global_before").mkdir(parents=True)
    (sieve / "global_before" / "spam.sieve").write_text('require "fileinto";')
    (sieve / "global_after").mkdir()
    (sieve / "one.invalid" / "alpha").mkdir(parents=True)
    (sieve / "one.invalid" / "alpha" / "synthrules.sieve").write_text(
        '# redirect "synthcomment@one.invalid";\n'
        'require ["fileinto", "VACATION", "x-synthcustom"];\n'
        'if header :contains "subject" "redirect me" { fileinto "Synthsecretfolder"; }\n'
        'vacation text:\nsynth away, will redirect later\n.\n;\n')
    os.symlink("alpha/synthrules.sieve", sieve / "one.invalid" / "alpha.sieve")
    (sieve / "one.invalid" / "bravo").mkdir()
    (sieve / "one.invalid" / "bravo" / "fwd.sieve").write_text(
        '/* synth */ require "copy";\nredirect :copy "synthdest@two.invalid";\n')
    os.symlink("bravo/fwd.sieve", sieve / "one.invalid" / "bravo.sieve")
    os.symlink("missing.sieve", sieve / "one.invalid" / "charlie.sieve")
    os.symlink(outside, sieve / "one.invalid" / "delta.sieve")
    return mail, sieve


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.mail, self.sieve = make_tree(self.base)

    def assertNoLeak(self, text):
        for sentinel in synthetic.SENTINELS + ["Synthsecretfolder", "outside-secret", "spam.sieve"]:
            self.assertNotIn(sentinel, text)

    def test_storage_totals(self):
        r = storage_inventory(self.mail)
        self.assertEqual(r["maildir_accounts"], 2)
        self.assertEqual(r["messages"], 3 + 1 + 2 + 1 + 1)
        self.assertEqual(r["message_bytes"], 400 + 100 + 7 + 10)
        self.assertEqual(r["folders"], 4)
        self.assertEqual(r["account_size_buckets"], {"lt_100MiB": 2})
        self.assertEqual(r["accounts_with_tmp_files"], 1)
        self.assertEqual(r["accounts_without_uidlist"], 1)
        self.assertEqual(r["accounts_without_subscriptions"], 1)
        self.assertEqual(r["directories_without_maildir"], 1)
        self.assertEqual(r["non_directory_entries"], 1)
        self.assertEqual(r["symlinks_skipped"], 2)
        self.assertIsNone(r["sieve"])
        self.assertFalse(r["migration_ready"])
        self.assertNoLeak(json.dumps(r))

    def test_sieve(self):
        s = storage_inventory(self.mail, self.sieve)["sieve"]
        self.assertEqual(s["accounts_with_active_script"], 2)
        self.assertEqual(s["personal_script_files"], 2)
        self.assertEqual((s["global_before_scripts"], s["global_after_scripts"]), (1, 0))
        self.assertEqual(s["scripts_using_redirect"], 1)
        self.assertEqual(s["required_extension_counts"],
                         {"copy": 1, "fileinto": 1, "other": 1, "vacation": 1})
        self.assertEqual(s["active_links_outside_root_or_dangling"], 2)
        self.assertNoLeak(json.dumps(s))

    def test_sieve_features_heuristic(self):
        labels, redirect = sieve_features('require ["Fileinto","x"]; # redirect\nkeep;')
        self.assertEqual((labels, redirect), ({"fileinto", "other"}, False))
        self.assertTrue(sieve_features('if true { redirect "a@b.invalid"; }')[1])

    def test_read_only(self):
        def digest():
            out = {}
            for p in sorted(self.base.rglob("*")):
                if p.is_file() and not p.is_symlink():
                    st = p.stat()
                    out[str(p)] = (hashlib.sha256(p.read_bytes()).hexdigest(), st.st_mtime_ns)
            return out
        before = digest()
        storage_inventory(self.mail, self.sieve)
        self.assertEqual(before, digest())

    def test_cli(self):
        r = subprocess.run([sys.executable, str(ROOT / "storage_inventory.py"), "--mailboxes-root",
                            str(self.mail), "--sieve-root", str(self.sieve)],
                           capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), storage_inventory(self.mail, self.sieve))
        self.assertNoLeak(r.stdout)
        bad = subprocess.run([sys.executable, str(ROOT / "storage_inventory.py"), "--mailboxes-root",
                              str(self.mail) + "private"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual((bad.returncode, bad.stdout), (2, ""))
        self.assertNotIn(self.tmp.name, bad.stderr)

    def test_compat_storage_checks(self):
        db = synthetic.make_miab(self.base / "users.sqlite")
        api = synthetic.make_target(self.base / "api")
        out = report(db, api, self.mail, self.sieve)
        c = {x["check"]: x for x in out["checks"]}
        self.assertEqual(c["mail_storage"]["messages"], 8)
        self.assertEqual(c["in_flight_deliveries"]["accounts"], 1)
        self.assertEqual(c["storage_anomalies"]["status"], "decision_required")
        self.assertEqual(c["sieve_filters"]["status"], "decision_required")
        self.assertEqual(c["sieve_filters"]["redirecting_scripts"], 1)
        self.assertEqual(c["global_sieve_scripts"]["count"], 1)
        self.assertEqual(out["storage"]["maildir_accounts"], 2)
        self.assertNoLeak(json.dumps(out))
        no_sieve = {x["check"]: x for x in report(db, api, self.mail)["checks"]}
        self.assertEqual(no_sieve["sieve_filters"]["status"], "unknown")
        self.assertNotIn("sieve_filters", {x["check"] for x in report(db, api)["checks"]})


if __name__ == "__main__":
    unittest.main()
