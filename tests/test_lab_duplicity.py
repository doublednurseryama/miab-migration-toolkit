"""Integration tests with real Duplicity and GnuPG on synthetic MIAB-style backups (opt-in).

MIAB_LAB_DUPLICITY=1 (optional MIAB_LAB_DUPLICITY_CMD) runs the backup/restore tests; no root needed.
With MIAB_LAB_DOVECOT=1 as root as well, the restored copy is imported through a real Dovecot and
compared message by message with the source at the backup point, then caught up with one-way sync.

Proves on synthetic data only: MIAB-equivalent encrypted full + incremental backups, the names-only
chain check on a real chain, the key recovery test, refusal with a wrong key (no partial plaintext
left), point-in-time restores, the restored users.sqlite feeding the inventory, and import of a
restored Maildir. It does not prove anything about real backups, remote backends or mailcow.
"""
import datetime
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from lab import duplicity_lab  # noqa: E402
from lab.dovecot_lab import DovecotLab, available as dovecot_available  # noqa: E402
import duplicity_chain  # noqa: E402
import inventory  # noqa: E402
from message_verify import compare_dirs  # noqa: E402
import restore_stage  # noqa: E402
import synthetic  # noqa: E402

ENABLED = os.environ.get("MIAB_LAB_DUPLICITY") == "1" and duplicity_lab.available()
WITH_DOVECOT = ENABLED and os.environ.get("MIAB_LAB_DOVECOT") == "1" and dovecot_available()
KEY = "synthetic-lab-passphrase-" + "z" * 44


def message(n):
    return (f"From: sender{n}@synth.invalid\r\nTo: alpha@one.invalid\r\nSubject: synthetic {n}\r\n"
            f"Message-ID: <{n}@synth.invalid>\r\nDate: Fri, 11 Dec 2026 12:00:0{n % 10} +0000\r\n\r\n"
            f"body {n}\r\n").encode()


def maildir_message(folder, n, flags=""):
    name = f"{1765450000 + n}.M{n}P1.synth" + (f":2,{flags}" if flags else "")
    (folder / ("cur" if flags else "new") / name).write_bytes(message(n))


@unittest.skipUnless(ENABLED, "set MIAB_LAB_DUPLICITY=1 with Duplicity and GnuPG installed")
class DuplicityLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        os.chmod(d, 0o755)
        cls.storage = d / "user-data"
        mail = cls.storage / "mail"
        cls.alpha = mail / "mailboxes" / "one.invalid" / "alpha"
        for sub in ("cur", "new", "tmp"):
            (cls.alpha / sub).mkdir(parents=True)
        synthetic.make_miab(mail / "users.sqlite")
        (cls.storage / "mailinabox.version").write_text("68\n")
        (cls.storage / "backup").mkdir()
        cls.key = cls.storage / "backup" / "secret_key.txt"
        cls.key.write_text(KEY + "\n")
        os.chmod(cls.key, 0o600)
        maildir_message(cls.alpha, 1, "S")
        cls.target = d / "target"
        cls.cache = d / "cache"
        r = duplicity_lab.backup(cls.storage, cls.target, KEY, True, cls.cache)
        assert r.returncode == 0, r.stderr
        time.sleep(2)  # distinct restore-point timestamps
        maildir_message(cls.alpha, 2)
        r = duplicity_lab.backup(cls.storage, cls.target, KEY, False, cls.cache)
        assert r.returncode == 0, r.stderr
        cls.chain = duplicity_chain.analyze([p.name for p in cls.target.iterdir()])
        cls.url = f"file://{cls.target}"

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def staging(self, name):
        return Path(self.tmp.name) / "staging" / name

    def restore(self, point, path, name, key=None):
        self.staging(name).parent.mkdir(exist_ok=True)
        return restore_stage.restore(self.url, key or self.key, point, path, self.staging(name),
                                     duplicity_lab.command(), execute=True, timeout=600)

    def test_1_real_chain_names(self):
        c = self.chain
        self.assertEqual((c["full_sets"], c["incremental_sets"], c["chains"], c["problems"]), (1, 1, 1, {}))
        self.assertTrue(c["encrypted_names_only"])
        self.assertEqual(len(c["restore_points"]), 2)
        self.assertEqual(c["unrecognized_names"], 0)
        # The backup excluded backup/ (the key never enters the backup).
        listing = subprocess.run([*duplicity_lab.command(), "list-current-files", "--archive-dir",
                                  str(Path(self.tmp.name) / "cache"), self.url], capture_output=True, text=True,
                                 env={"PATH": os.environ["PATH"], "PASSPHRASE": KEY, "HOME": self.tmp.name})
        self.assertEqual(listing.returncode, 0, listing.stderr)
        self.assertNotIn("secret_key.txt", listing.stdout)

    def test_2_key_recovery_test_and_wrong_key(self):
        r = self.restore(self.chain["restore_points"][0], "mailinabox.version", "key")
        self.assertEqual((r["result"], r["restored"]["key_test"]), ("ok", "pass"))
        wrong = Path(self.tmp.name) / "wrong_key.txt"
        wrong.write_text("w" * 60 + "\n")
        os.chmod(wrong, 0o600)
        r = self.restore(self.chain["restore_points"][-1], "mail/mailboxes", "wrong", key=wrong)
        self.assertEqual((r["result"], r["staging_removed"]), ("failed", True))
        self.assertNotEqual(r["duplicity_exit"], 0)
        self.assertFalse(self.staging("wrong").exists())

    def test_3_point_in_time_restores(self):
        first, last = self.chain["restore_points"][0], self.chain["restore_points"][-1]
        a = self.restore(first, "mail/mailboxes", "first")
        b = self.restore(last, "mail/mailboxes", "last")
        self.assertEqual((a["result"], b["result"]), ("ok", "ok"))
        self.assertEqual((a["restored"]["files"], b["restored"]["files"]), (1, 2))
        restored = self.staging("last") / "mailboxes" / "one.invalid" / "alpha"
        self.assertEqual(sorted(p.name for p in (restored / "cur").iterdir()),
                         sorted(p.name for p in (self.alpha / "cur").iterdir()))  # flags in names survive

    def test_4_restored_users_sqlite_feeds_inventory(self):
        r = self.restore(self.chain["restore_points"][-1], "mail/users.sqlite", "db")
        self.assertEqual(r["result"], "ok")
        restored = inventory.inventory(self.staging("db") / "users.sqlite")
        original = inventory.inventory(self.storage / "mail" / "users.sqlite")
        self.assertEqual(restored, original)

    @unittest.skipUnless(WITH_DOVECOT, "also set MIAB_LAB_DOVECOT=1 and run as root with Dovecot 2.3")
    def test_5_restore_import_verify_then_catch_up(self):
        root = Path(tempfile.mkdtemp(dir=self.tmp.name))
        os.chmod(root, 0o755)
        lab = DovecotLab(root / "lab")
        src, dst = "src-dup@one.invalid", "dst-dup@one.invalid"
        lab.add_user(src)
        lab.add_user(dst, create_maildir=False)
        lab.start()
        try:
            for n in (21, 22, 23):
                lab.deliver(src, message(n))
            lab.doveadm("flags", "add", "-u", src, "\\Seen \\Answered", "mailbox", "INBOX", "uid", "2")
            lab.doveadm("mailbox", "create", "-u", src, "Archive")
            lab.deliver(src, message(24), folder="Archive")
            # A MIAB-layout STORAGE_ROOT holding this mailbox, backed up as MIAB does (services idle).
            storage = root / "user-data"
            shutil.copytree(lab.root / "homes" / src / "Maildir", storage / "mail" / "mailboxes" / "one.invalid" / "dup")
            (storage / "backup").mkdir()
            at_backup = lab.export(src)
            r = duplicity_lab.backup(storage, root / "target", KEY, True, root / "cache")
            self.assertEqual(r.returncode, 0, r.stderr)
            point = duplicity_chain.analyze([p.name for p in (root / "target").iterdir()])["latest_restore_point"]
            staging = root / "staging"
            res = restore_stage.restore(f"file://{root / 'target'}", self.key, point, "mail/mailboxes", staging,
                                        duplicity_lab.command(), execute=True, timeout=600)
            self.assertEqual(res["result"], "ok")
            restored = staging / "mailboxes" / "one.invalid" / "dup"
            subprocess.run(["chown", "-R", f"{lab.vmail.pw_uid}:{lab.vmail.pw_gid}", str(staging)], check=True)
            os.chmod(root, 0o755)
            # Import through Dovecot into never-used storage (backup allowed only there).
            r = lab.doveadm("backup", "-R", "-u", dst, f"maildir:{restored}", check=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            s = self._compare(root, at_backup, lab.export(dst))
            self.assertEqual((s["verdict"], s["messages_compared"], s["uid_changed"]), ("consistent_messages", 4, 0))
            # The live source moves on; a one-way sync catches up (direct here; SSH transport proven elsewhere).
            lab.deliver(src, message(25))
            lab.doveadm("expunge", "-u", src, "mailbox", "INBOX", "uid", "1")
            r = lab.doveadm("sync", "-1", "-R", "-u", dst, "doveadm", "-c", str(lab.conf), "dsync-server",
                            "-u", src, check=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            s = self._compare(root, lab.export(src), lab.export(dst))
            self.assertEqual((s["verdict"], s["messages_compared"], s["extra_on_target"]),
                             ("consistent_messages", 4, 0))
        finally:
            lab.stop()
            shutil.rmtree(root / "staging", ignore_errors=True)

    def _compare(self, root, source_tsv, target_tsv):
        d = Path(tempfile.mkdtemp(dir=root))
        (d / "s").mkdir()
        (d / "t").mkdir()
        (d / "s" / "dup.tsv").write_text(source_tsv)
        (d / "t" / "dup.tsv").write_text(target_tsv)
        return compare_dirs(d / "s", d / "t")[0]


if __name__ == "__main__":
    unittest.main()
