"""Integration tests against a real, isolated Dovecot 2.3 (opt-in: MIAB_LAB_DOVECOT=1, root).

Proves on synthetic accounts: the dsync-server command transport through the
SSH forced-command wrapper, one-way sync keeping destination-only mail,
backup deleting it, message-level verification on real exports, and
Dovecot verifying a preserved SHA512-CRYPT hash, and mailcow's own PHP
verify_hash() (fetched at a pinned commit) accepting doveadm SHA512-CRYPT
hashes as MIAB stores them. It does not prove the full mailcow login path
(Lua passdb, SOGo, force_pw_update, gating); that needs a mailcow lab.
"""
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from lab.dovecot_lab import DovecotLab, available  # noqa: E402
from lab import mailcow_verify  # noqa: E402
from message_verify import compare_dirs, capture_scoped, parse_scoped, compare_account, parse_export, ExportError  # noqa: E402

ENABLED = os.environ.get("MIAB_LAB_DOVECOT") == "1" and available()
WRAPPER = ROOT / "contrib" / "dsync_forced_command.py"


def message(n, folder_hint=""):
    return (f"From: sender{n}@synth.invalid\r\nTo: alpha@one.invalid\r\nSubject: synthetic {n}{folder_hint}\r\n"
            f"Message-ID: <{n}@synth.invalid>\r\nDate: Thu, 10 Dec 2026 12:00:0{n % 10} +0000\r\n\r\nbody {n}\r\n").encode()


@unittest.skipUnless(ENABLED, "set MIAB_LAB_DOVECOT=1 and run as root with Dovecot 2.3 and a vmail user")
class DovecotLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.chmod(cls.tmp.name, 0o755)  # the vmail user must traverse to the synthetic homes
        cls.lab = DovecotLab(Path(cls.tmp.name) / "lab")
        try:
            cls._populate()
        except Exception:
            cls.lab.stop()
            cls.tmp.cleanup()
            raise

    @classmethod
    def _populate(cls):
        hashed = subprocess.run(["doveadm", "pw", "-s", "SHA512-CRYPT", "-p", "synthpass-a"],
                                capture_output=True, text=True, check=True).stdout.strip()
        cls.lab.add_user("src-alpha@one.invalid", hashed)
        cls.lab.add_user("dst-alpha@one.invalid")
        cls.lab.add_user("src-bravo@one.invalid")
        cls.lab.add_user("dst-bravo@one.invalid")
        cls.lab.add_user("dst-fresh@one.invalid", create_maildir=False)
        cls.lab.add_user("dst-inbox@one.invalid")
        cls.lab.add_user("dst-ssh@one.invalid")
        cls.lab.add_user("dst-flags@one.invalid")
        cls.lab.add_user("src-hyb@one.invalid")
        cls.lab.add_user("dst-hyb@one.invalid", create_maildir=False)
        cls.lab.add_user("src-frame@one.invalid")
        cls.lab.add_user("dst-frame@one.invalid")
        cls.lab.start()
        for n in (1, 2, 3):
            cls.lab.deliver("src-alpha@one.invalid", message(n))
        cls.lab.deliver("src-alpha@one.invalid", message(4, " sent"), folder="Sent")
        cls.lab.doveadm("flags", "add", "-u", "src-alpha@one.invalid", "\\Seen \\Flagged", "mailbox", "INBOX", "uid", "1")
        cls.lab.deliver("src-bravo@one.invalid", message(5))
        cls.allow = Path(cls.tmp.name) / "allow.json"
        cls.allow.write_text(json.dumps({"expires": "2099-01-01T00:00:00+00:00",
                                         "accounts": ["src-alpha@one.invalid", "src-hyb@one.invalid", "src-frame@one.invalid"]}))
        os.chmod(cls.allow, 0o600)

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()
        cls.tmp.cleanup()

    def dsync(self, mode, target, source):
        """`doveadm <mode> -R -u target <remote>`: remote = forced-command wrapper, as SSH would run it."""
        remote = ["env", f"SSH_ORIGINAL_COMMAND=doveadm dsync-server -u {source}", sys.executable, str(WRAPPER),
                  "--allowlist", str(self.allow), "--doveadm", "/usr/bin/doveadm",
                  "--doveadm-config", str(self.lab.conf)]
        args = ["sync", "-1", "-R"] if mode == "sync" else ["backup", "-R"]
        return self.lab.doveadm(*args, "-u", target, *remote, check=False)

    def compare(self, src_user, dst_user, mode="exact"):
        d = Path(tempfile.mkdtemp(dir=self.tmp.name))
        (d / "s").mkdir()
        (d / "t").mkdir()
        (d / "s" / "alpha.tsv").write_text(self.lab.export(src_user))
        (d / "t" / "alpha.tsv").write_text(self.lab.export(dst_user))
        return compare_dirs(d / "s", d / "t", mode=mode)[0]

    def test_scoped_capture_real_dovecot(self):
        import hashlib
        src, dst = "src-frame@one.invalid", "dst-frame@one.invalid"
        raw = message(8).replace(b"Message-ID: <8@synth.invalid>\r\n",
                                 b"Message-ID: <8@synth.invalid>\t(comment)\r\n"
                                 b"Message-ID: <duplicate@synth.invalid>\r\n")
        self.lab.deliver(src, raw)
        self.lab.deliver(src, message(7).replace(b"Message-ID: <7@synth.invalid>\r\n", b""))
        with self.assertRaises(ExportError):
            parse_export(self.lab.export(src))
        expected = self.lab.doveadm("-f", "tab", "fetch", "-u", src, "hdr.message-id",
                                    "mailbox", "INBOX", "uid", "1").stdout
        value = expected.split(b"\n", 1)[1][:-1]
        self.assertIn(b"\n", value)
        self.assertIn(b"<duplicate@synth.invalid>", value)
        before = capture_scoped(lambda args: self.lab.doveadm(*args).stdout, src)
        self.assertEqual(before["count"], 2)
        rec = next(r for r in before["records"] if r["uid"] == 1)
        self.assertEqual(rec["message_id_sha256"], hashlib.sha256(value).hexdigest())
        self.assertEqual(self.dsync("sync", dst, src).returncode, 0)
        after = capture_scoped(lambda args: self.lab.doveadm(*args).stdout, dst)
        counts, issues = compare_account(parse_scoped(json.dumps(before)), parse_scoped(json.dumps(after)))
        self.assertEqual(counts["matched_messages"], 2)
        self.assertEqual(counts["extra_on_target"], 0)
        self.assertEqual(issues, [])

    def test_1_sync_through_wrapper_then_semantics(self):
        r = self.dsync("sync", "dst-alpha@one.invalid", "src-alpha@one.invalid")
        self.assertEqual(r.returncode, 0, r.stderr)
        s = self.compare("src-alpha@one.invalid", "dst-alpha@one.invalid")
        self.assertEqual((s["verdict"], s["messages_compared"], s["extra_on_target"]), ("consistent_messages", 4, 0))
        # Destination-only mail survives one-way sync ...
        self.lab.deliver("dst-alpha@one.invalid", message(9, " late"))
        self.assertEqual(self.dsync("sync", "dst-alpha@one.invalid", "src-alpha@one.invalid").returncode, 0)
        s = self.compare("src-alpha@one.invalid", "dst-alpha@one.invalid", mode="incremental")
        self.assertEqual((s["verdict"], s["extra_on_target"]), ("source_messages_present", 1))
        # ... and backup refuses a destination with its own INBOX history (Dovecot 2.3.21:
        # "INBOX can't be deleted"), so once sync -1 has run, never switch to backup.
        self.assertNotEqual(self.dsync("backup", "dst-alpha@one.invalid", "src-alpha@one.invalid").returncode, 0)

    @unittest.skipUnless(os.environ.get("MIAB_LAB_SSH") == "1", "requires the disposable OpenSSH lab")
    def test_sync_over_restricted_ssh(self):
        with tempfile.TemporaryDirectory(prefix="miab-ssh-", dir="/run") as directory:
            work = Path(directory)
            for key in ("host", "client", "untrusted"):
                subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(work / key)],
                               check=True, timeout=10)
            command = shlex.join([sys.executable, str(WRAPPER), "--allowlist", str(self.allow),
                                  "--doveadm-config", str(self.lab.conf)])
            keys = work / "authorized_keys"
            keys.write_text(f'restrict,from="127.0.0.1",command="{command}" '
                            + (work / "client.pub").read_text())
            keys.chmod(0o600)
            with socket.socket() as candidate:
                candidate.bind(("127.0.0.1", 0))
                port = candidate.getsockname()[1]
            for name, key in (("known_hosts", "host"), ("wrong_hosts", "untrusted")):
                public_key = " ".join((work / f"{key}.pub").read_text().split()[:2])
                (work / name).write_text(f"[127.0.0.1]:{port} {public_key}\n")
            config = work / "sshd_config"
            config.write_text(f"""Port {port}
ListenAddress 127.0.0.1
AddressFamily inet
HostKey {work / "host"}
PidFile {work / "sshd.pid"}
AuthorizedKeysFile {keys}
PermitRootLogin forced-commands-only
AllowUsers root
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
DisableForwarding yes
PermitTTY no
""")
            daemon_log = work / "sshd.log"
            daemon = subprocess.Popen(["/usr/sbin/sshd", "-D", "-E", str(daemon_log), "-f", str(config)],
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
            try:
                for _ in range(50):
                    if daemon.poll() is not None:
                        self.fail(daemon_log.read_text())
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    self.fail("isolated sshd did not start")
                ssh = ["ssh", "-F", "/dev/null", "-p", str(port), "-i", str(work / "client"),
                       "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                       "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5"]
                trusted = ssh + ["-o", f"UserKnownHostsFile={work / 'known_hosts'}", "root@127.0.0.1"]
                for remote in (["pwd"], ["doveadm", "dsync-server", "-u", "src-bravo@one.invalid"]):
                    denied = subprocess.run([*trusted, *remote], capture_output=True, timeout=15)
                    self.assertEqual(denied.returncode, 1, denied.stderr)
                    self.assertIn(b"dsync access denied", denied.stderr)
                untrusted = ssh + ["-o", f"UserKnownHostsFile={work / 'wrong_hosts'}", "root@127.0.0.1"]
                denied = subprocess.run([*untrusted, "pwd"], capture_output=True, timeout=15)
                self.assertEqual(denied.returncode, 255, denied.stderr)
                self.assertIn(b"Host key verification failed", denied.stderr)
                sync = subprocess.run(["doveadm", "-c", str(self.lab.conf), "sync", "-1", "-R",
                                       "-u", "dst-ssh@one.invalid", *trusted,
                                       "doveadm", "dsync-server", "-u", "src-alpha@one.invalid"],
                                      capture_output=True, timeout=40)
                self.assertEqual(sync.returncode, 0, sync.stderr)
                result = self.compare("src-alpha@one.invalid", "dst-ssh@one.invalid")
                self.assertEqual((result["verdict"], result["messages_compared"], result["extra_on_target"]),
                                 ("consistent_messages", 4, 0))
            finally:
                if daemon.poll() is None:
                    daemon.terminate()
                daemon.wait(timeout=10)

    def test_1b_backup_only_into_unmaterialized_storage(self):
        # Never-materialized destination storage: backup mirrors the source.
        r = self.dsync("backup", "dst-fresh@one.invalid", "src-alpha@one.invalid")
        self.assertEqual(r.returncode, 0, r.stderr)
        s = self.compare("src-alpha@one.invalid", "dst-fresh@one.invalid")
        self.assertEqual((s["verdict"], s["messages_compared"]), ("consistent_messages", 4))
        # An existing (even empty, auto-created) INBOX makes backup fail; sync -1 works.
        self.lab.doveadm("mailbox", "status", "-u", "dst-inbox@one.invalid", "messages", "INBOX", check=False)
        self.assertNotEqual(self.dsync("backup", "dst-inbox@one.invalid", "src-alpha@one.invalid").returncode, 0)
        self.assertEqual(self.dsync("sync", "dst-inbox@one.invalid", "src-alpha@one.invalid").returncode, 0)
        s = self.compare("src-alpha@one.invalid", "dst-inbox@one.invalid")
        self.assertEqual(s["verdict"], "consistent_messages")

    def test_2_message_level_detects_flag_change(self):
        self.assertEqual(self.dsync("sync", "dst-flags@one.invalid", "src-alpha@one.invalid").returncode, 0)
        self.assertEqual(self.compare("src-alpha@one.invalid", "dst-flags@one.invalid")["verdict"],
                         "consistent_messages")
        self.lab.doveadm("flags", "remove", "-u", "dst-flags@one.invalid", "\\Flagged", "mailbox", "INBOX", "uid", "1")
        s = self.compare("src-alpha@one.invalid", "dst-flags@one.invalid")
        self.assertEqual((s["verdict"], s["flag_mismatch"]), ("mismatch", 1))

    def test_3_wrapper_refuses_unlisted_account(self):
        r = self.dsync("sync", "dst-bravo@one.invalid", "src-bravo@one.invalid")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.lab.export("dst-bravo@one.invalid").strip().count("\n"), 0)

    def test_4_preserved_hash_verifies_in_dovecot(self):
        ok = self.lab.doveadm("auth", "test", "src-alpha@one.invalid", "synthpass-a", check=False)
        bad = self.lab.doveadm("auth", "test", "src-alpha@one.invalid", "wrong-pass", check=False)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertNotEqual(bad.returncode, 0)

    def test_5_hybrid_restore_preseed_then_ssh_catch_up(self):
        import shutil
        src = "src-hyb@one.invalid"
        for n in (11, 12, 13):
            self.lab.deliver(src, message(n))
        self.lab.doveadm("flags", "add", "-u", src, "\\Seen", "mailbox", "INBOX", "uid", "1")
        # "Restored backup": a point-in-time copy of the source Maildir (as MIAB backs up with Dovecot stopped).
        staging = Path(self.tmp.name) / "restore" / "mail" / "mailboxes" / "one.invalid" / "src-hyb"
        shutil.copytree(self.lab.root / "homes" / src / "Maildir", staging)
        subprocess.run(["chown", "-R", f"{self.lab.vmail.pw_uid}:{self.lab.vmail.pw_gid}",
                        str(Path(self.tmp.name) / "restore")], check=True)
        os.chmod(Path(self.tmp.name) / "restore", 0o755)
        # Preseed into never-used storage from the restored copy (backup allowed: planned, isolated).
        r = self.lab.doveadm("backup", "-R", "-u", "dst-hyb@one.invalid", f"maildir:{staging}", check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        # The live source changes after the backup point: new mail, a flag change and an expunge.
        self.lab.deliver(src, message(14))
        self.lab.deliver(src, message(15))
        self.lab.doveadm("flags", "add", "-u", src, "\\Flagged", "mailbox", "INBOX", "uid", "2")
        self.lab.doveadm("expunge", "-u", src, "mailbox", "INBOX", "uid", "3")
        # Catch-up over the SSH-shaped transport with one-way sync.
        self.assertEqual(self.dsync("sync", "dst-hyb@one.invalid", src).returncode, 0)
        s = self.compare(src, "dst-hyb@one.invalid")
        self.assertEqual((s["verdict"], s["messages_compared"], s["extra_on_target"], s["uid_changed"]),
                         ("consistent_messages", 4, 0, 0))

    def test_6_mailcow_verify_hash_accepts_miab_sha512_crypt(self):
        if not mailcow_verify.php_available():
            self.skipTest("php-cli not installed")
        script = mailcow_verify.build_verifier(self.tmp.name)
        for extra in ([], ["-r", "10000"]):  # MIAB default, and an explicit rounds= variant
            hashed = subprocess.run(["doveadm", "pw", "-s", "SHA512-CRYPT", *extra, "-p", "synthpass-m"],
                                    capture_output=True, text=True, check=True).stdout.strip()
            self.assertTrue(hashed.startswith("{SHA512-CRYPT}$6$"))
            self.assertTrue(mailcow_verify.verify(script, hashed, "synthpass-m"), extra)
            self.assertFalse(mailcow_verify.verify(script, hashed, "wrong-pass"), extra)
        self.assertFalse(mailcow_verify.verify(script, "{UNKNOWN}abc", "synthpass-m"))


if __name__ == "__main__":
    unittest.main()
