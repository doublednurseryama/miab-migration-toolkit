"""Message-level verification and dsync transport/forced-command logic (no Dovecot needed)."""
from contextlib import redirect_stdout
import datetime
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from message_verify import ExportError, compare_dirs, main, parse_export
import synthetic

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "contrib"))
import dsync_forced_command as fc  # noqa: E402

HEADER = "mailbox\tuid\tguid\tsize.virtual\tflags\thdr.message-id\n"
SRC = HEADER + ("INBOX\t1\tg1\t100\t\\Seen \\Recent\t<1@synth.invalid>\n"
                "INBOX\t2\tg2\t200\t\t<2@synth.invalid>\n"
                "Sent\t1\tg3\t300\t\\Seen\t<3@synth.invalid>\n"
                "Sent\t2\tg4\t50\t\\Seen\t<4@synth.invalid>\n")


class MessageVerifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.src, self.tgt = Path(self.tmp.name) / "src", Path(self.tmp.name) / "tgt"
        self.src.mkdir()
        self.tgt.mkdir()
        (self.src / "alpha@one.invalid.tsv").write_text(SRC)

    def test_identical(self):
        (self.tgt / "alpha@one.invalid.tsv").write_text(SRC.replace(" \\Recent", ""))
        summary, details = compare_dirs(self.src, self.tgt)
        self.assertEqual((summary["verdict"], summary["messages_compared"]), ("consistent_messages", 4))

    def test_requested_source_export_missing(self):
        (self.tgt / "alpha@one.invalid.tsv").write_text(SRC)
        missing = "bravo@one.invalid"
        (self.tgt / f"{missing}.tsv").write_text(HEADER)
        for accounts, expected_messages in (([missing], 0), (["alpha@one.invalid", missing], 4)):
            with self.subTest(accounts=accounts):
                summary, details = compare_dirs(self.src, self.tgt, accounts)
                self.assertEqual(summary["verdict"], "mismatch")
                self.assertEqual(summary["accounts_missing_export_on_source"], 1)
                self.assertEqual(summary["messages_compared"], expected_messages)
                self.assertNotIn(missing, json.dumps(summary))
                self.assertEqual(details, [{"account": missing,
                                            "issues": [{"issue": "source_export_missing"}]}])
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = main(["--source-dir", str(self.src), "--target-dir", str(self.tgt),
                           "--account", "ALPHA@ONE.INVALID", "--account", missing])
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(stdout.getvalue())["verdict"], "mismatch")

    def test_mismatches(self):
        tgt = HEADER + ("INBOX\t1\tg1\t100\t\t<1@synth.invalid>\n"           # flag lost
                        "INBOX\t7\tg2\t200\t\t<2@synth.invalid>\n"           # uid changed, same guid
                        "Sent\t1\tg3\t301\t\\Seen\t<3@synth.invalid>\n"      # size differs
                        "Sent\t9\tgX\t10\t\t<x@synth.invalid>\n")            # extra; Sent/2 missing
        (self.tgt / "alpha@one.invalid.tsv").write_text(tgt)
        (self.src / "bravo@one.invalid.tsv").write_text(HEADER)
        summary, details = compare_dirs(self.src, self.tgt)
        expect = {"verdict": "mismatch", "flag_mismatch": 1, "uid_changed": 1, "size_mismatch": 1,
                  "missing_on_target": 1, "extra_on_target": 1, "accounts_missing_export_on_target": 1}
        for k, v in expect.items():
            self.assertEqual(summary[k], v, k)
        text = json.dumps(summary)
        for sentinel in synthetic.SENTINELS + ["Sent", "<1@"]:
            self.assertNotIn(sentinel, text)

    def test_bad_exports(self):
        for bad in ("mailbox\tuid\n", HEADER + "INBOX\tx\tg\t1\t\t\n", HEADER + "INBOX\t1\tg\t1\n",
                    HEADER + "INBOX\t1\tg\t1\t\t\nINBOX\t1\tg\t1\t\t\n"):
            with self.assertRaises(ExportError):
                parse_export(bad)
        (self.tgt / "alpha@one.invalid.tsv").write_text("garbage\n")
        self.assertEqual(compare_dirs(self.src, self.tgt)[0]["accounts_unparseable_export"], 1)


class ForcedCommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.allow = Path(self.tmp.name) / "allow.json"
        self.write({"expires": "2030-01-01T00:00:00+00:00", "accounts": ["alpha@one.invalid"]})

    def write(self, data, mode=0o600):
        self.allow.write_text(json.dumps(data))
        os.chmod(self.allow, mode)

    def test_allowed_forms(self):
        for cmd in ("doveadm dsync-server -u alpha@one.invalid", "doveadm dsync-server -uALPHA@one.invalid -U"):
            self.assertEqual(fc.authorize(cmd, self.allow), "alpha@one.invalid")

    def test_refusals(self):
        for cmd in ("", "doveadm dsync-server -u bravo@one.invalid", "doveadm backup -u alpha@one.invalid",
                    "doveadm dsync-server -u alpha@one.invalid; rm -rf /", "doveadm dsync-server -u $(id)",
                    "sh -c 'doveadm dsync-server -u alpha@one.invalid'", "doveadm dsync-server -u alpha",
                    "doveadm dsync-server -u alpha@one.invalid -x"):
            with self.assertRaises(fc.Denied, msg=cmd):
                fc.authorize(cmd, self.allow)
        self.write({"expires": "2020-01-01T00:00:00+00:00", "accounts": ["alpha@one.invalid"]})
        with self.assertRaises(fc.Denied):
            fc.authorize("doveadm dsync-server -u alpha@one.invalid", self.allow)
        self.write({"expires": "2030-01-01T00:00:00", "accounts": ["alpha@one.invalid"]})
        with self.assertRaises(fc.Denied):
            fc.authorize("doveadm dsync-server -u alpha@one.invalid", self.allow)
        self.write({"expires": "2030-01-01T00:00:00+00:00", "accounts": ["alpha@one.invalid"]}, mode=0o666)
        with self.assertRaises(fc.Denied):
            fc.authorize("doveadm dsync-server -u alpha@one.invalid", self.allow)

    def test_main_denies_without_exec(self):
        os.environ["SSH_ORIGINAL_COMMAND"] = "doveadm dsync-server -u bravo@one.invalid"
        self.addCleanup(os.environ.pop, "SSH_ORIGINAL_COMMAND", None)
        self.assertEqual(fc.main(["--allowlist", str(self.allow), "--doveadm", "/bin/false"]), 1)
        self.assertEqual(fc.main(["--allowlist", str(self.allow), "--doveadm", "/bin/false", "extra", "args"]), 1)


class TransportTests(unittest.TestCase):
    def test_transport_templates(self):
        from sync_plan import TRANSPORTS, _phase
        p = _phase("final", "dsync_sync_one_way")
        self.assertEqual(p["transport"], "ssh-dsync")
        self.assertIn("doveadm sync -1 -R -u {ACCOUNT} ssh", p["command_template"])
        self.assertIn("StrictHostKeyChecking=yes", p["command_template"])
        self.assertTrue(p["command_template"].endswith("doveadm dsync-server -u {ACCOUNT}"))
        self.assertIn("maildir:{STAGING_ROOT}", _phase("final", "dsync_sync_one_way", "staged-maildir")["command_template"])
        for templates in TRANSPORTS.values():
            self.assertTrue(templates["dsync_backup"].startswith("doveadm backup -R"))


if __name__ == "__main__":
    unittest.main()
