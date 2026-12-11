"""Offline checks of the mailcow-stack lab harness (the lab itself runs on a disposable CI runner)."""
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from hash_import import HASH_PATTERNS
from lab.mailcow_stack import DOMAIN, HOST, Lab

HASH_RE = HASH_PATTERNS["SHA512-CRYPT"]


class HarnessTests(unittest.TestCase):
    def test_alias_routing_checks_same_local_part_by_message_id(self):
        lab = Lab(".", {})
        with (mock.patch.object(lab, "post", return_value={"type": "success"}),
              mock.patch.object(lab, "tls"),
              mock.patch("lab.mailcow_stack.smtplib.SMTP") as smtp,
              mock.patch("lab.mailcow_stack.imaplib.IMAP4") as imap):
            sender = smtp.return_value.__enter__.return_value
            sender.send_message.return_value = {}
            receiver = imap.return_value.__enter__.return_value
            receiver.select.return_value = ("OK", [b"1"])
            receiver.search.return_value = ("OK", [b"1"])
            lab.alias_routing()
            message, = sender.send_message.call_args.args
            self.assertEqual(sender.send_message.call_args.kwargs["to_addrs"], ["open@alias.example.invalid"])
            receiver.login.assert_called_once_with(f"open@{DOMAIN}", lab.pw["open"])
            receiver.search.assert_called_once_with(None, "HEADER", "Message-ID", f'"{message["Message-ID"]}"')
            self.assertEqual(len(lab.report["checks"]), 3)
            self.assertTrue(all(item["pass"] for item in lab.report["checks"]))

    def test_hash_pattern_is_the_sql_guard(self):
        good = "{SHA512-CRYPT}$6$abcdefgh$" + "A" * 86
        self.assertTrue(HASH_RE.fullmatch(good))
        self.assertTrue(HASH_RE.fullmatch("{SHA512-CRYPT}$6$rounds=10000$abcdefgh$" + "b" * 86))
        for bad in (good + "'; DROP TABLE mailbox; --", good.replace("A", "'", 1), "{PLAIN}x",
                    "{SHA512-CRYPT}$6$abc$short"):
            self.assertFalse(HASH_RE.fullmatch(bad), bad)

    def test_redaction_covers_generated_and_config_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            lab = Lab(d, {})
            (Path(d) / "mailcow").mkdir()
            (Path(d) / "mailcow" / "mailcow.conf").write_text("DBROOT=rootsynth123\nDBPASS=dbsynth456\n")
            text = f"exec -e MYSQL_PWD=rootsynth123 {lab.api_key} {lab.pw['new']} dbsynth456"
            self.assertNotIn("synth", lab.redact(text))
            self.assertNotIn(lab.pw["new"], lab.redact(text))

    def test_lab_names_only(self):
        self.assertTrue(HOST.endswith(".test"))


if __name__ == "__main__":
    unittest.main()
