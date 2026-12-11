"""Offline checks of the mailcow-stack lab harness (the lab itself runs on a disposable CI runner)."""
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from hash_import import HASH_PATTERNS
from lab.mailcow_stack import HOST, Lab

HASH_RE = HASH_PATTERNS["SHA512-CRYPT"]


class HarnessTests(unittest.TestCase):
    def test_eas_requires_capability_headers_and_distinguishes_denial(self):
        lab = Lab(".", {})
        for status, headers, want in (
            (200, {"MS-ASProtocolVersions": "14.1", "MS-ASProtocolCommands": "Sync,FolderSync"}, "ok"),
            (200, {"MS-ASProtocolVersions": "14.1"}, "error"),
            (401, {}, "refused"),
            (302, {"Location": "https://elsewhere.example.invalid/"}, "error"),
            (403, {}, "error"),
            (503, {}, "error"),
        ):
            with (self.subTest(status=status, headers=headers), mock.patch.object(lab, "tls"),
                  mock.patch("lab.mailcow_stack.http.client.HTTPSConnection") as factory):
                client = factory.return_value
                client.getresponse.return_value.status = status
                client.getresponse.return_value.getheader.side_effect = headers.get
                self.assertEqual(lab.eas("account@example.invalid", "synthetic")[0], want)
                client.request.assert_called_once()
                self.assertEqual(client.request.call_args.args, ("OPTIONS", "/Microsoft-Server-ActiveSync"))
                client.close.assert_called_once()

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
