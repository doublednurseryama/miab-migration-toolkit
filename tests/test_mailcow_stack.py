"""Offline checks of the mailcow-stack lab harness (the lab itself runs on a disposable CI runner)."""
from pathlib import Path
import tempfile
import unittest
from urllib.request import Request
from urllib.parse import parse_qs

from hash_import import HASH_PATTERNS
from lab.mailcow_stack import HOST, Lab, LabWebRedirect, sogo_login_form, sogo_web_result

HASH_RE = HASH_PATTERNS["SHA512-CRYPT"]


class HarnessTests(unittest.TestCase):
    def test_sogo_login_form_supports_the_pinned_public_template(self):
        form = '<form><input name="login_user"><input name="pass_user"></form>'
        fields = parse_qs(sogo_login_form(form, "account@example.invalid", "synthetic").decode())
        self.assertEqual(fields, {"login_user": ["account@example.invalid"], "pass_user": ["synthetic"]})
        with self.assertRaises(ValueError):
            sogo_login_form("<h1>maintenance</h1>", "account@example.invalid", "synthetic")

    def test_sogo_success_requires_authenticated_module_for_expected_user(self):
        user = "account@example.invalid"
        root = f"https://{HOST}"
        authorized = [("/sogo-auth.php", "/SOGo/so/")]
        for path, hops, outcome in (
            ("/SOGo/so/account%40example.invalid/Mail", authorized, "ok"),
            ("/SOGo/so/another%40example.invalid/Mail", authorized, "error"),
            ("/SOGo/", authorized, "error"),
            ("/SOGo/so/account%40example.invalid/Mail", [], "error"),
            ("/", [("/sogo-auth.php", "/")], "refused"),
        ):
            with self.subTest(path=path, hops=hops):
                self.assertEqual(sogo_web_result(user, 200, root + path, "text/html", hops)[0], outcome)

    def test_sogo_redirect_refuses_foreign_origin(self):
        handler = LabWebRedirect()
        for url in ("http://" + HOST, "https://elsewhere.example.invalid"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                handler.redirect_request(Request(f"https://{HOST}/"), None, 302, "", {}, url)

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
