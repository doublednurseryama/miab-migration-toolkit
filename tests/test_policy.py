"""Credential policy: protocol gating set and mailcow shared mailboxes (source-read mailcow facts)."""
import json
from pathlib import Path
import tempfile
import unittest

from policy import GATED_PROTOCOLS, PolicyError, credential_plan, load_policy

DOC = frozenset({"SHA512-CRYPT"})


class PolicyTests(unittest.TestCase):
    def load(self, data):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        p = Path(d.name) / "policy.json"
        p.write_text(json.dumps(data))
        return load_policy(p)

    def test_human_gates_every_service_user_login_checks(self):
        params, status, reason = credential_plan(load_policy(), "a@one.invalid", "SHA512-CRYPT", DOC, DOC)
        # mailcow user_login checks <service>_access for IMAP, POP3, SMTP, SIEVE (Dovecot) and DAV, EAS (sogo-auth)
        self.assertEqual(set(GATED_PROTOCOLS), {f"{s}_access" for s in ("imap", "pop3", "smtp", "sieve", "dav", "eas")})
        for proto in GATED_PROTOCOLS:
            self.assertEqual(params[proto], 0)
        self.assertEqual((params["force_pw_update"], params["protocol_gate"], status),
                         (1, "enable_after_confirmed_password_change", "proposed"))
        # Webmail is locked during staging by default (owner decision 2026-12-11); lab P5 showed it opens
        # after the forced change but before release otherwise.
        self.assertEqual((params["sogo_access"], params["webmail_gate"]), (0, "enable_at_release"))

    def test_webmail_mode_is_selectable_per_class_and_account(self):
        pol = self.load({"classes": {"human": {"webmail_during_staging": "open"}},
                         "accounts": {"b@one.invalid": {"class": "human", "webmail_during_staging": "locked"}}})
        a, _, _ = credential_plan(pol, "a@one.invalid", "SHA512-CRYPT", DOC, DOC)
        b, _, _ = credential_plan(pol, "b@one.invalid", "SHA512-CRYPT", DOC, DOC)
        self.assertEqual((a["sogo_access"], a["webmail_gate"]), (1, "open_during_staging"))
        self.assertEqual((b["sogo_access"], b["webmail_gate"]), (0, "enable_at_release"))
        svc, _, _ = credential_plan(self.load({"accounts": {"s@one.invalid": "service"}}), "s@one.invalid",
                                    "SHA512-CRYPT", DOC, DOC)
        self.assertEqual(svc["sogo_access"], 0)  # every class defaults to locked
        for bad in ("closed", True, None):
            with self.assertRaises(PolicyError):
                self.load({"classes": {"human": {"webmail_during_staging": bad}}})

    def test_shared_no_login_mailbox_has_no_webmail_flag(self):
        pol = self.load({"accounts": {"s@one.invalid": {"class": "shared", "mailcow_shared": True}}})
        params, _, _ = credential_plan(pol, "s@one.invalid", "SHA512-CRYPT", DOC, DOC)
        self.assertNotIn("sogo_access", params)
        self.assertNotIn("webmail_gate", params)

    def test_gating_can_be_switched_off(self):
        pol = self.load({"classes": {"human": {"gate_protocols_until_changed": False}}})
        params, _, _ = credential_plan(pol, "a@one.invalid", "SHA512-CRYPT", DOC, DOC)
        self.assertNotIn("imap_access", params)

    def test_mailcow_shared_mailbox(self):
        pol = self.load({"accounts": {"box@one.invalid": {"class": "shared", "mailcow_shared": True},
                                      "ref@one.invalid": {"class": "shared", "mailcow_shared": True,
                                                          "members_ref": "private"},
                                      "rot@one.invalid": "shared"}})
        params, status, reason = credential_plan(pol, "box@one.invalid", "SHA512-CRYPT", DOC, DOC)
        self.assertEqual((params["shared"], params["force_pw_update"], params["credential"], status, reason),
                         (1, 0, "mailcow_shared_no_login", "needs_decision", "shared_mailbox_requires_member_mapping"))
        self.assertNotIn("imap_access", params)
        params, status, _ = credential_plan(pol, "ref@one.invalid", "SHA512-CRYPT", DOC, DOC)
        self.assertEqual((status, params["members_ref"]), ("needs_verification", "PRIVATE_REFERENCE_RECORDED"))
        self.assertNotIn("private", json.dumps(params).replace("PRIVATE", ""))
        params, status, reason = credential_plan(pol, "rot@one.invalid", "SHA512-CRYPT", DOC, DOC)
        self.assertEqual((params["credential"], reason), ("coordinated_rotation",
                                                          "service_account_requires_coordinated_rotation"))
        pol = self.load({"default_class": "shared", "classes": {"shared": {"mailcow_shared": True}}})
        self.assertEqual(credential_plan(pol, "x@one.invalid", None, DOC, DOC)[0]["shared"], 1)


if __name__ == "__main__":
    unittest.main()
