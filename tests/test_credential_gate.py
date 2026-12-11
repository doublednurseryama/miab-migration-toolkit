"""Forced-change gate status from a saved mailbox capture (offline)."""
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

import credential_gate
import miabmig
from policy import GATED_PROTOCOLS
import synthetic

ALL0 = {p: "0" for p in GATED_PROTOCOLS}
ALL1 = {p: "1" for p in GATED_PROTOCOLS}


def mbox(user, **attrs):
    return {"username": user, "active": 1, "attributes": attrs}


PLAN = {"actions": [
    {"op": "create_mailbox", "object": f"{u}@one.invalid",
     "params": dict({p: 0 for p in GATED_PROTOCOLS}, protocol_gate="enable_after_confirmed_password_change")}
    for u in ("alpha", "bravo", "charlie", "delta", "echo", "sales", "synthx")
] + [{"op": "create_mailbox", "object": "svc@one.invalid", "params": {"account_class": "service"}},
     {"op": "create_alias", "object": "x@one.invalid", "params": {"protocol_gate": "x"}}]}
CAPTURE = [
    mbox("alpha@one.invalid", force_pw_update="1", **ALL0),
    mbox("bravo@one.invalid", force_pw_update="0", passwd_update="2026-12-12 09:00:00", **ALL0),
    mbox("charlie@one.invalid", force_pw_update="0", passwd_update="2026-12-12 09:00:00", **ALL1),
    mbox("delta@one.invalid", force_pw_update="0", passwd_update="2026-12-12 09:00:00",
         **dict(ALL0, imap_access="1")),
    mbox("echo@one.invalid", force_pw_update="0", **ALL0),            # cleared without a recorded change
    mbox("sales@one.invalid", force_pw_update="1", **ALL1),           # opened before the change
    mbox("svc@one.invalid", force_pw_update="0", **ALL1),
]


class CredentialGateTests(unittest.TestCase):
    def test_states(self):
        summary, details = credential_gate.evaluate(PLAN, CAPTURE, changed_after="2026-12-12T00:00:00")
        states = {d["object"].split("@")[0]: d["state"] for d in details}
        self.assertEqual(states, {"alpha": "pending_change", "bravo": "release_candidate", "charlie": "released",
                                  "delta": "partially_released", "echo": "needs_review", "sales": "needs_review",
                                  "synthx": "not_on_target"})
        self.assertEqual(summary["gated_accounts"], 7)
        bravo = [d for d in details if d["object"].startswith("bravo")][0]["proposed_action"]
        self.assertFalse(bravo["executable"])
        self.assertEqual(bravo["params"], {p: 1 for p in GATED_PROTOCOLS})
        text = json.dumps(summary)
        for sentinel in synthetic.SENTINELS:
            self.assertNotIn(sentinel, text)

    def test_locked_webmail_is_released_with_the_protocols(self):
        plan = {"actions": [{"op": "create_mailbox", "object": "bravo@one.invalid", "params": dict(
            {p: 0 for p in GATED_PROTOCOLS}, sogo_access=0, webmail_gate="enable_at_release",
            protocol_gate="enable_after_confirmed_password_change")}]}
        cap = [mbox("bravo@one.invalid", force_pw_update="0", passwd_update="2026-12-12 09:00:00",
                    sogo_access="0", **ALL0)]
        _, details = credential_gate.evaluate(plan, cap, changed_after="2026-12-12T00:00:00")
        self.assertEqual(details[0]["proposed_action"]["params"], dict({p: 1 for p in GATED_PROTOCOLS}, sogo_access=1))
        cap[0]["attributes"].update(ALL1, sogo_access="1")
        _, details = credential_gate.evaluate(plan, cap, changed_after="2026-12-12T00:00:00")
        self.assertEqual(details[0]["state"], "released")
        # Open mode: sogo_access is not part of the release.
        plan["actions"][0]["params"].update(sogo_access=1, webmail_gate="open_during_staging")
        cap[0]["attributes"].update(ALL0)
        _, details = credential_gate.evaluate(plan, cap, changed_after="2026-12-12T00:00:00")
        self.assertNotIn("sogo_access", details[0]["proposed_action"]["params"])

    def test_webmail_only_lock_waits_for_explicit_cutover_release(self):
        plan = {"actions": [{"op": "create_mailbox", "object": "svc@one.invalid", "params": {
            "account_class": "service", "sogo_access": 0, "webmail_gate": "enable_at_release"}}]}
        cap = [mbox("svc@one.invalid", force_pw_update="0", passwd_update="1765000000", sogo_access="0", **ALL1)]
        summary, details = credential_gate.evaluate(plan, cap, changed_after="2026-12-12T00:00:00")
        self.assertEqual((summary["state_counts"], "proposed_action" in details[0]),
                         ({"webmail_locked_until_cutover": 1}, False))
        _, details = credential_gate.evaluate(plan, cap, "2026-12-12T00:00:00", release_webmail_only=True)
        self.assertEqual(details[0]["proposed_action"]["params"], {"sogo_access": 1})
        cap[0]["attributes"]["sogo_access"] = "1"
        _, details = credential_gate.evaluate(plan, cap, "2026-12-12T00:00:00")
        self.assertEqual(details[0]["state"], "released")
        cap[0]["attributes"].update(sogo_access="0", force_pw_update="1")
        _, details = credential_gate.evaluate(plan, cap, "2026-12-12T00:00:00", release_webmail_only=True)
        self.assertEqual(details[0]["state"], "needs_review")

    def test_unknown_values_need_review(self):
        odd = [mbox("bravo@one.invalid", force_pw_update="0", passwd_update="2026-12-12 09:00:00",
                    **dict(ALL0, eas_access="true"))]
        _, details = credential_gate.evaluate(PLAN, odd, changed_after="2026-12-12T00:00:00")
        self.assertEqual([d["state"] for d in details if d["object"].startswith("bravo")], ["needs_review"])
        _, details = credential_gate.evaluate(PLAN, [mbox("bravo@one.invalid", **ALL0)], changed_after="2026-12-12T00:00:00")
        self.assertEqual([d["state"] for d in details if d["object"].startswith("bravo")], ["needs_review"])

    def test_changed_after(self):
        summary, _ = credential_gate.evaluate(PLAN, CAPTURE, changed_after="2026-12-13T00:00:00")
        self.assertEqual(summary["state_counts"].get("release_candidate"), None)
        self.assertEqual(summary["state_counts"]["needs_review"], 5)

    def test_timestamp_offsets_and_ambiguous_values(self):
        threshold = "2026-12-12T00:30:00Z"
        for value, expected in (
            ("2026-12-12T01:29:59+01:00", "needs_review"),
            ("2026-12-11T23:30:00-01:00", "release_candidate"),
            ("2026-12-12 00:30:00", "release_candidate"),
            ("2026-12-12", "needs_review"),
            ("2026-12-12T00:30:00-00:00", "needs_review"),
            ("2026-12-12T00:30:00+00:99", "needs_review"),
            ("2026-12-12T00:30:00+not-an-offset", "needs_review"),
            ("9" * 40, "needs_review"),
        ):
            with self.subTest(value=value):
                capture = [mbox("bravo@one.invalid", force_pw_update="0", passwd_update=value, **ALL0)]
                _, details = credential_gate.evaluate(PLAN, capture, threshold)
                self.assertEqual(details[1]["state"], expected)
        with self.assertRaises(ValueError):
            credential_gate.evaluate(PLAN, CAPTURE, "2026-12-12")

    def test_threshold_required_and_creation_epoch_is_not_a_change(self):
        with self.assertRaises(ValueError):
            credential_gate.evaluate(PLAN, CAPTURE, None)
        with self.assertRaises(ValueError):
            credential_gate.evaluate(PLAN, CAPTURE, "yesterday")
        # mailcow writes passwd_update=time() at creation; an admin clearing force_pw_update must not
        # make that creation time look like the user's change.
        created = [mbox("bravo@one.invalid", force_pw_update="0", passwd_update=1796000000, **ALL0)]
        _, details = credential_gate.evaluate(PLAN, created, "2026-12-12T00:00:00")
        self.assertEqual([d["state"] for d in details if d["object"].startswith("bravo")], ["needs_review"])
        later = [mbox("bravo@one.invalid", force_pw_update="0", passwd_update=1796000000, **ALL0)]
        _, details = credential_gate.evaluate(PLAN, later, "2026-11-01T00:00:00")
        self.assertEqual([d["state"] for d in details if d["object"].startswith("bravo")], ["release_candidate"])

    def test_cli_private_output(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, d)
        (d / "api").mkdir()
        (d / "api" / "mailbox_all.json").write_text(json.dumps(CAPTURE))
        (d / "plan.json").write_text(json.dumps(PLAN))
        out = d / "gate.json"
        args = ["gate-status", "--plan", str(d / "plan.json"), "--api-dir", str(d / "api"), "--out", str(out),
                "--changed-after", "2026-12-12T00:00:00"]
        self.assertEqual(miabmig.main(args), 0)
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
        self.assertEqual(miabmig.main(args), 3)  # never overwrite
        (d / "api" / "mailbox_all.json").write_text('{"not": "a list"}')
        self.assertEqual(credential_gate.main(args[1:5] + args[7:]), 2)  # without --out


if __name__ == "__main__":
    unittest.main()
