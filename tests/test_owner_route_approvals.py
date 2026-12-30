"""Snapshot-bound owner approvals, synthetic data only."""
import copy
import json
import sqlite3
from pathlib import Path
import tempfile
import unittest

import compat
from plan import InputError, build_plan, load_inputs, summary
from policy import load_policy
from unittest import mock
import synthetic

DOM = "example.invalid"
USER = "user@" + DOM
FINITE = "finite@" + DOM
LANDING = "route@" + DOM
AUTO = "postmaster@" + DOM
CORRECT = "sales@" + DOM
OLD = "old@other.invalid"
LIMITS = {"maxquota_mib": 512, "defquota_mib": 256, "quota_mib": 2048,
          "mailboxes": 10, "aliases": 20}


def route(kind, source, expected, destinations):
    return {"source_kind": kind, "source": source, "expected_destinations": expected,
            "destinations": destinations}


class OwnerRouteApprovalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = synthetic.make_miab(
            self.root / "source.sqlite",
            users=[(USER, synthetic.USERS[0][1], "", "0"),
                   (FINITE, synthetic.USERS[0][1], "", "1G")],
            aliases=[(LANDING, USER, None), (CORRECT, OLD, None)],
            auto=[(AUTO, LANDING, None), ("abuse@" + DOM, LANDING, None)], mfa=[])
        self.api = synthetic.make_target(self.root / "api", {
            "domain_all.json": [], "mailbox_all.json": [], "alias_all.json": [],
            "alias_domain_all.json": []})
        self.inputs = {"domains": {DOM: LIMITS}, "allow_unlimited_quota": [DOM],
                       "alias_routes": [route("automatic", AUTO, [LANDING], [LANDING]),
                                        route("configured", CORRECT, [OLD], [USER, FINITE])]}
        self.policy = load_policy()
        self.policy["classes"]["human"]["force_pw_update"] = False
        patch = mock.patch.object(compat, "VERIFIED_IMPORT_SCHEMES", frozenset({"SHA512-CRYPT"}))
        patch.start()
        self.addCleanup(patch.stop)

    def plan(self, inputs=None, **kw):
        return build_plan(self.db, self.api, inputs=self.inputs if inputs is None else inputs,
                          policy=self.policy, **kw)

    def actions(self, inputs=None, **kw):
        return {a["object"]: a for a in self.plan(inputs, **kw)["actions"]}

    def test_approved_unlimited_only_does_not_relax_finite_limit(self):
        a = self.actions()
        self.assertEqual(a[USER]["status"], "proposed")
        self.assertEqual(a[USER]["params"]["quota"], 0)
        self.assertEqual(a[USER]["params"]["requires_acl"], "unlimited_quota")
        self.assertEqual(a[USER]["params"]["credential"], "preserve_source_hash")
        self.assertEqual(a[USER]["params"]["force_pw_update"], 0)
        self.assertEqual(a[USER]["params"]["active"], 2)
        self.assertEqual(a[USER]["params"]["sogo_access"], 0)
        self.assertEqual(a[FINITE]["reason"], "quota_exceeds_target_domain_limit")
        self.assertEqual(a[CORRECT]["status"], "blocked")
        without = copy.deepcopy(self.inputs)
        without.pop("allow_unlimited_quota")
        self.assertEqual(self.actions(without)[USER]["reason"], "quota_exceeds_target_domain_limit")

    def test_approved_auto_only_and_order_and_correction(self):
        a = self.actions()
        self.assertEqual(a[AUTO]["params"]["goto"], LANDING)
        self.assertEqual(a[AUTO]["params"]["sender_allowed"], 0)
        self.assertEqual(a[AUTO]["status"], "proposed")
        self.assertIn(a[LANDING]["id"], a[AUTO]["requires"])
        self.assertLess(a[LANDING]["id"], a[AUTO]["id"])
        self.assertNotIn("abuse@" + DOM, a)
        self.assertEqual(a[CORRECT]["params"]["goto"], USER + "," + FINITE)
        baseline = self.actions({"domains": {DOM: LIMITS}})
        self.assertNotIn(AUTO, baseline)
        self.assertEqual(baseline[CORRECT]["params"]["goto"], OLD)
        self.assertNotIn(DOM, json.dumps(summary(self.plan())))

    def test_input_roundtrip(self):
        path = self.root / "inputs.json"
        path.write_text(json.dumps(self.inputs))
        self.assertEqual(load_inputs(path)["alias_routes"], self.inputs["alias_routes"])
        self.assertEqual(load_inputs(path)["allow_unlimited_quota"], [DOM])

    def test_stale_or_unbound_decision_refused(self):
        for change in ({"expected_destinations": [OLD]}, {"source": "missing@" + DOM},
                       {"source_kind": "configured"}, {"destinations": []},
                       {"destinations": [USER, USER]}, {"source": "@" + DOM}):
            i = copy.deepcopy(self.inputs)
            i["alias_routes"][0].update(change)
            with self.subTest(change=change), self.assertRaises(InputError):
                self.plan(i)

    def test_cycle_and_unselected_dependencies_fail_closed(self):
        i = copy.deepcopy(self.inputs)
        i["alias_routes"].append(route("configured", LANDING, [USER], [AUTO]))
        a = self.actions(i)
        for name in (AUTO, LANDING):
            self.assertEqual(a[name]["reason"], "alias_route_cycle_or_dependency_on_cycle")
        self.assertFalse(self.plan(i)["readiness"]["ready"])
        a = self.actions(accounts=[AUTO])
        self.assertEqual(a[AUTO]["reason"], "alias_destination_not_selected")

    def test_duplicate_approval_refused(self):
        i = copy.deepcopy(self.inputs)
        i["alias_routes"].append(i["alias_routes"][0])
        with self.assertRaises(InputError):
            self.plan(i)

    def test_auto_does_not_shadow_configured_row(self):
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO aliases(source,destination) VALUES (?,?)", (AUTO, USER))
        with self.assertRaises(InputError):
            self.plan()

    def test_auto_does_not_shadow_mailbox(self):
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO auto_aliases(source,destination) VALUES (?,?)", (USER, OLD))
        i = copy.deepcopy(self.inputs)
        i["alias_routes"].append(route("automatic", USER, [OLD], [OLD]))
        self.assertEqual(self.actions(i)[USER]["reason"], "alias_address_is_a_mailbox")


if __name__ == "__main__":
    unittest.main()
