"""Synthetic-only validation of explicit finite quotas and the new staging gate."""
import copy
import contextlib
import io
import datetime as dt
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

import capture_target
import plan
import production_provision as pp
import provision_apply as pa
from policy import load_policy
from test_provision_apply import FakeApi, H
import synthetic

DOM = "new.invalid"
USER = "one@" + DOM
ALIAS = "team@" + DOM
URL = "https://target.invalid:9445"


class Candidate(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.db = synthetic.make_miab(self.root / "users.sqlite", users=[(USER, H, "", "0")],
                                      aliases=[(ALIAS, USER, None)], auto=[], mfa=[])
        self.api = synthetic.make_target(self.root / "api", {
            "domain_all.json": [], "mailbox_all.json": [], "alias_all.json": [], "alias_domain_all.json": []})
        self.now = dt.datetime.now(dt.timezone.utc)
        (self.api / "capture.json").write_text(json.dumps({
            "started": self.now.isoformat(), "finished": self.now.isoformat(),
            "method": "GET", "endpoints": sorted(capture_target.PATHS)}))
        for f in [self.db, *self.api.iterdir()]:
            f.chmod(0o600)
        self.inputs = {"domains": {DOM: {"maxquota_mib": 15360, "defquota_mib": 15360,
                                          "quota_mib": 204800, "mailboxes": 30, "aliases": 100}},
                       "unlimited_to_finite_mib": {USER: 15360}}
        self.policy = load_policy()
        self.policy["classes"]["human"]["force_pw_update"] = False
        self.p = plan.build_plan(self.db, self.api, policy=self.policy, inputs=self.inputs)

    def verify(self, p=None, now=None):
        return pp.verify_plan(self.p if p is None else p, self.db, self.api, self.inputs,
                              self.policy, self.now if now is None else now)

    def test_quota_preserves_source_and_actual_fingerprint(self):
        self.verify()
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT quota FROM users").fetchone()[0], "0")
        self.assertEqual(self.p["snapshots"]["source_db"], pp.digest(self.db))
        m = next(a for a in self.p["actions"] if a["op"] == "create_mailbox")
        self.assertEqual(m["params"]["quota"], 15360)
        self.assertEqual(m["params"]["active"], 2)
        self.assertEqual(m["params"]["force_pw_update"], 0)
        self.assertEqual(m["params"]["credential"], "preserve_source_hash")
        self.assertTrue(self.p["readiness"]["ready"])
        self.assertEqual(self.p["owner_approvals"]["unlimited_to_finite_mib"], {USER: 15360})
        path = self.root / "input.json"
        path.write_text(json.dumps(self.inputs))
        self.assertEqual(plan.load_inputs(path)["unlimited_to_finite_mib"], {USER: 15360})

    def test_reject_invalid_quota_overrides(self):
        for value in [0, -1, True, "15360", 1.5]:
            inputs = copy.deepcopy(self.inputs)
            inputs["unlimited_to_finite_mib"][USER] = value
            with self.subTest(value=value), self.assertRaises(plan.InputError):
                plan.build_plan(self.db, self.api, inputs=inputs)
        inputs = copy.deepcopy(self.inputs)
        inputs["unlimited_to_finite_mib"]["missing@" + DOM] = 1
        with self.assertRaises(plan.InputError):
            plan.build_plan(self.db, self.api, inputs=inputs)
        inputs = copy.deepcopy(self.inputs)
        inputs["domains"][DOM]["quota_mib"] = 1
        with self.assertRaises(plan.InputError):
            plan.build_plan(self.db, self.api, inputs=inputs)
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE users SET quota='1G'")
        with self.assertRaises(plan.InputError):
            plan.build_plan(self.db, self.api, inputs=self.inputs)

    def test_tampered_plan_and_stale_snapshot_refused(self):
        p = copy.deepcopy(self.p)
        p["actions"][1]["params"]["active"] = 1
        with self.assertRaises(pp.Refused):
            self.verify(p)
        with self.assertRaises(pp.Refused):
            self.verify(now=self.now + dt.timedelta(minutes=16))
        p = copy.deepcopy(self.p)
        p["actions"][1]["params"]["quota"] = 0
        with self.assertRaises(pp.Refused):
            self.verify(p)

    def test_exact_origin_no_redirect_or_http(self):
        self.assertEqual(pp.origin(URL).hostname, "target.invalid")
        for url in ("http://target.invalid:9445", "https://target.invalid",
                    "https://target.invalid:9445/path", "https://user@target.invalid:9445"):
            with self.subTest(url=url), self.assertRaises(pp.Refused):
                pp.origin(url)

    def test_authorization_bound_expiring_private(self):
        files = {"source_db": self.db}
        auth = {"scope": "initial-production-staging", "approved": True, "origin": URL,
                "sha256": {"source_db": pp.digest(self.db)},
                "expires": (self.now + dt.timedelta(minutes=10)).isoformat(),
                "backup_receipt": "synthetic", "isolation_receipt": "synthetic",
                "owner_approval": "synthetic"}
        pp.verify_authorization(auth, URL, files, self.now)
        for change in ({"approved": False}, {"origin": "https://other.invalid:9445"},
                       {"sha256": {}}, {"expires": self.now.isoformat()}, {"backup_receipt": ""}):
            with self.subTest(change=change), self.assertRaises(pp.Refused):
                pp.verify_authorization(dict(auth, **change), URL, files, self.now)
        self.db.chmod(0o644)
        with self.assertRaises(pp.Refused):
            pp.verify_authorization(auth, URL, files, self.now)

    def test_live_drift_stops_before_apply(self):
        api = mock.Mock()
        api._call.side_effect = lambda method, path: json.loads(
            (self.api / plan.ENDPOINTS[next(k for k,v in capture_target.PATHS.items() if v == path)]).read_text())
        pp.verify_live(api, self.api)
        self.assertEqual(api._call.call_count, 5)
        self.assertTrue(all(c.args[0] == "GET" for c in api._call.call_args_list))
        api._call.side_effect = None
        api._call.return_value = {"different": True}
        with self.assertRaises(pp.Refused):
            pp.verify_live(api, self.api)

    def test_cli_requires_authorization_and_live_match(self):
        files = {"plan": self.root / "plan.json", "source_db": self.db,
                 "inputs": self.root / "input.json", "policy": self.root / "policy.json",
                 "capture": self.api / "capture.json"}
        for key, data in (("plan", self.p), ("inputs", self.inputs), ("policy", self.policy)):
            plan.write_private(data, files[key])
        key = self.root / "key"
        key.write_text("synthetic-key")
        key.chmod(0o600)
        args = ["--plan", str(files["plan"]), "--source-db", str(self.db),
                "--api-dir", str(self.api), "--inputs", str(files["inputs"]),
                "--policy", str(files["policy"]), "--api-key-file", str(key),
                "--receipt-dir", str(self.root / "receipts"), "--base-url", URL]
        fake = FakeApi()
        api = mock.Mock()
        def call(method, path, payload=None):
            if method == "GET" and path in capture_target.PATHS.values() and not fake.posts:
                name = next(k for k,v in capture_target.PATHS.items() if v == path)
                return json.loads((self.api / plan.ENDPOINTS[name]).read_text())
            return fake._call(method, path, payload)
        api._call.side_effect = call
        with mock.patch.object(pp, "LocalAPI", return_value=api) as factory, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(pp.main(args + ["--execute"]), 3)
            factory.assert_not_called()
            self.assertEqual(pp.main(args), 0)
            self.assertEqual(fake.posts, [])
            auth = self.root / "auth.json"
            plan.write_private({"scope": "initial-production-staging", "approved": True,
                "origin": URL, "sha256": {k: pp.digest(v) for k,v in files.items()},
                "expires": (self.now + dt.timedelta(minutes=10)).isoformat(),
                "backup_receipt": "synthetic", "isolation_receipt": "synthetic",
                "owner_approval": "synthetic"}, auth)
            api._call.side_effect = None
            api._call.return_value = {"drift": True}
            self.assertEqual(pp.main(args + ["--execute", "--authorization", str(auth)]), 3)
            self.assertEqual(fake.posts, [])
            api._call.side_effect = call
            self.assertEqual(pp.main(args + ["--execute", "--authorization", str(auth)]), 0)
            self.assertEqual(len(fake.posts), 3)

    def recovery_fixture(self):
        fake = FakeApi()
        a = self.p["actions"][0]
        fake._call("POST", "/api/v1/add/domain", a["params"])
        fake.posts.clear()
        (self.api / "domain_all.json").write_text(json.dumps(list(fake.domains.values())))
        self.inputs["resume_empty_domain"] = DOM
        return fake

    def recovery_plan(self):
        return plan.build_plan(self.db, self.api, domains=[DOM],
                               policy=self.policy, inputs=self.inputs)

    def test_empty_domain_recovery_only(self):
        fake = self.recovery_fixture()
        p = self.recovery_plan()
        self.assertEqual([a["status"] for a in p["actions"]],
                         ["exists_skip", "proposed", "proposed"])
        with self.assertRaises(pp.Refused):
            self.verify(p)
        pp.verify_plan(p, self.db, self.api, self.inputs, self.policy, self.now, resume=True)
        r = pa.run(pa.Target(fake), p, self.db, self.root / "receipt", execute=True)
        self.assertEqual(r["result_counts"], {"applied_verified": 2})
        self.assertEqual([path for path, _ in fake.posts],
                         ["/api/v1/add/mailbox", "/api/v1/add/alias"])
        self.assertEqual(fake.mailboxes[USER]["password"], H)
        self.assertEqual(fake.mailboxes[USER]["active"], "2")

    def test_recovery_refuses_existing_objects_and_wrong_scope(self):
        self.recovery_fixture()
        with self.assertRaises(plan.InputError):
            plan.build_plan(self.db, self.api, policy=self.policy, inputs=self.inputs)
        (self.api / "mailbox_all.json").write_text(json.dumps([{
            "username": USER, "quota": 15360 * plan.MIB, "active": 2, "messages": 0, "sender_acl": []}]))
        with self.assertRaises(plan.InputError):
            self.recovery_plan()

    def test_recovery_refuses_domain_quota_drift(self):
        self.recovery_fixture()
        path = self.api / "domain_all.json"
        data = json.loads(path.read_text())
        data[0]["max_num_aliases_for_domain"] = 99
        path.write_text(json.dumps(data))
        p = self.recovery_plan()
        with self.assertRaises(pp.Refused):
            pp.verify_plan(p, self.db, self.api, self.inputs, self.policy, self.now, resume=True)

    def test_recovery_cli_scope_live_domain_and_no_domain_post(self):
        fake = self.recovery_fixture()
        p = self.recovery_plan()
        files = {"plan": self.root / "plan.json", "source_db": self.db,
                 "inputs": self.root / "input.json", "policy": self.root / "policy.json",
                 "capture": self.api / "capture.json"}
        for key, data in (("plan", p), ("inputs", self.inputs), ("policy", self.policy)):
            plan.write_private(data, files[key])
        key = self.root / "key"
        key.write_text("synthetic-key")
        key.chmod(0o600)
        args = ["--plan", str(files["plan"]), "--source-db", str(self.db),
                "--api-dir", str(self.api), "--inputs", str(files["inputs"]),
                "--policy", str(files["policy"]), "--api-key-file", str(key),
                "--receipt-dir", str(self.root / "receipts"), "--base-url", URL,
                "--resume-empty-domain"]
        api = mock.Mock()
        def call(method, path, payload=None):
            if method == "GET" and path in capture_target.PATHS.values() and not fake.posts:
                name = next(k for k, v in capture_target.PATHS.items() if v == path)
                return json.loads((self.api / plan.ENDPOINTS[name]).read_text())
            return fake._call(method, path, payload)
        api._call.side_effect = call
        auth = self.root / "auth.json"
        record = {"scope": "initial-production-staging", "approved": True, "origin": URL,
                  "sha256": {k: pp.digest(v) for k, v in files.items()},
                  "expires": (self.now + dt.timedelta(minutes=10)).isoformat(),
                  "backup_receipt": "synthetic", "isolation_receipt": "synthetic",
                  "owner_approval": "synthetic"}
        plan.write_private(record, auth)
        with mock.patch.object(pp, "LocalAPI", return_value=api), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(pp.main(args), 0)
            self.assertEqual(pp.main(args + ["--execute", "--authorization", str(auth)]), 3)
            self.assertEqual(fake.posts, [])
            record["scope"] = "empty-domain-production-recovery"
            auth.write_text(json.dumps(record))
            fake.domains[DOM]["max_num_aliases_for_domain"] = 99
            self.assertEqual(pp.main(args + ["--execute", "--authorization", str(auth)]), 3)
            self.assertEqual(fake.posts, [])
            fake.domains[DOM]["max_num_aliases_for_domain"] = 100
            self.assertEqual(pp.main(args + ["--execute", "--authorization", str(auth)]), 0)
            self.assertEqual([path for path, _ in fake.posts],
                             ["/api/v1/add/mailbox", "/api/v1/add/alias"])

    def test_recovery_primary_selection_with_legacy_routes(self):
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO aliases (source, destination) VALUES (?, ?)",
                       ("admin@target.invalid", USER))
            db.execute("INSERT INTO auto_aliases (source, destination) VALUES (?, ?)",
                       ("postmaster@" + DOM, "admin@target.invalid"))
        self.p = plan.build_plan(self.db, self.api, domains=[DOM],
                                 policy=self.policy, inputs=self.inputs)
        self.recovery_fixture()
        self.inputs["alias_routes"] = [{
            "source_kind": "automatic", "source": "postmaster@" + DOM,
            "expected_destinations": ["admin@target.invalid"], "destinations": [USER]}]
        p = self.recovery_plan()
        pp.verify_plan(p, self.db, self.api, self.inputs, self.policy, self.now, resume=True)
        self.assertEqual({a["object"] for a in p["actions"]}, {DOM, USER, ALIAS, "postmaster@" + DOM})
        self.assertEqual(p["actions"][-1]["params"]["goto"], USER)

    def test_synthetic_staging_readback(self):
        self.verify()
        fake = FakeApi()
        r = pa.run(pa.Target(fake), self.p, self.db, self.root / "receipt", execute=True)
        self.assertEqual(r["result_counts"], {"applied_verified": 3})
        self.assertEqual(fake.mailboxes[USER]["quota"], str(15360 * 1048576))
        self.assertEqual(fake.mailboxes[USER]["active"], "2")
        self.assertEqual(fake.mailboxes[USER]["password"], H)
        self.assertEqual(fake.aliases[ALIAS]["goto"], USER)


if __name__ == "__main__":
    unittest.main()
