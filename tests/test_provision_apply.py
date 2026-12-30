"""Guarded provisioning executor against an in-memory fake mailcow API (synthetic)."""
import copy
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

import compat
import miabmig
from plan import build_plan
from policy import load_policy
import provision_apply as pa
import synthetic

H = "{SHA512-CRYPT}$6$rounds=5000$synthsalt$" + "a" * 86
DOM = "new.invalid"
INPUTS = {"domains": {DOM: {"maxquota_mib": 1024, "defquota_mib": 256, "quota_mib": 4096, "mailboxes": 10,
                            "aliases": 10}}, "sender_acl_remove": []}


class FakeApi:
    """Applies mailcow semantics used by the executor (source-read @ 4721f2e)."""

    def __init__(self):
        self.domains, self.alias_domains, self.mailboxes, self.aliases = {}, {}, {}, {}
        self.posts, self.fail_readback = [], set()

    def _call(self, method, path, payload=None):
        parts = path.split("/")
        if method == "GET":
            kind, name = parts[4], "/".join(parts[5:])
            if kind == "domain":
                return copy.deepcopy(self.domains.get(name, {}))
            if kind == "alias-domain":
                return copy.deepcopy(self.alias_domains.get(name, {}))
            if kind == "mailbox":
                m = self.mailboxes.get(name)
                return {} if m is None or name in self.fail_readback else copy.deepcopy(
                    {k: v for k, v in m.items() if k != "password"})
            if kind == "alias":
                return list(copy.deepcopy(self.aliases).values())
        self.posts.append((path, copy.deepcopy(payload)))
        kind = parts[4]
        p = payload
        if path.startswith("/api/v1/add/domain"):
            self.domains[p["domain"]] = {"domain_name": p["domain"], "active": p["active"],
                                         "max_quota_for_mbox": str(int(p["maxquota"]) * 1048576),
                                         "def_quota_for_mbox": str(int(p["defquota"]) * 1048576),
                                         "max_quota_for_domain": str(int(p["quota"]) * 1048576),
                                         "max_num_mboxes_for_domain": p["mailboxes"],
                                         "max_num_aliases_for_domain": p["aliases"]}
        elif path.startswith("/api/v1/add/alias-domain"):
            self.alias_domains[p["alias_domain"]] = {"alias_domain": p["alias_domain"],
                                                     "target_domain": p["target_domain"], "active": p["active"]}
        elif path.startswith("/api/v1/add/mailbox"):
            u = f"{p['local_part']}@{p['domain']}"
            attrs = {k: p.get(k, "1") for k in ("force_pw_update", "imap_access", "pop3_access", "smtp_access",
                                                "sieve_access", "dav_access", "eas_access", "sogo_access")}
            self.mailboxes[u] = {"username": u, "active": p["active"], "quota": str(int(p["quota"]) * 1048576),
                                 "attributes": attrs, "sender_acl": [], "password": p["password"]}
        elif path.startswith("/api/v1/add/alias"):
            self.aliases[p["address"]] = {"address": p["address"], "goto": p["goto"], "active": p["active"],
                                          "sender_allowed": p["sender_allowed"]}
        elif path.startswith("/api/v1/edit/mailbox"):
            acl = p["attr"]["sender_acl"]
            for u in p["items"]:
                self.mailboxes[u]["sender_acl"] = [] if acl == ["default"] else list(acl)  # replaces the list
        else:
            return [{"type": "danger"}]
        del kind
        return [{"type": "success"}]


class ProvisionApplyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        users = [(f"h1@{DOM}", H, "", "256M"), (f"h2@{DOM}", H, "", "256M"),
                 (f"t1@{DOM}", "{PLAIN-MD5}synthsecretvalue", "", "256M")]
        aliases = [(f"team@{DOM}", f"h1@{DOM},h2@{DOM}", None), (f"info@{DOM}", f"h1@{DOM}", f"h2@{DOM}"),
                   ("@alias.invalid", f"@{DOM}", None)]
        self.db = synthetic.make_miab(self.dir / "users.sqlite", users=users, aliases=aliases, auto=[], mfa=[])
        os.chmod(self.db, 0o600)
        api = synthetic.make_target(self.dir / "api", {"domain_all.json": [], "mailbox_all.json": [],
                                                      "alias_all.json": [], "alias_domain_all.json": []})
        with mock.patch.object(compat, "VERIFIED_IMPORT_SCHEMES", frozenset({"SHA512-CRYPT"})):
            self.plan = build_plan(self.db, api, domains=[DOM], inputs=INPUTS)
        self.api = FakeApi()
        self.target = pa.Target(self.api)
        self.vp = mock.patch.object(compat, "VERIFIED_IMPORT_SCHEMES", frozenset({"SHA512-CRYPT"}))
        self.vp.start()
        self.addCleanup(self.vp.stop)

    def run_apply(self, execute=True, **kw):
        kw.setdefault("temp_dir", self.dir / "temp")
        return pa.run(self.target, self.plan, self.db, self.dir / "r", execute=execute, **kw)

    def receipts(self):
        return [json.loads(p.read_text()) for p in sorted((self.dir / "r").glob("provision-apply-*.json"))]

    def test_dry_run_writes_nothing(self):
        r = self.run_apply(execute=False)
        self.assertEqual(self.api.posts, [])
        self.assertEqual(set(r["result_counts"]), {"would_apply"})
        self.assertFalse((self.dir / "temp").exists())

    def test_execute_applies_in_order_with_readback_and_is_idempotent(self):
        r = self.run_apply()
        self.assertEqual(r["result_counts"], {"applied_verified": 8}, r)
        self.assertEqual([p for p, _ in self.api.posts][:2], ["/api/v1/add/domain", "/api/v1/add/alias-domain"])
        self.assertEqual(self.api.mailboxes[f"h1@{DOM}"]["password"], H)  # preserved hash sent pre-hashed
        self.assertEqual(self.api.mailboxes[f"h1@{DOM}"]["active"], "2")  # staged
        self.assertEqual(self.api.mailboxes[f"h1@{DOM}"]["attributes"]["sogo_access"], "0")  # webmail locked
        self.assertEqual(self.api.mailboxes[f"h2@{DOM}"]["sender_acl"], [f"info@{DOM}"])
        temp = self.dir / "temp" / f"t1@{DOM}.txt"
        self.assertEqual(stat.S_IMODE(temp.stat().st_mode), 0o600)
        self.assertEqual(self.api.mailboxes[f"t1@{DOM}"]["password"], temp.read_text().strip())
        again = self.run_apply()
        self.assertEqual(again["result_counts"], {"already_applied": 8})
        self.assertEqual(len(self.api.posts), 8)
        text = json.dumps(self.receipts())
        for secret in (H, temp.read_text().strip(), "synthsalt"):
            self.assertNotIn(secret, text)
        self.assertEqual(stat.S_IMODE(next((self.dir / "r").glob("provision-apply-*")).stat().st_mode), 0o600)

    def test_opt_in_unlimited_and_approved_aliases_no_forced_change(self):
        user = f"h1@{DOM}"
        auto = f"abuse@{DOM}"
        landing = f"route@{DOM}"
        source = synthetic.make_miab(self.dir / "approved.sqlite",
                                     users=[(user, H, "", "0")],
                                     aliases=[(landing, "wrong@other.invalid", None)],
                                     auto=[(auto, landing, None)], mfa=[])
        os.chmod(source, 0o600)
        inputs = copy.deepcopy(INPUTS)
        inputs.update({"allow_unlimited_quota": [DOM], "alias_routes": [
            {"source_kind": "configured", "source": landing,
             "expected_destinations": ["wrong@other.invalid"], "destinations": [user]},
            {"source_kind": "automatic", "source": auto,
             "expected_destinations": [landing], "destinations": [landing]}]})
        policy = load_policy()
        policy["classes"]["human"]["force_pw_update"] = False
        plan = build_plan(source, self.dir / "api", inputs=inputs, policy=policy)
        self.assertTrue(plan["readiness"]["ready"], plan["readiness"])
        result = pa.run(self.target, plan, source, self.dir / "approved-receipts", execute=True)
        self.assertEqual(result["result_counts"], {"applied_verified": 4})
        mailbox = self.api.mailboxes[user]
        self.assertEqual((mailbox["quota"], mailbox["active"], mailbox["password"]), ("0", "2", H))
        self.assertEqual(mailbox["attributes"]["force_pw_update"], "0")
        self.assertEqual(mailbox["attributes"]["sogo_access"], "0")
        self.assertEqual(self.api.aliases[auto]["goto"], landing)
        self.assertEqual(self.api.aliases[auto]["sender_allowed"], "0")
        self.assertEqual(self.api.aliases[landing]["goto"], user)
        self.assertEqual([p["address"] for path, p in self.api.posts if path.endswith("/alias")],
                         [landing, auto])
        again = pa.run(self.target, plan, source, self.dir / "approved-receipts", execute=True)
        self.assertEqual(again["result_counts"], {"already_applied": 4})

    def test_existing_permissions_are_kept(self):
        self.run_apply()
        self.api.mailboxes[f"h2@{DOM}"]["sender_acl"] = ["@other.invalid"]
        r = self.run_apply()
        self.assertEqual(self.api.mailboxes[f"h2@{DOM}"]["sender_acl"], ["@other.invalid", f"info@{DOM}"])
        self.assertEqual(r["result_counts"].get("applied_verified"), 1)

    def test_conflict_on_target_stops_before_writing(self):
        self.api.mailboxes[f"h1@{DOM}"] = {"username": f"h1@{DOM}", "active": "1", "quota": "1",
                                           "attributes": {}, "sender_acl": []}
        r = self.run_apply()
        self.assertTrue(r["stopped_early"])
        self.assertEqual(r["result_counts"].get("conflict_on_target"), 1)
        entry = [a for a in self.receipts()[0]["actions"] if a["result"] == "conflict_on_target"][0]
        self.assertIn("quota", entry["fields"])
        self.assertNotIn(f"h2@{DOM}", self.api.mailboxes)

    def test_readback_mismatch_stops(self):
        self.api.fail_readback.add(f"h1@{DOM}")
        r = self.run_apply()
        self.assertTrue(r["stopped_early"])
        self.assertEqual(r["result_counts"].get("readback_mismatch"), 1)

    def test_refusals_before_any_write(self):
        with self.assertRaises(pa.ApplyRefused):
            pa.run(self.target, dict(self.plan, plan_blockers=["x"]), self.db, self.dir / "r", execute=True)
        pa.run(self.target, dict(self.plan, plan_blockers=["x"]), self.db, self.dir / "r", execute=False,
               accepted_blockers=["x"], temp_dir=self.dir / "temp")
        bad = copy.deepcopy(self.plan)
        bad["actions"][1]["requires"] = [999]
        with self.assertRaises(pa.ApplyRefused):
            pa.run(self.target, bad, self.db, self.dir / "r", execute=True)
        with self.assertRaises(pa.ApplyRefused):
            pa.run(self.target, self.plan, self.db, self.dir / "r", execute=True)  # temp credential needs a dir
        changed = copy.deepcopy(self.plan)
        changed["snapshots"]["source_db"] = "0" * 64
        with self.assertRaises(pa.ApplyRefused):
            pa.run(self.target, changed, self.db, self.dir / "r", execute=True, temp_dir=self.dir / "temp")
        self.assertEqual(self.api.posts, [])

    def test_unverified_status_needs_explicit_acceptance(self):
        p = copy.deepcopy(self.plan)
        for a in p["actions"]:
            if a["object"] == f"h1@{DOM}":
                a["status"] = "needs_verification"
        r = pa.run(self.target, p, self.db, self.dir / "r", execute=True, temp_dir=self.dir / "temp")
        self.assertNotIn(f"h1@{DOM}", self.api.mailboxes)
        self.assertIn("skipped_requirement_not_applied", r["result_counts"])  # aliases needing h1

    def test_cli_guards(self):
        plan_file = self.dir / "plan.json"
        plan_file.write_text(json.dumps(self.plan))
        os.chmod(plan_file, 0o644)
        key = self.dir / "key"
        key.write_text("k" * 40)
        os.chmod(key, 0o600)
        base = ["provision-apply", "--plan", str(plan_file), "--source-db", str(self.db), "--api-key-file", str(key),
                "--receipt-dir", str(self.dir / "r")]
        self.assertEqual(miabmig.main(base + ["--base-url", "https://mail.lab.test"]), 3)  # plan not 0600
        os.chmod(plan_file, 0o600)
        self.assertEqual(miabmig.main(base + ["--base-url", "https://mail.example.com"]), 3)  # not a lab host


if __name__ == "__main__":
    unittest.main()
