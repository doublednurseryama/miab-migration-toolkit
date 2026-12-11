"""Source schema variants, target snapshot parsing and the compatibility report."""
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import compat
from unittest import mock

from compat import report
from inventory import inventory, quota_bytes
from target_inventory import target_inventory
import synthetic

ROOT = Path(__file__).resolve().parent.parent


def digest_tree(path):
    path = Path(path)
    files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = synthetic.make_miab(self.dir / "users.sqlite")
        self.root = synthetic.make_mailboxes_root(self.dir / "mailboxes")
        self.api = synthetic.make_target(self.dir / "api")

    def assertNoLeak(self, result):
        text = json.dumps(result)
        for sentinel in synthetic.SENTINELS:
            self.assertNotIn(sentinel, text)


class QuotaTests(unittest.TestCase):
    def test_quota_classes(self):
        self.assertEqual(quota_bytes("0"), ("unlimited", 0))
        self.assertEqual(quota_bytes("500m"), ("megabytes", 500 * 1024 ** 2))
        self.assertEqual(quota_bytes(" 2G "), ("gigabytes", 2 * 1024 ** 3))
        self.assertEqual(quota_bytes("1024"), ("bare_bytes", 1024))
        for bad in ("bogus", "1.5G", "1 G", "-1", "10T", ""):
            self.assertEqual(quota_bytes(bad), ("invalid", None))
        self.assertEqual(quota_bytes(None), ("absent", None))


class SourceVariantTests(Base):
    def test_upstream_schema_variants(self):
        r = inventory(self.db, self.root)
        self.assertEqual(r["users"], 5)
        self.assertEqual(r["user_domains"], 2)
        self.assertEqual(r["source_domains"], 4)
        self.assertEqual(r["admin_users"], 1)
        self.assertEqual(r["mfa_type_counts"], {"totp": 1})
        self.assertEqual(r["quota_class_counts"], {"bare_bytes": 1, "gigabytes": 1, "invalid": 1,
                                                   "megabytes": 1, "unlimited": 1})
        self.assertEqual(r["alias_class_counts"], {
            "address": 4, "catchall": 1, "domain_alias": 2, "domain_alias_multi_target": 1,
            "empty_destination": 1, "multi_destination": 2, "permitted_senders": 1})
        self.assertEqual(r["auto_alias_records"], 2)
        self.assertEqual(r["auto_alias_class_counts"], {"address": 1, "domain_alias": 1})
        self.assertEqual(r["alias_sources_shadowing_users"], 1)
        self.assertEqual(r["archived_mailboxes"], 1)
        self.assertFalse(r["domain_aliases_table_present"])
        self.assertFalse(r["migration_ready"])
        self.assertNoLeak(r)

    def test_archived_unknown_without_root(self):
        self.assertIsNone(inventory(self.db)["archived_mailboxes"])

    def test_pre_quota_pre_mfa_legacy_schema(self):
        legacy = self.dir / "legacy.sqlite"
        with sqlite3.connect(legacy) as db:
            db.executescript("""
                CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT, extra);
                CREATE TABLE aliases (id INTEGER PRIMARY KEY, source TEXT, destination TEXT);
                INSERT INTO users(email,password) VALUES ('old@legacy.invalid','{SHA512-CRYPT}synth');
                INSERT INTO aliases(source,destination) VALUES ('@legacy.invalid','old@legacy.invalid');
            """)
        db.close()
        r = inventory(legacy)
        self.assertEqual(r["quota_class_counts"], {"absent": 1})
        self.assertIsNone(r["admin_users"])
        self.assertIsNone(r["mfa_type_counts"])
        self.assertIsNone(r["auto_alias_records"])
        self.assertEqual(r["alias_class_counts"], {"catchall": 1})
        self.assertNoLeak(r)
        out = report(legacy, self.api)
        statuses = {c["check"]: c["status"] for c in out["checks"]}
        self.assertEqual(statuses["quota_semantics"], "unknown")
        self.assertEqual(statuses["mfa"], "unknown")
        self.assertEqual(statuses["admin_privileges"], "unknown")
        self.assertNoLeak(out)

    def test_unknown_mfa_type_label_not_echoed(self):
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO mfa(user_id,type,secret) VALUES (2,'synth-webauthn','x')")
        db.close()
        r = inventory(self.db)
        self.assertEqual(r["mfa_type_counts"], {"other": 1, "totp": 1})
        self.assertNoLeak(r)


class TargetInventoryTests(Base):
    def test_snapshot_summary(self):
        r = target_inventory(self.api)
        self.assertEqual(r["version"], "2026-11")
        self.assertEqual((r["domains"], r["mailboxes"], r["aliases"], r["alias_domains"]), (2, 3, 2, 1))
        self.assertEqual(r["mailbox_active_counts"], {"active": 2, "login_disabled": 1})
        self.assertEqual(r["mailboxes_unlimited_quota"], 2)
        self.assertEqual(r["catchall_aliases"], 1)
        self.assertEqual(r["malformed_records"], {})
        self.assertEqual(r["missing_fields"], {})
        self.assertNoLeak(r)

    def test_empty_object_means_empty_list(self):
        api = synthetic.make_target(self.dir / "empty", {
            n: {} for n in ("domain_all.json", "mailbox_all.json", "alias_all.json", "alias_domain_all.json")})
        r = target_inventory(api)
        self.assertEqual((r["domains"], r["mailboxes"], r["aliases"]), (0, 0, 0))
        self.assertEqual(set(r["endpoint_status"].values()), {"ok"})

    def test_absent_malformed_and_partial_records(self):
        api = synthetic.make_target(self.dir / "bad", {
            "version.json": {"version": "synth version; DROP"},
            "domain_all.json": "{not json",
            "mailbox_all.json": [
                "synth-string", {"quota": 1}, {"username": "zulu@one.invalid"},
                {"username": "ZULU@one.invalid", "quota": True, "active": 7}],
            "alias_all.json": {"address": "sales@one.invalid"},
        }, omit=("alias_domain_all.json",))
        r = target_inventory(api)
        self.assertIsNone(r["version"])
        self.assertEqual(r["endpoint_status"], {"alias_domains": "absent", "aliases": "malformed",
                                                "domains": "malformed", "mailboxes": "ok",
                                                "version": "malformed"})
        self.assertEqual(r["mailboxes"], 1)
        self.assertEqual(r["malformed_records"], {"mailboxes": 2, "mailboxes.duplicate": 1})
        self.assertEqual(r["missing_fields"], {"mailboxes.active": 1, "mailboxes.messages": 2, "mailboxes.quota": 2})
        self.assertEqual(r["mailbox_active_counts"], {"unknown": 1})
        self.assertIsNone(r["domains"])
        self.assertNoLeak(r)


class CompatibilityTests(Base):
    def checks(self, result):
        return {c["check"]: c for c in result["checks"]}

    @mock.patch.object(compat, "VERIFIED_IMPORT_SCHEMES", frozenset())  # pin the unverified path
    def test_full_report(self):
        out = report(self.db, self.api, self.root)
        c = self.checks(out)
        self.assertFalse(out["migration_ready"])
        self.assertEqual(c["target_version"]["status"], "info")
        self.assertEqual((c["domains_on_target"]["status"], c["domains_on_target"]["missing_on_target"]),
                         ("action_required", 2))
        self.assertEqual(c["mailbox_collisions"]["already_on_target"], 1)
        self.assertEqual((c["destination_only_mailboxes"]["status"], c["destination_only_mailboxes"]["count"]),
                         ("blocker", 1))
        self.assertEqual(c["alias_collisions"]["already_target_alias"], 1)
        self.assertEqual(c["alias_collisions"]["collide_with_target_mailbox"], 0)
        self.assertEqual(c["alias_shadows_source_user"]["count"], 1)
        self.assertEqual(c["domain_aliases"]["status"], "blocker")
        self.assertEqual(c["domain_aliases"]["conflicting_target"], 1)
        self.assertEqual(c["domain_aliases"]["multi_target_unsupported"], 1)
        self.assertEqual(c["idna_auto_domain_aliases"]["count"], 1)
        self.assertEqual(c["quota_semantics"]["invalid_or_bare_bytes"], 2)
        q = c["quota_fits_target_domain_limit"]
        self.assertEqual((q["exceeds_limit"], q["unlimited_source_limited_target"]), (1, 1))
        p = c["password_hash_import"]
        self.assertEqual((p["status"], p["recognized_prefix"], p["unrecognized"], p["lab_verified"]),
                         ("blocker", 4, 1, 0))
        self.assertEqual((p["doc_verify_and_sogo"], p["doc_verify_not_sogo"], p["not_documented_or_unknown"]),
                         (3, 1, 1))
        self.assertEqual(c["mfa"]["status"], "action_required")
        self.assertEqual(c["admin_privileges"]["count"], 1)
        self.assertEqual(c["archived_mailboxes"]["count"], 1)
        self.assertEqual(c["permitted_senders"]["count"], 1)
        self.assertEqual(c["empty_alias_destinations"]["count"], 1)
        self.assertEqual(sum(out["status_totals"].values()), len(out["checks"]))
        self.assertNoLeak(out)

    @mock.patch.object(compat, "VERIFIED_IMPORT_SCHEMES", frozenset())  # pin the unverified path
    def test_recognized_prefix_never_means_ready(self):
        clean = synthetic.make_miab(self.dir / "clean.sqlite",
                                    users=[("alpha@one.invalid", "{SHA512-CRYPT}$6$synth", "", "0")],
                                    aliases=[], auto=[], mfa=[])
        out = report(clean, self.api)
        self.assertEqual(self.checks(out)["password_hash_import"]["status"], "unknown")
        self.assertFalse(out["migration_ready"])

    def test_lab_verified_scheme_is_ok_but_never_ready(self):
        # compat.VERIFIED_IMPORT_SCHEMES as shipped (docs/MAILCOW-LAB.md, CI run 48846462031).
        self.assertEqual(compat.VERIFIED_IMPORT_SCHEMES, frozenset({"SHA512-CRYPT"}))
        clean = synthetic.make_miab(self.dir / "verified.sqlite",
                                    users=[("alpha@one.invalid", "{SHA512-CRYPT}$6$synth", "", "0")],
                                    aliases=[], auto=[], mfa=[])
        out = report(clean, self.api)
        self.assertEqual(self.checks(out)["password_hash_import"]["status"], "ok")
        self.assertFalse(out["migration_ready"])
        mixed = synthetic.make_miab(self.dir / "mixed.sqlite",
                                    users=[("alpha@one.invalid", "{SHA512-CRYPT}$6$synth", "", "0"),
                                           ("bravo@one.invalid", "{SHA256-CRYPT}$5$synth", "", "0")],
                                    aliases=[], auto=[], mfa=[])
        self.assertNotEqual(self.checks(report(mixed, self.api))["password_hash_import"]["status"], "ok")

    def test_missing_target_evidence_is_unknown(self):
        empty_dir = self.dir / "nothing"
        empty_dir.mkdir()
        out = report(self.db, empty_dir)
        c = self.checks(out)
        for name in ("target_version", "domains_on_target", "mailbox_collisions",
                     "destination_only_mailboxes", "alias_collisions", "domain_aliases",
                     "quota_fits_target_domain_limit", "archived_mailboxes",
                     "target_endpoint_mailboxes"):
            self.assertEqual(c[name]["status"], "unknown", name)
        self.assertNoLeak(out)

    def test_inputs_unchanged(self):
        before = {**digest_tree(self.db), **digest_tree(self.api), **digest_tree(self.root)}
        report(self.db, self.api, self.root)
        after = {**digest_tree(self.db), **digest_tree(self.api), **digest_tree(self.root)}
        self.assertEqual(before, after)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "compat.py"), *map(str, args)],
                              capture_output=True, text=True, cwd=ROOT)

    def test_cli_success_matches_api(self):
        result = self.run_cli("--db", self.db, "--api-dir", self.api, "--mailboxes-root", self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), report(self.db, self.api, self.root))
        self.assertNoLeak(result.stdout)

    def test_cli_failures_redacted(self):
        for args in (("--db", str(self.db) + "private", "--api-dir", self.api),
                     ("--db", self.db, "--api-dir", str(self.api) + "private")):
            result = self.run_cli(*args)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertNotIn(self.tmp.name, result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_target_cli(self):
        result = subprocess.run([sys.executable, str(ROOT / "target_inventory.py"), "--api-dir", str(self.api)],
                                capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), target_inventory(self.api))


if __name__ == "__main__":
    unittest.main()
