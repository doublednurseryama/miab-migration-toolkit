"""Guarded hash import: plan selection, strict hashes, all-or-nothing preflight, CAS writes, secrecy."""
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

import compat
import hash_import as hi
import synthetic

SALT = "abcdEFGH12345678"
H1 = "{SHA512-CRYPT}$6$" + SALT + "$" + "A" * 86
H2 = "{SHA512-CRYPT}$6$rounds=10000$" + SALT[:8] + "$" + "b./9" * 21 + "zz"
GATED = {"force_pw_update": "1", **{p: "0" for p in hi.GATED_PROTOCOLS}}


def fp(value):
    import hashlib
    return hashlib.sha256(value.encode()).hexdigest()


class FakeTarget:
    """In-memory mailbox table with the same CAS semantics as update_sql."""

    def __init__(self, rows):
        self.rows = rows  # address -> {"authsource", "password", "attributes"}
        self.flushed = 0
        self.before_swap = None

    def read(self, addresses, hashes):
        return {a: {"authsource": r["authsource"], "pw_fp": fp(r["password"]),
                    "imported": r["password"] == hashes[a], "attributes": dict(r["attributes"])}
                for a, r in self.rows.items() if a in addresses}

    def swap(self, address, value, fingerprint, expect, regate=False):
        if self.before_swap:
            self.before_swap(address)
        r = self.rows[address]
        ok = (r["authsource"] == "mailcow" and fp(r["password"]) == fingerprint
              and (regate or all(r["attributes"].get(k) == v for k, v in expect.items())))
        if ok:
            r["password"] = value
            if regate:
                r["attributes"].update(expect)
        matches = r["password"] == value and all(r["attributes"].get(k) == v for k, v in expect.items())
        return (1 if ok else 0), (1 if matches else 0)

    def flush(self):
        self.flushed += 1

    def kick(self, address):
        self.kicked = getattr(self, "kicked", []) + [address]
        return True


def row(attrs=GATED, password="{BLF-CRYPT}$2y$random-from-api", authsource="mailcow"):
    return {"authsource": authsource, "password": password, "attributes": dict(attrs)}


class HashImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.receipts = self.dir / "receipts"
        self.plan = {"alpha@one.invalid": dict(GATED), "bravo@one.invalid": {"force_pw_update": "0"}}
        self.hashes = {"alpha@one.invalid": H1, "bravo@one.invalid": H2}

    def tearDown(self):
        self.tmp.cleanup()

    def target(self, **over):
        rows = {"alpha@one.invalid": row(), "bravo@one.invalid": row({"force_pw_update": "0"})}
        rows.update(over)
        return FakeTarget(rows)

    def read_receipts(self):
        receipts = {}
        for f in self.receipts.glob("hash-*.json"):
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
            text = f.read_text()
            for secret in (H1, H2, SALT, fp("{BLF-CRYPT}$2y$random-from-api")):
                self.assertNotIn(secret, text)
            receipts[f] = json.loads(text)
        self.assertTrue(receipts)
        return receipts

    def test_strict_hash_patterns(self):
        self.assertEqual(hi.check_hash(H1), H1)
        self.assertEqual(hi.check_hash(H2), H2)
        for bad in (H1 + "x", H1[:-1], H1.replace("A", "'", 1), H1 + "';DROP TABLE mailbox;--",
                    "{SHA256-CRYPT}$5$" + SALT + "$" + "A" * 43, "{PLAIN}secret", "$6$" + SALT + "$" + "A" * 86):
            with self.assertRaises(hi.ImportRefused, msg=bad[:20]):
                hi.check_hash(bad)
        with mock.patch.object(compat, "VERIFIED_IMPORT_SCHEMES", frozenset()):
            with self.assertRaises(hi.ImportRefused):
                hi.check_hash(H1)

    def test_lab_hosts_only(self):
        for ok in ("mail.lab.test", "MAIL.LAB.TEST.", "localhost", "x.example"):
            hi.check_lab_hostname(ok)
        for bad in ("mail.example.com", "lab.test.example.org", ""):
            with self.assertRaises(hi.ImportRefused):
                hi.check_lab_hostname(bad)
        (self.dir / "mailcow.conf").write_text("MAILCOW_HOSTNAME=mail.synthetic.example.org\n")
        with self.assertRaises(hi.ImportRefused):
            hi.check_lab_hostname(hi.mailcow_hostname(self.dir))

    def test_preflight_only_by_default(self):
        t = self.target()
        out = hi.run(t, self.plan, self.hashes, self.receipts)
        self.assertEqual(out["result_counts"], {"would_import": 2})
        self.assertEqual(t.rows["alpha@one.invalid"]["password"], "{BLF-CRYPT}$2y$random-from-api")
        self.assertEqual(t.flushed, 0)
        self.assertFalse(out["migration_ready"])
        self.read_receipts()

    def test_execute_imports_verifies_flushes_and_is_idempotent(self):
        t = self.target()
        out = hi.run(t, self.plan, self.hashes, self.receipts, execute=True)
        self.assertEqual(out["result_counts"], {"imported_verified": 2})
        self.assertTrue(out["cache_flushed"])
        self.assertEqual(t.flushed, 1)
        self.assertEqual(t.rows["alpha@one.invalid"]["password"], H1)
        self.assertEqual(t.rows["alpha@one.invalid"]["attributes"], GATED)  # gate untouched
        again = hi.run(t, self.plan, self.hashes, self.receipts, execute=True)
        self.assertEqual(again["result_counts"], {"already_imported": 2})
        self.assertEqual(t.flushed, 1)
        self.read_receipts()

    def test_preflight_refuses_whole_run(self):
        cases = {
            "gate_state_differs_from_plan": row({**GATED, "imap_access": "1"}),
            "not_mailcow_authsource": row(authsource="keycloak"),
        }
        for reason, bad in cases.items():
            with self.subTest(reason):
                t = self.target(**{"alpha@one.invalid": bad})
                out = hi.run(t, self.plan, self.hashes, self.receipts, execute=True,
                             now=__import__("datetime").datetime(2030, 1, 1 + len(reason) % 27))
                self.assertEqual(out["refused"], "preflight")
                self.assertEqual(out["result_counts"][reason], 1)
                self.assertEqual(t.rows["bravo@one.invalid"]["password"], "{BLF-CRYPT}$2y$random-from-api")
                self.assertEqual(t.flushed, 0)
        t = FakeTarget({"bravo@one.invalid": row({"force_pw_update": "0"})})
        out = hi.run(t, self.plan, self.hashes, self.receipts, execute=True)
        self.assertEqual(out["result_counts"]["not_on_target"], 1)
        with self.assertRaises(hi.ImportRefused):  # missing from source
            hi.run(self.target(), self.plan, {"alpha@one.invalid": H1}, self.receipts)
        with self.assertRaises(hi.ImportRefused):  # unverified/malformed source hash
            hi.run(self.target(), self.plan, {**self.hashes, "bravo@one.invalid": "{PLAIN}x"}, self.receipts)

    def test_concurrent_change_stops_and_never_overwrites(self):
        t = self.target()

        def user_changed_password(address):
            if address == "alpha@one.invalid":
                t.rows[address]["password"] = "{BLF-CRYPT}$2y$changed-by-user"
        t.before_swap = user_changed_password
        out = hi.run(t, self.plan, self.hashes, self.receipts, execute=True)
        self.assertEqual(out["result_counts"], {"changed_concurrently": 1})
        self.assertTrue(out["stopped_early"])
        self.assertEqual(t.rows["alpha@one.invalid"]["password"], "{BLF-CRYPT}$2y$changed-by-user")
        self.assertEqual(t.rows["bravo@one.invalid"]["password"], "{BLF-CRYPT}$2y$random-from-api")
        self.assertEqual(t.flushed, 0)

    def test_released_gate_after_preflight_is_not_overwritten(self):
        t = self.target()
        t.before_swap = lambda a: t.rows[a]["attributes"].update(imap_access="1")
        out = hi.run(t, self.plan, self.hashes, self.receipts, execute=True)
        self.assertEqual(out["result_counts"], {"changed_concurrently": 1})
        self.assertNotEqual(t.rows["alpha@one.invalid"]["password"], H1)

    def test_receipts_never_overwritten(self):
        for _ in range(3):
            hi.run(self.target(), self.plan, self.hashes, self.receipts,
                   now=__import__("datetime").datetime(2030, 1, 1))
        self.assertEqual(len(list(self.receipts.glob("hash-import-20300101T000000Z*.json"))), 3)

    def test_rollback_restores_hash_regates_flushes_and_kicks(self):
        released = {"force_pw_update": "0", **{p: "1" for p in hi.GATED_PROTOCOLS}}
        t = self.target(**{"alpha@one.invalid": row(released, password="{BLF-CRYPT}$2y$user-changed")})
        with self.assertRaises(hi.ImportRefused):
            hi.run(t, self.plan, self.hashes, self.receipts, mode="sideways")
        dry = hi.run(t, self.plan, self.hashes, self.receipts, mode="rollback")
        self.assertEqual(dry["result_counts"], {"would_roll_back": 2})
        self.assertEqual(t.rows["alpha@one.invalid"]["password"], "{BLF-CRYPT}$2y$user-changed")
        out = hi.run(t, self.plan, self.hashes, self.receipts, execute=True, mode="rollback")
        self.assertEqual(out["result_counts"], {"rolled_back_verified": 2})
        self.assertEqual(t.rows["alpha@one.invalid"]["password"], H1)
        self.assertEqual(t.rows["alpha@one.invalid"]["attributes"], GATED)  # forced change and gate again
        self.assertEqual((t.flushed, out["kicked"], sorted(t.kicked)), (1, 2, sorted(self.plan)))
        again = hi.run(t, self.plan, self.hashes, self.receipts, execute=True, mode="rollback")
        self.assertEqual(again["result_counts"], {"already_rolled_back": 2})
        self.assertEqual(t.flushed, 1)
        self.assertTrue(sorted(self.receipts.glob("hash-rollback-*.json")))
        self.read_receipts()

    def test_rollback_never_overwrites_a_concurrent_change(self):
        t = self.target()
        t.before_swap = lambda a: t.rows[a].update(password="{BLF-CRYPT}$2y$newer")
        out = hi.run(t, self.plan, self.hashes, self.receipts, execute=True, mode="rollback")
        self.assertEqual(out["result_counts"], {"changed_concurrently": 1})
        self.assertEqual(t.rows["alpha@one.invalid"]["password"], "{BLF-CRYPT}$2y$newer")

    def test_interrupted_run_flushes_writes_receipt_and_resumes(self):
        t = self.target()
        calls = []

        def stop_on_second(address):
            calls.append(address)
            if len(calls) == 2:
                raise KeyboardInterrupt
        t.before_swap = stop_on_second
        with self.assertRaises(KeyboardInterrupt):
            hi.run(t, self.plan, self.hashes, self.receipts, execute=True)
        self.assertEqual(t.flushed, 1)  # the first write is never left behind a cached success
        receipt, = self.read_receipts().values()
        self.assertTrue(receipt["interrupted"])
        self.assertTrue(receipt["cache_flushed"])
        self.assertTrue((self.receipts / hi.MARKER).exists())
        t.before_swap = None
        out = hi.run(t, self.plan, self.hashes, self.receipts, execute=True)
        self.assertTrue(out["previous_run_interrupted"] and out["recovery_flush"])
        self.assertEqual(out["result_counts"], {"already_imported": 1, "imported_verified": 1})
        self.assertFalse((self.receipts / hi.MARKER).exists())
        t.before_swap = lambda a: (_ for _ in ()).throw(hi.Interrupted())
        t.rows["alpha@one.invalid"]["password"] = "{BLF-CRYPT}$2y$reset"
        previous_receipts = self.read_receipts()
        with self.assertRaises(hi.Interrupted):
            hi.run(t, self.plan, self.hashes, self.receipts, execute=True)
        receipts = self.read_receipts()
        new_receipt, = receipts.keys() - previous_receipts.keys()
        self.assertTrue(receipts[new_receipt]["interrupted"])

    def test_killed_process_releases_lock_and_next_run_recovers(self):
        # A process killed with SIGKILL writes no receipt; the kernel releases its lock, and its marker
        # makes the next executing run flush the auth cache before anything else.
        self.receipts.mkdir(mode=0o700)
        code = ("import fcntl,os,signal,sys; d=sys.argv[1]; l=open(d+'/.lock','a'); fcntl.flock(l,fcntl.LOCK_EX);"
                "open(d+'/.in-progress','w').write('{}'); os.kill(os.getpid(), signal.SIGKILL)")
        r = subprocess.run([__import__("sys").executable, "-c", code, str(self.receipts)])
        self.assertEqual(r.returncode, -9)
        t = self.target()
        dry = hi.run(t, self.plan, self.hashes, self.receipts)
        self.assertTrue(dry["previous_run_interrupted"])
        self.assertFalse(dry["recovery_flush"])  # preflight-only runs write and flush nothing
        out = hi.run(t, self.plan, self.hashes, self.receipts, execute=True)
        self.assertTrue(out["recovery_flush"])
        self.assertEqual(out["result_counts"], {"imported_verified": 2})
        self.assertEqual(t.flushed, 2)
        self.assertFalse((self.receipts / hi.MARKER).exists())

    def test_lock_and_git_worktree(self):
        self.receipts.mkdir(mode=0o700)
        import fcntl
        with open(self.receipts / ".lock", "a") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with self.assertRaises(hi.ImportRefused):
                hi.run(self.target(), self.plan, self.hashes, self.receipts)
        subprocess.run(["git", "init", "-q", str(self.dir / "repo")], check=True)
        with self.assertRaises(hi.PlanRefused):
            hi.run(self.target(), self.plan, self.hashes, self.dir / "repo" / "receipts")

    def test_plan_selection_and_privacy(self):
        plan = {"actions": [
            {"op": "create_mailbox", "object": "Alpha@One.Invalid", "status": "proposed",
             "params": {"credential": "preserve_source_hash", "force_pw_update": 1, "imap_access": 0}},
            {"op": "create_mailbox", "object": "x@one.invalid", "status": "needs_verification",
             "params": {"credential": "preserve_source_hash"}},
            {"op": "create_mailbox", "object": "svc@one.invalid", "status": "proposed",
             "params": {"credential": "coordinated_rotation"}},
            {"op": "create_alias", "object": "@one.invalid", "status": "proposed", "params": {}}]}
        path = self.dir / "plan.json"
        path.write_text(json.dumps(plan))
        os.chmod(path, 0o644)
        with self.assertRaises(hi.ImportRefused):
            hi.load_plan(path)
        os.chmod(path, 0o600)
        self.assertEqual(hi.load_plan(path), {"alpha@one.invalid": {"force_pw_update": "1", "imap_access": "0"}})
        db = synthetic.make_miab(self.dir / "users.sqlite",
                                 users=[("alpha@one.invalid", H1, "", "0"), ("other@one.invalid", H2, "", "0")],
                                 aliases=[], auto=[], mfa=[])
        os.chmod(db, 0o600)
        self.assertEqual(hi.load_source_hashes(db, {"alpha@one.invalid"}), {"alpha@one.invalid": H1})

    def test_sql_is_parameter_safe(self):
        sql = hi.update_sql("alpha@one.invalid", H1, "0" * 64, GATED)
        self.assertIn("SHA2(password,256)='" + "0" * 64 + "'", sql)
        self.assertNotIn("JSON_SET", sql)
        back = hi.update_sql("alpha@one.invalid", H1, "0" * 64, GATED, regate=True)
        update, _, check = back.partition("SELECT ROW_COUNT();")
        self.assertIn("JSON_SET(attributes,'$.dav_access','0'", update)
        self.assertIn(",'$.force_pw_update','1'", update)
        self.assertNotIn("JSON_EXTRACT", update)  # rollback has no gate precondition
        self.assertIn("JSON_EXTRACT(attributes,'$.imap_access'))='0'", check)  # but verifies the new gate
        self.assertIn("JSON_EXTRACT(attributes,'$.imap_access'))='0'", sql)
        self.assertNotIn("passwd_update", sql)
        for bad in ("a'b@one.invalid", "a@one.invalid' OR '1'='1", "a\\@one.invalid"):
            with self.assertRaises(hi.ImportRefused):
                hi.check_address(bad)
        with self.assertRaises(hi.ImportRefused):
            hi.update_sql("alpha@one.invalid", H1, "not-a-fingerprint", GATED)
        with self.assertRaises(hi.ImportRefused):
            hi.q("x'y")

    def test_compose_target_keeps_secrets_off_command_lines(self):
        calls = []

        def runner(cmd, input=None, **kw):
            calls.append((cmd, input))
            if "doveadm" in cmd:
                out = ""
            elif input.startswith("SELECT JSON_OBJECT"):
                out = json.dumps({"username": "alpha@one.invalid", "authsource": "mailcow", "pw_fp": "1" * 64,
                                  "imported": 0, "attributes": json.dumps(GATED)}) + "\n"
            else:
                out = "1\n1\n"
            return subprocess.CompletedProcess(cmd, 0, out, "")
        t = hi.ComposeTarget(self.dir, runner=runner)
        state = t.read(["alpha@one.invalid"], {"alpha@one.invalid": H1})
        self.assertEqual(state["alpha@one.invalid"]["attributes"], GATED)
        self.assertEqual(t.swap("alpha@one.invalid", H1, "1" * 64, GATED), (1, 1))
        t.flush()
        for cmd, stdin in calls:
            argv = " ".join(cmd)
            self.assertNotIn(H1, argv)
            self.assertNotIn("MYSQL_PWD=", argv.replace('MYSQL_PWD="$MYSQL_PASSWORD"', ""))
        self.assertEqual(calls[-1][0][-4:], ("doveadm", "auth", "cache", "flush"))

        def failing(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 1, "", "ERROR 1045 secret detail")
        with self.assertRaises(hi.ImportRefused) as ctx:
            hi.ComposeTarget(self.dir, runner=failing).flush()
        self.assertNotIn("secret", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
