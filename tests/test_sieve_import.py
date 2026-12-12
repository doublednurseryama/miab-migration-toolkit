"""Optional Sieve import against a fake doveadm sieve (synthetic)."""
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

import sieve_import as si

U = "alpha@one.invalid"
VACATION = 'require "vacation";\nvacation :days 1 "Away";\n'
FILEINTO = 'require "fileinto";\nif header :contains "subject" "x" { fileinto "X"; }\n'


class FakeSieve:
    def __init__(self):
        self.scripts, self.active, self.writes = {}, {}, []

    def list(self, user):
        return {n: self.active.get(user) == n for n in self.scripts.get(user, {})}

    def get(self, user, name):
        return self.scripts[user][name]

    def put(self, user, name, text):
        self.writes.append(("put", name))
        if "syntax error" in text:
            return False
        self.scripts.setdefault(user, {})[name] = text
        return True

    def activate(self, user, name):
        self.writes.append(("activate", name))
        self.active[user] = name
        return True


class SieveImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "sieve"
        d = self.root / "one.invalid" / "alpha"
        d.mkdir(parents=True)
        (d / "vacation.sieve").write_text(VACATION)
        (d / "rules.sieve").write_text(FILEINTO)
        os.symlink(d / "rules.sieve", self.root / "one.invalid" / "alpha.sieve")
        (self.root / "global_before").mkdir()
        self.t = FakeSieve()
        self.r = Path(self.tmp.name) / "r"

    def run_import(self, **kw):
        return si.run(self.t, self.root, [U], self.r, **kw)

    def test_dry_run_then_execute_and_idempotent(self):
        out = self.run_import()
        self.assertEqual((out["result_counts"], self.t.writes), ({"ok": 1}, []))
        out = self.run_import(execute=True)
        self.assertEqual(out["result_counts"], {"ok": 1})
        self.assertEqual(self.t.scripts[U], {"rules": FILEINTO, "vacation": VACATION})
        self.assertEqual(self.t.active[U], "rules")
        writes = len(self.t.writes)
        out = self.run_import(execute=True)
        self.assertEqual(len(self.t.writes), writes)
        receipt = json.loads(sorted(self.r.glob("sieve-import-*.json"))[-1].read_text())
        self.assertEqual(receipt["accounts"][0]["active"], "already_active")
        self.assertNotIn("vacation :days", json.dumps(receipt))
        self.assertEqual(stat.S_IMODE(sorted(self.r.glob("sieve-import-*.json"))[-1].stat().st_mode), 0o600)

    def test_never_overwrites_or_replaces_active(self):
        self.t.scripts[U] = {"rules": "keep me", "own": "mine"}
        self.t.active[U] = "own"
        out = self.run_import(execute=True)
        self.assertEqual(out["result_counts"], {"conflict_on_target": 1})
        self.assertEqual(self.t.scripts[U]["rules"], "keep me")
        self.t.scripts[U] = {"own": "mine"}
        self.run_import(execute=True)
        self.assertEqual(self.t.active[U], "own")  # the user's own active script is kept
        receipt = json.loads(sorted(self.r.glob("sieve-import-*.json"))[-1].read_text())
        self.assertEqual(receipt["accounts"][0]["active"], "kept_existing_target_active_script")

    def test_redirect_compile_error_and_unsafe_input(self):
        d = self.root / "one.invalid" / "alpha"
        (d / "fwd.sieve").write_text('redirect "x@elsewhere.invalid";\n')
        self.assertEqual(self.run_import(execute=True)["result_counts"], {"refused_redirect_needs_review": 1})
        (d / "fwd.sieve").write_text("syntax error {\n")
        self.assertEqual(self.run_import(execute=True)["result_counts"], {"compile_or_write_failed": 1})
        (d / "fwd.sieve").unlink()
        (d / "bad name.sieve").write_text(VACATION)
        self.assertEqual(self.run_import(execute=True)["result_counts"], {"error": 1})
        with self.assertRaises(si.SieveRefused):
            si.run(self.t, self.root, [], self.r)
        with self.assertRaises(si.SieveRefused):
            si.run(self.t, self.root, ["not-an-address; id"], self.r)

    def test_active_link_outside_account_refused(self):
        (self.root / "one.invalid" / "alpha.sieve").unlink()
        outside = Path(self.tmp.name) / "evil.sieve"
        outside.write_text(VACATION)
        os.symlink(outside, self.root / "one.invalid" / "alpha.sieve")
        self.assertEqual(self.run_import(execute=True)["result_counts"], {"error": 1})


class DoveadmSieveTests(unittest.TestCase):
    def test_get_strips_doveadm_header(self):
        from types import SimpleNamespace
        for out in ("sieve script\n" + VACATION + "\n", "sieve script=" + VACATION + "\n",
                    "sieve script: " + VACATION):
            d = si.DoveadmSieve("/nonexistent", runner=lambda *a, o=out, **k: SimpleNamespace(returncode=0, stdout=o))
            self.assertTrue(si._same(d.get(U, "vacation"), VACATION), out[:16])
        d = si.DoveadmSieve("/nonexistent", runner=lambda *a, **k: SimpleNamespace(returncode=0, stdout=VACATION))
        self.assertEqual(d.get(U, "vacation"), VACATION)


if __name__ == "__main__":
    unittest.main()
