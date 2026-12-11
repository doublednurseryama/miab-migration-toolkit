"""Duplicity chain checks (names only) and backup-only / hybrid migration profiles."""
import datetime
from pathlib import Path
import tempfile
import unittest

from duplicity_chain import analyze, main as chain_main
from sync_plan import PROFILES, _phase
import synthetic

NOW = datetime.datetime(2026, 12, 10, 12, 0, tzinfo=datetime.timezone.utc)
T0, T1, T2, T3 = "20261201T030000Z", "20261202T030000Z", "20261203T030000Z", "20261208T030000Z"


def full(t, vols=2, manifest=True, sig=True):
    names = [f"duplicity-full.{t}.vol{v}.difftar.gpg" for v in range(1, vols + 1)]
    names += [f"duplicity-full.{t}.manifest.gpg"] if manifest else []
    names += [f"duplicity-full-signatures.{t}.sigtar.gpg"] if sig else []
    return names


def inc(a, b, vols=1, manifest=True):
    names = [f"duplicity-inc.{a}.to.{b}.vol{v}.difftar.gpg" for v in range(1, vols + 1)]
    names += [f"duplicity-inc.{a}.to.{b}.manifest.gpg"] if manifest else []
    return names + [f"duplicity-new-signatures.{a}.to.{b}.sigtar.gpg"]


class ChainTests(unittest.TestCase):
    def test_complete_chain(self):
        r = analyze(full(T0) + inc(T0, T1) + inc(T1, T2) + ["secret_key.txt-should-never-be-here", "cache"], NOW)
        self.assertEqual((r["full_sets"], r["incremental_sets"], r["chains"]), (1, 2, 1))
        self.assertEqual(r["restore_points"], [T0, T1, T2])
        self.assertEqual(r["latest_restore_point"], T2)
        self.assertEqual(r["latest_age_hours"], 177.0)
        self.assertEqual(r["problems"], {})
        self.assertTrue(r["encrypted_names_only"])
        self.assertEqual(r["unrecognized_names"], 2)

    def test_gaps_missing_parts_and_second_chain(self):
        names = full(T0) + inc(T0, T1) + inc(T2, T3)          # T1 -> T2 missing
        r = analyze(names, NOW)
        self.assertEqual(r["restore_points"], [T0, T1])
        self.assertEqual(r["problems"]["incremental_gaps"], 1)
        names = full(T0, manifest=False) + inc(T0, T1) + full(T3, vols=3)
        names.remove(f"duplicity-full.{T3}.vol2.difftar.gpg")
        r = analyze(names, NOW)
        self.assertEqual(r["restore_points"], [])
        self.assertEqual(r["problems"]["sets_missing_manifest"], 1)
        self.assertEqual(r["problems"]["sets_with_volume_gaps"], 1)
        r = analyze(full(T3, sig=False) + inc(T0, T1), NOW)
        self.assertEqual(r["problems"], {"full_sets_missing_signatures": 1, "incrementals_without_full": 1})

    def test_cli_and_no_identities(self):
        with tempfile.TemporaryDirectory() as d:
            listing = Path(d) / "listing.txt"
            listing.write_text("\n".join(full(T0) + inc(T0, T1)))
            self.assertEqual(chain_main(["--listing", str(listing)]), 0)
            listing.write_text("\n".join(inc(T0, T1)))
            self.assertEqual(chain_main(["--listing", str(listing)]), 1)
            self.assertEqual(chain_main(["--listing", str(listing) + "missing"]), 2)


class ProfileTests(unittest.TestCase):
    def test_profiles(self):
        hybrid = {p: _phase(p, "dsync_sync_one_way", "hybrid") for p in ("initial", "incremental", "final")}
        self.assertEqual(hybrid["initial"]["transport"], "restored-maildir")
        self.assertIn("maildir:{RESTORE_ROOT}/mail/mailboxes/{DOMAIN}/{LOCAL_PART}",
                      hybrid["initial"]["command_template"])
        self.assertTrue(any("outside the target mail volumes" in g for g in hybrid["initial"]["guard"]))
        self.assertEqual(hybrid["final"]["transport"], "ssh-dsync")
        final = _phase("final", "dsync_sync_one_way", "backup-restore")
        self.assertTrue(any("after the source freeze" in g for g in final["guard"]))
        self.assertEqual(set(PROFILES), {"ssh-dsync", "ssh-dsync-push", "staged-maildir", "backup-restore", "hybrid",
                                          "hybrid-push"})

    def test_sync_plan_with_profile(self):
        from sync_plan import build_sync_plan
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            db = synthetic.make_miab(d / "users.sqlite")
            api = synthetic.make_target(d / "api")
            mail = d / "mail"
            (mail / "one.invalid" / "bravo" / "cur").mkdir(parents=True)
            plan = build_sync_plan(db, api, mail, transport="hybrid")
            self.assertEqual(plan["transport"], "hybrid")
            bravo = {i["account"]: i for i in plan["accounts"]}["bravo@one.invalid"]
            self.assertEqual([p["transport"] for p in bravo["phases"]],
                             ["restored-maildir", "ssh-dsync", "ssh-dsync"])
            with self.assertRaises(ValueError):
                build_sync_plan(db, api, mail, transport="carrier-pigeon")


if __name__ == "__main__":
    unittest.main()
