"""Read-only environment discovery: fixed files, allowlisted commands, no identifying output."""
import json
import os
from pathlib import Path
import tempfile
import unittest

import discover

HOST = "mx.synthhost.invalid"
IP = "192.0.2.77"
KEY = "synthetic-secret-passphrase-" + "k" * 40
TARGET = "s3://synthregion@objects.synthhost.invalid/synthbucket/miab"
LEAKS = [HOST, IP, KEY, "synthhost", "synthbucket", "synthregion", "user-data-x"]


def fake_runner(outputs):
    calls = []

    def run(argv):
        calls.append(argv)
        assert argv in discover.COMMANDS.values()
        return outputs.get(argv[0] if argv[0] != "docker" else " ".join(argv[:2]))
    run.calls = calls
    return run


class DiscoverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "etc").mkdir()
        (self.root / "etc" / "os-release").write_text('ID=ubuntu\nVERSION_ID="22.04"\nPRETTY_NAME="x y"\n')
        (self.root / "etc" / "mailinabox.conf").write_text(
            f"STORAGE_USER=user-data\nSTORAGE_ROOT=/home/user-data-x\nPRIMARY_HOSTNAME={HOST}\nPUBLIC_IP={IP}\n")
        self.storage = self.root / "home" / "user-data-x"
        (self.storage / "mail").mkdir(parents=True)
        (self.storage / "mail" / "users.sqlite").write_bytes(b"")
        (self.storage / "mailinabox.version").write_text("68\n")
        backup = self.storage / "backup"
        backup.mkdir()
        (backup / "custom.yaml").write_text(f"min_age_in_days: 3\ntarget: {TARGET}\ntarget_user: AKIDSYNTH\n"
                                            "target_pass: synthpw\n")
        (backup / "secret_key.txt").write_text(KEY + "\n")
        os.chmod(backup / "secret_key.txt", 0o600)
        (self.root / "root" / "mailinabox" / ".git").mkdir(parents=True)
        self.runner = fake_runner({"dovecot": "2.3.16 (7e2e900c1a)\n",
                                   "doveadm": "SHA1 SSHA512 CRYPT SHA512-CRYPT BLF-CRYPT PLAIN\n",
                                   "postconf": "3.6.4\n", "duplicity": "duplicity 0.8.22\n"})

    def tearDown(self):
        self.tmp.cleanup()

    def disc(self, **kw):
        return discover.discover("source", self.root, runner=self.runner, git=lambda d: "v71\n", **kw)

    def test_source_discovery_reports_versions_and_labels_only(self):
        d = self.disc()
        self.assertEqual(d["os"], {"id": "ubuntu", "version_id": "22.04"})
        self.assertEqual(d["tools"]["dovecot"], "2.3.16")
        self.assertEqual(d["tools"]["duplicity"], "0.8.22")
        self.assertIn("SHA512-CRYPT", d["tools"]["doveadm_pw_schemes"])
        self.assertEqual((d["miab"]["version"], d["miab"]["migration_id"]), ("v71", 68))
        self.assertFalse(d["miab"]["storage_root_is_default"])
        self.assertTrue(d["miab"]["users_sqlite_present"])
        self.assertEqual(d["backup"]["target_type"], "s3")
        self.assertEqual(d["backup"]["min_age_in_days"], 3)
        self.assertEqual(d["backup"]["secret_key"]["mode"], "0o600")
        self.assertFalse(d["migration_ready"])
        text = json.dumps(d)
        for leak in LEAKS + ["AKIDSYNTH", "synthpw"]:
            self.assertNotIn(leak, text)

    def test_only_allowlisted_commands_and_no_commands_mode(self):
        self.disc()
        self.assertEqual(len(self.runner.calls), 4)
        with self.assertRaises(ValueError):
            discover.run_command(["sh", "-c", "id"])
        d = self.disc(commands=False)
        self.assertEqual(len(self.runner.calls), 4)
        self.assertIsNone(d["tools"]["dovecot"])

    def test_untrusted_version_text_is_not_echoed(self):
        runner = fake_runner({"dovecot": f"{HOST};rm -rf /\n"})
        d = discover.discover("source", self.root, runner=runner, git=lambda d: f"{IP} junk")
        self.assertEqual(d["tools"]["dovecot"], "unrecognized")
        self.assertNotIn(HOST, json.dumps(d))

    def test_local_backup_chain_from_names(self):
        (self.storage / "backup" / "custom.yaml").write_text("target: local\n")
        enc = self.storage / "backup" / "encrypted"
        enc.mkdir()
        for n in ("duplicity-full.20261201T030000Z.manifest.gpg", "duplicity-full.20261201T030000Z.vol1.difftar.gpg",
                  "duplicity-full-signatures.20261201T030000Z.sigtar.gpg"):
            (enc / n).write_bytes(b"")
        d = self.disc()
        self.assertEqual(d["backup"]["local_chain"]["full_sets"], 1)
        a = {c["check"]: c for c in discover.assess(d)["checks"]}
        self.assertEqual(a["backup_local_chain"]["status"], "ok")

    def test_assess_statuses(self):
        a = {c["check"]: c["status"] for c in discover.assess(self.disc())["checks"]}
        self.assertEqual(a["source_dovecot_version"], "ok")
        self.assertEqual(a["source_sha512_crypt"], "info")
        self.assertEqual(a["backup_key_file"], "ok" if os.geteuid() == 0 else "action_required")  # owner check
        os.chmod(self.storage / "backup" / "secret_key.txt", 0o644)
        a = {c["check"]: c["status"] for c in discover.assess(self.disc())["checks"]}
        self.assertEqual(a["backup_key_file"], "action_required")
        (self.storage / "backup" / "secret_key.txt").unlink()
        self.runner = fake_runner({"dovecot": "2.4.1 (abc)\n"})
        a = {c["check"]: c["status"] for c in discover.assess(self.disc())["checks"]}
        self.assertEqual(a["backup_key_file"], "decision_required")
        self.assertEqual(a["source_dovecot_version"], "action_required")
        self.assertEqual(a["source_sha512_crypt"], "unknown")

    def test_missing_files_are_unknown_not_errors(self):
        empty = tempfile.TemporaryDirectory()
        self.addCleanup(empty.cleanup)
        d = discover.discover("source", empty.name, runner=lambda argv: None, git=lambda d: None)
        self.assertFalse(d["miab"]["conf_present"])
        self.assertNotIn("backup", d)
        statuses = {c["check"]: c["status"] for c in discover.assess(d)["checks"]}
        self.assertEqual(set(statuses.values()), {"unknown"})

    def test_target_role(self):
        (self.root / "opt" / "mailcow-dockerized" / ".git").mkdir(parents=True)
        runner = fake_runner({"docker version": "27.3.1\n", "docker compose": "2.29.7\n"})
        d = discover.discover("target", self.root, runner=runner, git=lambda d: "2026-11\n")
        self.assertEqual((d["mailcow"]["present"], d["mailcow"]["version"]), (True, "2026-11"))
        self.assertEqual(d["tools"], {"docker": "27.3.1", "docker_compose": "2.29.7"})
        a = discover.assess(d)
        self.assertEqual(a["status_totals"], {"info": 2})

    def test_cli(self):
        out = Path(self.tmp.name) / "d.json"
        out.write_text(json.dumps(self.disc()))
        self.assertEqual(discover.main(["--assess", str(out)]), 0)
        self.assertEqual(discover.main(["--root", str(self.root / "nope")]), 2)

    def test_run_rejects_swapped_roles_and_forwarding(self):
        import miabmig
        import synthetic
        db = self.root / "users.sqlite"
        synthetic.make_miab(db)
        api = synthetic.make_target(self.root / "api")
        src, tgt = synthetic.write_discoveries(self.root / "disc")
        runs = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, runs)
        _, manifest = miabmig.run_all(db, api, runs, source_discovery=tgt, target_discovery=src)
        step = [s for s in manifest["steps"] if s["step"] == "environment_assessment"][0]
        self.assertEqual((step["result"], step["error"]), ("failed", "ValueError"))
        self.assertEqual(miabmig.main(["discover", "--no-commands", "--root", str(self.root)]), 0)


if __name__ == "__main__":
    unittest.main()
