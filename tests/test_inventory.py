import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from inventory import inventory, UnsupportedSchema

class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "database with ? space.sqlite"
        with sqlite3.connect(self.path) as db:
            db.executescript("""
                CREATE TABLE users(email TEXT, password TEXT, quota TEXT, privileges TEXT);
                CREATE TABLE aliases(source TEXT, destination TEXT, permitted_senders TEXT);
                CREATE TABLE mfa(secret TEXT);
                INSERT INTO users VALUES ('person@example.invalid','{SHA512-CRYPT}synthetic-only','0','admin');
                INSERT INTO users VALUES ('other@example.invalid','{PRIVATE-TOKEN}synthetic','10','');
                INSERT INTO aliases VALUES ('@example.invalid','person@example.invalid','');
                INSERT INTO mfa VALUES ('synthetic-mfa-secret');
            """)

    def test_aggregate_and_no_secrets(self):
        result = inventory(self.path)
        self.assertEqual(result["users"], 2)
        self.assertEqual(result["aliases"], 1)
        self.assertEqual(result["catchall_candidates"], 1)
        self.assertEqual(result["password_scheme_counts"], {"SHA512-CRYPT": 1, "unknown": 1})
        self.assertEqual(result["mfa_records"], 1)
        self.assertFalse(result["migration_ready"])
        output = json.dumps(result)
        for secret in ["example.invalid", "synthetic", "PRIVATE-TOKEN"]:
            self.assertNotIn(secret, output)

    def test_read_only(self):
        before = hashlib.sha256(self.path.read_bytes()).digest()
        inventory(self.path)
        self.assertEqual(before, hashlib.sha256(self.path.read_bytes()).digest())

    def test_missing_file(self):
        path = self.path.parent / "missing.sqlite"
        with self.assertRaises(FileNotFoundError):
            inventory(path)
        self.assertFalse(path.exists())

    def test_unsupported(self):
        with sqlite3.connect(self.path) as db:
            db.execute("DROP TABLE aliases")
        with self.assertRaises(UnsupportedSchema):
            inventory(self.path)

    def test_old_schema(self):
        with sqlite3.connect(self.path) as db:
            db.executescript("DROP TABLE mfa; ALTER TABLE users DROP COLUMN quota;")
        result = inventory(self.path)
        self.assertIsNone(result["mfa_records"])
        self.assertFalse(result["quota_column_present"])

    def test_cli_failure_redacted(self):
        result = subprocess.run([sys.executable, "inventory.py", "--db", str(self.path)+"private"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertNotIn(str(self.path), result.stderr)

    def test_cli_success(self):
        result = subprocess.run([sys.executable, "inventory.py", "--db", str(self.path)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), inventory(self.path))

if __name__ == "__main__":
    unittest.main()
