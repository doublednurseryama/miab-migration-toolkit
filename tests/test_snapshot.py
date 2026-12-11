"""Snapshot consistency, signed manifests and read-only target capture."""
import datetime
import http.server
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

from capture_target import CaptureError, capture, check_base_url, read_api_key
import miabmig
from snapshot import ManifestKeyError, load_key, snapshot_checks
import synthetic

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime.datetime(2026, 12, 10, tzinfo=datetime.timezone.utc)
API_KEY = "synthetic-read-only-key"
ROUTES = {"/api/v1/get/status/version": "version.json", "/api/v1/get/domain/all": "domain_all.json",
          "/api/v1/get/mailbox/all": "mailbox_all.json", "/api/v1/get/alias/all": "alias_all.json",
          "/api/v1/get/alias-domain/all": "alias_domain_all.json"}


class Handler(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):
        Handler.seen.append((self.command, self.path, self.headers.get("X-API-Key")))
        if self.headers.get("X-API-Key") != API_KEY or self.path not in ROUTES:
            self.send_response(401)
            self.end_headers()
            return
        body = json.dumps(synthetic.TARGET[ROUTES[self.path]]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def checks(db, api, **kw):
    return {c["check"]: c for c in snapshot_checks(db, api, **kw)}


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = synthetic.make_miab(self.dir / "users.sqlite")
        self.api = synthetic.make_target(self.dir / "api")

    def test_consistent(self):
        c = checks(self.db, self.api)
        self.assertEqual({k: v["status"] for k, v in c.items()},
                         {"source_snapshot_consistency": "ok", "target_snapshot_window": "ok",
                          "source_target_skew": "ok"})

    def test_journal_wal_and_corruption(self):
        Path(str(self.db) + "-wal").write_bytes(b"x" * 10)
        self.assertEqual(checks(self.db, self.api)["source_snapshot_consistency"]["status"], "decision_required")
        Path(str(self.db) + "-journal").write_bytes(b"x")
        self.assertEqual(checks(self.db, self.api)["source_snapshot_consistency"]["status"], "blocker")
        bad = self.dir / "bad.sqlite"
        bad.write_bytes(b"not a database" * 100)
        c = checks(bad, self.api)["source_snapshot_consistency"]
        self.assertEqual((c["status"], c["quick_check"]), ("blocker", "failed"))

    def test_window_skew_and_capture_record(self):
        files = sorted(self.api.iterdir())
        base = files[0].stat().st_mtime
        os.utime(files[-1], (base + 1000, base + 1000))
        c = checks(self.db, self.api)
        self.assertEqual((c["target_snapshot_window"]["status"], c["target_snapshot_window"]["time_source"]),
                         ("decision_required", "mtime"))
        (self.api / "capture.json").write_text(json.dumps(
            {"started": "2026-12-10T10:00:00+00:00", "finished": "2026-12-10T10:00:04+00:00"}))
        os.utime(self.db, (0, datetime.datetime(2026, 12, 10, 9, 0, tzinfo=datetime.timezone.utc).timestamp()))
        c = checks(self.db, self.api)
        self.assertEqual((c["target_snapshot_window"]["status"], c["target_snapshot_window"]["window_seconds"]),
                         ("ok", 4.0))
        self.assertEqual((c["source_target_skew"]["status"], c["source_target_skew"]["skew_seconds"]),
                         ("decision_required", 3604.0))
        empty = self.dir / "empty"
        empty.mkdir()
        self.assertEqual(checks(self.db, empty)["source_target_skew"]["status"], "unknown")

    def key(self, mode=0o600, data=b"k" * 40):
        path = self.dir / f"key-{mode:o}-{len(data)}"
        path.write_bytes(data)
        os.chmod(path, mode)
        return path

    def test_signed_manifest(self):
        key = load_key(self.key())
        run_a, m = miabmig.run_all(self.db, self.api, self.dir / "runs", now=NOW, manifest_key=key)
        self.assertTrue(m["signed"])
        self.assertEqual(stat.S_IMODE(os.stat(run_a / "manifest.hmac").st_mode), 0o600)
        run_b, _ = miabmig.run_all(self.db, self.api, self.dir / "runs",
                                   now=NOW + datetime.timedelta(days=1), manifest_key=key)
        cli = lambda *a: subprocess.run([sys.executable, str(ROOT / "miabmig.py"), *map(str, a)],
                                        capture_output=True, text=True, cwd=ROOT)
        ok = cli("diff", run_a, run_b, "--manifest-key", self.key())
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertTrue(json.loads(ok.stdout)["manifests_authenticated"])
        self.assertEqual(cli("gate", run_b, "--manifest-key", self.key()).returncode, 1)
        wrong = self.key(data=b"w" * 40)
        self.assertEqual(cli("diff", run_a, run_b, "--manifest-key", wrong).returncode, 4)
        manifest = json.loads((run_b / "manifest.json").read_text())
        manifest["headline"]["plan_blockers"] = []
        (run_b / "manifest.json").write_text(json.dumps(manifest))
        self.assertEqual(cli("gate", run_b, "--manifest-key", self.key()).returncode, 4)
        (run_a / "extra.json").write_text("{}")
        self.assertEqual(cli("diff", run_a, run_b).returncode, 4)
        self.assertEqual(cli("diff", run_a, run_b, "--manifest-key", self.key(mode=0o644)).returncode, 2)
        with self.assertRaises(ManifestKeyError):
            load_key(self.key(data=b"short"))

    def test_capture_read_only_get(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        base = check_base_url(f"http://127.0.0.1:{server.server_port}", allow_loopback_http=True)
        keyfile = self.dir / "api.key"
        keyfile.write_text(API_KEY + "\n")
        os.chmod(keyfile, 0o600)
        Handler.seen.clear()
        record = capture(base, read_api_key(keyfile), self.dir / "snap")
        self.assertEqual({m for m, _, _ in Handler.seen}, {"GET"})
        self.assertEqual(len(Handler.seen), 5)
        snap = self.dir / "snap"
        self.assertEqual(stat.S_IMODE(os.stat(snap).st_mode), 0o700)
        for p in snap.iterdir():
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
            self.assertNotIn(API_KEY, p.read_text())
        self.assertEqual(checks(self.db, snap)["target_snapshot_window"]["time_source"], "capture_record")
        self.assertEqual(record["method"], "GET")
        with self.assertRaises(CaptureError):
            check_base_url(f"http://127.0.0.1:{server.server_port}")
        with self.assertRaises(CaptureError):
            check_base_url("http://synth.invalid", allow_loopback_http=True)
        os.chmod(keyfile, 0o644)
        with self.assertRaises(CaptureError):
            read_api_key(keyfile)
        repo = self.dir / "repo"
        (repo / ".git").mkdir(parents=True)
        from plan import PlanRefused
        with self.assertRaises(PlanRefused):
            capture(base, API_KEY, repo / "snap")


if __name__ == "__main__":
    unittest.main()
