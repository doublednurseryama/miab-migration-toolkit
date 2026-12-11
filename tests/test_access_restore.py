"""Lab-only access restore: explicit flags, exact read-back, stop on drift (fake mailcow API)."""
import copy
import http.server
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import unittest

import access_restore
from access_restore import Api, RestoreError, check_lab_host, load_proposals, run
import credential_gate
import miabmig
from policy import GATED_PROTOCOLS

KEY = "synthetic-lab-rw-key"


def attrs(force="0", changed=True, gated="0", **extra):
    a = {"force_pw_update": force, "sogo_access": "1", **{p: gated for p in GATED_PROTOCOLS}, **extra}
    if changed:
        a["passwd_update"] = "2026-12-12 09:00:00"
    return a


class FakeMailcow(http.server.BaseHTTPRequestHandler):
    """Edit semantics as source-read in mailcow 4721f2e: protocol_access replaces all six flags."""
    boxes = {}
    posts = []
    drift = False

    def _send(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        assert self.headers["X-API-Key"] == KEY
        addr = self.path.rsplit("/", 1)[-1]
        box = self.boxes.get(addr)
        self._send({} if box is None else {"username": addr, "active": box["active"], "attributes": box["attributes"]})

    def do_POST(self):
        assert self.headers["X-API-Key"] == KEY and self.path == "/api/v1/edit/mailbox"
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).posts.append(payload)
        attr = payload["attr"]
        for addr in payload["items"]:
            a = self.boxes[addr]["attributes"]
            if "protocol_access" in attr:
                for p in ("imap", "pop3", "smtp", "sieve", "eas", "dav"):
                    a[f"{p}_access"] = "1" if p in attr["protocol_access"] else "0"
            for k, v in attr.items():
                if k.endswith("_access"):
                    a[k] = str(v)
            if "active" in attr:
                self.boxes[addr]["active"] = str(attr["active"])
            if self.drift:
                a["sogo_access"] = "0"
        self._send([{"type": "success", "msg": ["mailbox_modified", payload["items"][0]]}])

    def log_message(self, *a):
        pass


class AccessRestoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeMailcow)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        FakeMailcow.boxes = {
            "bravo@one.invalid": {"active": "1", "attributes": attrs()},
            "parked@one.invalid": {"active": "2", "attributes": attrs()},  # login disabled, mail accepted
            "alpha@one.invalid": {"active": "1", "attributes": attrs(force="1", changed=False)},
        }
        FakeMailcow.posts, FakeMailcow.drift = [], False
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.api = Api(self.base, KEY)
        self.proposals = [(a, list(GATED_PROTOCOLS)) for a in ("bravo@one.invalid", "parked@one.invalid",
                                                                "alpha@one.invalid")]

    def receipts(self):
        return [json.loads(p.read_text()) for p in sorted((self.dir / "r").glob("access-restore-*.json"))]

    def test_plan_only_by_default(self):
        r = run(self.api, self.proposals, self.dir / "r")
        self.assertEqual(r["result_counts"], {"would_enable": 2, "skipped_change_not_recorded": 1})
        self.assertEqual(FakeMailcow.posts, [])

    def test_execute_explicit_flags_and_exact_readback(self):
        r = run(self.api, self.proposals, self.dir / "r", execute=True)
        self.assertEqual(r["result_counts"], {"enabled_verified": 2, "skipped_change_not_recorded": 1})
        for post in FakeMailcow.posts:
            self.assertEqual(set(post["attr"]), set(GATED_PROTOCOLS))  # never protocol_access or active
        self.assertEqual(FakeMailcow.boxes["parked@one.invalid"]["active"], "2")
        self.assertIn("auth cache flush", r["follow_up"])
        self.assertIn("auth cache flush", self.receipts()[0]["follow_up"])
        self.assertEqual(FakeMailcow.boxes["bravo@one.invalid"]["attributes"]["dav_access"], "1")
        rec = self.receipts()[0]
        self.assertEqual(stat.S_IMODE(os.stat(next((self.dir / "r").glob("access-restore-*"))).st_mode), 0o600)
        self.assertNotIn(KEY, json.dumps(rec))
        # A second run finds nothing to do.
        r = run(self.api, self.proposals, self.dir / "r2", execute=True)
        self.assertEqual(r["result_counts"]["already_enabled"], 2)

    def test_readback_drift_stops_the_run(self):
        FakeMailcow.drift = True
        r = run(self.api, self.proposals, self.dir / "r", execute=True)
        self.assertTrue(r["stopped_early"])
        self.assertEqual(r["result_counts"], {"readback_mismatch": 1})
        self.assertEqual(self.receipts()[0]["accounts"][0]["mismatched_fields"], ["sogo_access"])
        self.assertEqual(len(FakeMailcow.posts), 1)

    def test_protocol_access_list_would_disable_unlisted_protocols(self):
        # The pattern this tool avoids: a protocol_access list without dav/eas turns them off.
        box = FakeMailcow.boxes["bravo@one.invalid"]["attributes"]
        box.update({p: "1" for p in GATED_PROTOCOLS})
        self.api._call("POST", "/api/v1/edit/mailbox", {"items": ["bravo@one.invalid"],
                                                        "attr": {"protocol_access": ["imap", "pop3", "smtp", "sieve"]}})
        self.assertEqual((box["dav_access"], box["eas_access"], box["imap_access"]), ("0", "0", "1"))

    def test_strict_values_and_missing_mailbox(self):
        FakeMailcow.boxes["bravo@one.invalid"]["attributes"]["imap_access"] = "yes"
        r = run(self.api, self.proposals[:1], self.dir / "r", execute=True)
        self.assertEqual(r["result_counts"], {"error": 1})
        r = run(self.api, [("ghost@one.invalid", ["imap_access"])], self.dir / "r2", execute=True)
        self.assertEqual(r["result_counts"], {"error": 1})

    def test_lab_host_guard_and_lock(self):
        for ok in ("https://mail.lab.test", "https://x.invalid", "http://127.0.0.1:8080"):
            check_lab_host(ok)
        for bad in ("https://mail.example.com", "https://mail.test.com", "https://box.org"):
            with self.assertRaises(RestoreError):
                check_lab_host(bad)
        (self.dir / "r").mkdir()
        import fcntl
        with open(self.dir / "r" / ".lock", "a") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with self.assertRaises(RestoreError):
                run(self.api, self.proposals, self.dir / "r")

    def test_proposals_accept_webmail_release_only_from_known_flags(self):
        gate = self.dir / "g.json"
        ok = {"op": "edit_mailbox", "object": "a@one.invalid", "params": {"sogo_access": 1, "imap_access": 1}}
        gate.write_text(json.dumps({"details": [{"proposed_action": ok}]}))
        self.assertEqual(load_proposals(gate), [("a@one.invalid", ["sogo_access", "imap_access"])])
        for params in ({"active": 1}, {"sogo_access": 1, "protocol_access": 1}):
            gate.write_text(json.dumps({"details": [{"proposed_action": dict(ok, params=params)}]}))
            with self.assertRaises(RestoreError):
                load_proposals(gate)

    def test_end_to_end_from_gate_status_file(self):
        plan = {"actions": [{"op": "create_mailbox", "object": a, "params": dict(
            {p: 0 for p in GATED_PROTOCOLS}, protocol_gate="enable_after_confirmed_password_change")}
            for a in FakeMailcow.boxes]}
        capture = [{"username": a, "active": b["active"], "attributes": b["attributes"]}
                   for a, b in FakeMailcow.boxes.items()]
        summary, details = credential_gate.evaluate(plan, capture, changed_after="2026-12-12T00:00:00")
        gate = self.dir / "gate.json"
        gate.write_text(json.dumps({"summary": summary, "details": details}))
        self.assertEqual(len(load_proposals(gate)), 2)
        keyfile = self.dir / "key"
        keyfile.write_text(KEY)
        os.chmod(keyfile, 0o600)
        args = ["access-restore", "--gate-file", str(gate), "--base-url", self.base, "--api-key-file", str(keyfile),
                "--receipt-dir", str(self.dir / "r"), "--allow-loopback-http", "--execute"]
        self.assertEqual(miabmig.main(args), 0)
        self.assertEqual(FakeMailcow.boxes["bravo@one.invalid"]["attributes"]["eas_access"], "1")
        bad = copy.deepcopy(args)
        bad[bad.index(self.base)] = "https://mail.example.com"
        self.assertEqual(access_restore.main(bad[1:]), 3)


if __name__ == "__main__":
    unittest.main()
