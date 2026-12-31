"""Message-level verification and dsync transport/forced-command logic (no Dovecot needed)."""
from contextlib import redirect_stdout
import datetime
import io
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from message_verify import ExportError, compare_dirs, compare_account, main, parse_export, parse_scoped, capture_scoped, capture_main, FIXED, SCOPED
import synthetic

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "contrib"))
import dsync_forced_command as fc  # noqa: E402

HEADER = "mailbox\tuid\tguid\tsize.virtual\tflags\thdr.message-id\n"
SRC = HEADER + ("INBOX\t1\tg1\t100\t\\Seen \\Recent\t<1@synth.invalid>\n"
                "INBOX\t2\tg2\t200\t\t<2@synth.invalid>\n"
                "Sent\t1\tg3\t300\t\\Seen\t<3@synth.invalid>\n"
                "Sent\t2\tg4\t50\t\\Seen\t<4@synth.invalid>\n")


class MessageVerifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.src, self.tgt = Path(self.tmp.name) / "src", Path(self.tmp.name) / "tgt"
        self.src.mkdir()
        self.tgt.mkdir()
        (self.src / "alpha@one.invalid.tsv").write_text(SRC)

    def test_identical(self):
        (self.tgt / "alpha@one.invalid.tsv").write_text(SRC.replace(" \\Recent", ""))
        summary, details = compare_dirs(self.src, self.tgt)
        self.assertEqual((summary["verdict"], summary["messages_compared"]), ("consistent_messages", 4))

    def test_requested_source_export_missing(self):
        (self.tgt / "alpha@one.invalid.tsv").write_text(SRC)
        missing = "bravo@one.invalid"
        (self.tgt / f"{missing}.tsv").write_text(HEADER)
        for accounts, expected_messages in (([missing], 0), (["alpha@one.invalid", missing], 4)):
            with self.subTest(accounts=accounts):
                summary, details = compare_dirs(self.src, self.tgt, accounts)
                self.assertEqual(summary["verdict"], "mismatch")
                self.assertEqual(summary["accounts_missing_export_on_source"], 1)
                self.assertEqual(summary["messages_compared"], expected_messages)
                self.assertNotIn(missing, json.dumps(summary))
                self.assertEqual(details, [{"account": missing,
                                            "issues": [{"issue": "source_export_missing"}]}])
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = main(["--source-dir", str(self.src), "--target-dir", str(self.tgt),
                           "--account", "ALPHA@ONE.INVALID", "--account", missing])
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(stdout.getvalue())["verdict"], "mismatch")

    def test_mismatches(self):
        tgt = HEADER + ("INBOX\t1\tg1\t100\t\t<1@synth.invalid>\n"           # flag lost
                        "INBOX\t7\tg2\t200\t\t<2@synth.invalid>\n"           # uid changed, same guid
                        "Sent\t1\tg3\t301\t\\Seen\t<3@synth.invalid>\n"      # size differs
                        "Sent\t9\tgX\t10\t\t<x@synth.invalid>\n")            # extra; Sent/2 missing
        (self.tgt / "alpha@one.invalid.tsv").write_text(tgt)
        (self.src / "bravo@one.invalid.tsv").write_text(HEADER)
        summary, details = compare_dirs(self.src, self.tgt)
        expect = {"verdict": "mismatch", "flag_mismatch": 1, "uid_changed": 1, "size_mismatch": 1,
                  "missing_on_target": 1, "extra_on_target": 1, "accounts_missing_export_on_target": 1}
        for k, v in expect.items():
            self.assertEqual(summary[k], v, k)
        text = json.dumps(summary)
        for sentinel in synthetic.SENTINELS + ["Sent", "<1@"]:
            self.assertNotIn(sentinel, text)

    def test_bad_exports(self):
        for bad in ("mailbox\tuid\n", HEADER + "INBOX\tx\tg\t1\t\t\n", HEADER + "INBOX\t1\tg\t1\n",
                    HEADER + "INBOX\t1\tg\t1\t\t\nINBOX\t1\tg\t1\t\t\n"):
            with self.assertRaises(ExportError):
                parse_export(bad)
        (self.tgt / "alpha@one.invalid.tsv").write_text("garbage\n")
        self.assertEqual(compare_dirs(self.src, self.tgt)[0]["accounts_unparseable_export"], 1)


class ScopedCaptureTests(unittest.TestCase):
    account = "alpha@one.invalid"
    box = "a" * 32
    # All values synthetic; include a continuation that looks like an entire row.
    raw = b" <one@synth.invalid>\t(comment)\n<two@synth.invalid>\nINBOX\t42\tg\t5\t\t<fake>\n\xff\n"

    def runner(self, payload=None, drift=False, wrong_identity=False):
        calls = []
        def run(args):
            self.assertEqual(args[:5], ["-f", "tab", "fetch", "-u", self.account])
            fields = args[5]
            head = fields.replace(" ", "\t").encode() + b"\n"
            if args[6:] == ["all"]:
                self.assertEqual(fields, " ".join(FIXED))
                calls.append("inventory")
                size = 2 if drift and len(calls) > 1 else 1
                return head + f"{self.box}\t1\tg1\t{size}\t\\Seen\n".encode()
            self.assertEqual(args[6:], ["mailbox-guid", self.box, "uid", "1"])
            value = b"INBOX" if fields.endswith(" mailbox") else self.raw if payload is None else payload
            guid = "wrong" if wrong_identity else "g1"
            return head + f"{self.box}\t1\t{guid}\t".encode() + value + b"\n"
        return run

    def test_lossless_emitted_bytes(self):
        for value in (self.raw, b"", b"\t", b"\n", b" <id> "):
            with self.subTest(value=value):
                data = capture_scoped(self.runner(value), self.account)
                self.assertEqual(data["format"], SCOPED)
                self.assertEqual(data["count"], 1)
                self.assertEqual(data["records"][0]["message_id_sha256"], hashlib.sha256(value).hexdigest())
                self.assertEqual(len(parse_scoped(json.dumps(data), self.account)), 1)
                self.assertNotIn("synth.invalid", json.dumps(data))

    def test_refuse_drift_and_wrong_identity(self):
        for kwargs in ({"drift": True}, {"wrong_identity": True}):
            with self.assertRaises(ExportError):
                capture_scoped(self.runner(**kwargs), self.account)

    def test_capture_cli_private_no_overwrite_and_failure(self):
        from unittest.mock import patch
        from subprocess import CompletedProcess
        from contextlib import redirect_stderr
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / (self.account + ".json")
            argv = ["--account", self.account, "--out", str(out)]
            def process(cmd, **kw):
                self.assertEqual(cmd[0], "doveadm")
                return CompletedProcess(cmd, 0, self.runner()(cmd[1:]), b"")
            with patch("message_verify.subprocess.run", side_effect=process), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(capture_main(argv), 0)
                original = out.read_bytes()
                self.assertEqual(out.stat().st_mode & 0o777, 0o600)
                self.assertEqual(capture_main(argv), 1)
                self.assertEqual(out.read_bytes(), original)
            out.unlink()
            with patch("message_verify.subprocess.run", return_value=CompletedProcess([], 1, b"", b"private detail")), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(capture_main(argv), 1)
                self.assertNotIn("private detail", err.getvalue())
                self.assertFalse(out.exists())

    def test_empty_scoped_capture(self):
        def run(args):
            self.assertEqual(args[6:], ["all"])
            return ("\t".join(FIXED) + "\n").encode()
        data = capture_scoped(run, self.account)
        self.assertEqual(data["count"], 0)
        self.assertEqual(parse_scoped(json.dumps(data), self.account), {})

    def test_strict_envelope(self):
        data = capture_scoped(self.runner(), self.account)
        for update in ({"count": 2}, {"account": "other@one.invalid"}, {"format": "unknown"}):
            with self.assertRaises(ExportError):
                parse_scoped(json.dumps(dict(data, **update)), self.account)
        with self.assertRaises(ExportError):
            parse_scoped('{"format":1,"format":2}')

    def test_legacy_tabs_and_multiline(self):
        row = "INBOX\t1\tg\t1\t\t"
        a = parse_export(HEADER + row + "<id>\ta\n")
        b = parse_export(HEADER + row + "<id>\tb\n")
        self.assertEqual(compare_account(a, b)[0]["message_id_mismatch"], 1)
        with self.assertRaises(ExportError):
            parse_export(HEADER + row + "<id>\n<second>\n")

    def test_guid_matching_is_one_to_one(self):
        def records(*rows):
            return parse_export(HEADER + "".join(f"{box}\t{uid}\t{guid}\t1\t\t<id>\n" for box, uid, guid in rows))
        # Exact match must be reserved, regardless of source iteration order.
        src = records(("B", 2, "g"), ("A", 1, "g"))
        tgt = records(("A", 1, "g"), ("C", 3, "g"))
        counts, _ = compare_account(src, tgt)
        self.assertEqual((counts["matched_messages"], counts["uid_changed"], counts["extra_on_target"]), (2, 1, 0))
        for a, b in ((src, records(("C", 3, "g"))), (records(("C", 3, "g")), src)):
            counts, _ = compare_account(a, b)
            self.assertEqual(counts["matched_messages"], 0)
            self.assertGreater(counts["ambiguous_guid"], 0)
            self.assertEqual(counts["missing_on_target"], len(a))
            self.assertEqual(counts["extra_on_target"], len(b))
        counts, _ = compare_account(src, src)
        self.assertEqual(counts["matched_messages"], 2)
        self.assertEqual(counts["ambiguous_guid"], 0)

    def test_modes_and_duplicate_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, tgt = Path(tmp) / "s", Path(tmp) / "t"
            src.mkdir()
            tgt.mkdir()
            data = capture_scoped(self.runner(), self.account)
            (src / (self.account + ".json")).write_text(json.dumps(data))
            extra = dict(data["records"][0], uid=2, guid="g2")
            target = dict(data, records=data["records"] + [extra], count=2)
            (tgt / (self.account + ".json")).write_text(json.dumps(target))
            self.assertEqual(compare_dirs(src, tgt)[0]["verdict"], "mismatch")
            result = compare_dirs(src, tgt, mode="incremental")[0]
            self.assertEqual((result["verdict"], result["extra_on_target"]), ("source_messages_present", 1))
            (tgt / (self.account + ".tsv")).write_text(HEADER)
            self.assertEqual(compare_dirs(src, tgt)[0]["accounts_unparseable_export"], 1)


class ForcedCommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.allow = Path(self.tmp.name) / "allow.json"
        self.write({"expires": "2030-01-01T00:00:00+00:00", "accounts": ["alpha@one.invalid"]})

    def write(self, data, mode=0o600):
        self.allow.write_text(json.dumps(data))
        os.chmod(self.allow, mode)

    def test_allowed_forms(self):
        for cmd in ("doveadm dsync-server -u alpha@one.invalid", "doveadm dsync-server -uALPHA@one.invalid -U",
                    "doveadm dsync-server -u alpha@one.invalid dsync-server",  # as Dovecot 2.3 sends it over SSH
                    "doveadm dsync-server -u alpha@one.invalid -U dsync-server"):
            self.assertEqual(fc.authorize(cmd, self.allow), "alpha@one.invalid")

    def test_refusals(self):
        for cmd in ("", "doveadm dsync-server -u bravo@one.invalid", "doveadm backup -u alpha@one.invalid",
                    "doveadm dsync-server -u alpha@one.invalid; rm -rf /", "doveadm dsync-server -u $(id)",
                    "sh -c 'doveadm dsync-server -u alpha@one.invalid'", "doveadm dsync-server -u alpha",
                    "doveadm dsync-server -u alpha@one.invalid -x",
                    "doveadm dsync-server -u alpha@one.invalid dsync-server dsync-server",
                    "doveadm dsync-server -u alpha@one.invalid dsync-server -U",
                    "doveadm dsync-server dsync-server", "dsync-server"):
            with self.assertRaises(fc.Denied, msg=cmd):
                fc.authorize(cmd, self.allow)
        self.write({"expires": "2020-01-01T00:00:00+00:00", "accounts": ["alpha@one.invalid"]})
        with self.assertRaises(fc.Denied):
            fc.authorize("doveadm dsync-server -u alpha@one.invalid", self.allow)
        self.write({"expires": "2030-01-01T00:00:00", "accounts": ["alpha@one.invalid"]})
        with self.assertRaises(fc.Denied):
            fc.authorize("doveadm dsync-server -u alpha@one.invalid", self.allow)
        self.write({"expires": "2030-01-01T00:00:00+00:00", "accounts": ["alpha@one.invalid"]}, mode=0o666)
        with self.assertRaises(fc.Denied):
            fc.authorize("doveadm dsync-server -u alpha@one.invalid", self.allow)

    def test_main_denies_without_exec(self):
        os.environ["SSH_ORIGINAL_COMMAND"] = "doveadm dsync-server -u bravo@one.invalid"
        self.addCleanup(os.environ.pop, "SSH_ORIGINAL_COMMAND", None)
        self.assertEqual(fc.main(["--allowlist", str(self.allow), "--doveadm", "/bin/false"]), 1)
        self.assertEqual(fc.main(["--allowlist", str(self.allow), "--doveadm", "/bin/false", "extra", "args"]), 1)


class PushWrapperTests(unittest.TestCase):
    """Target-side (--mailcow-dir) mode: runs dsync-server in dovecot-mailcow, nothing else."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.allow = d / "allow.json"
        self.allow.write_text(json.dumps({"expires": "2099-01-01T00:00:00+00:00", "accounts": ["alpha@one.invalid"]}))
        os.chmod(self.allow, 0o600)
        self.mc = d / "mailcow"
        self.mc.mkdir(mode=0o755)
        (self.mc / "docker-compose.yml").write_text("services: {}\n")
        self.out = d / "argv.txt"
        self.docker = d / "docker"
        self.docker.write_text(f"#!/bin/sh\npwd > {self.out}\nprintf '%s\\n' \"$@\" >> {self.out}\n")
        os.chmod(self.docker, 0o755)

    def run_wrapper(self, original, *extra):
        import subprocess
        env = dict(os.environ, SSH_ORIGINAL_COMMAND=original)
        return subprocess.run([sys.executable, str(ROOT / "contrib" / "dsync_forced_command.py"),
                               "--allowlist", str(self.allow), "--mailcow-dir", str(self.mc),
                               "--docker", str(self.docker), *extra], env=env, capture_output=True, text=True)

    def test_execs_dsync_server_inside_dovecot_mailcow(self):
        r = self.run_wrapper("doveadm dsync-server -u alpha@one.invalid")
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = self.out.read_text().splitlines()
        self.assertEqual(Path(lines[0]).resolve(), self.mc.resolve())
        self.assertEqual(lines[1:], ["compose", "exec", "-T", "dovecot-mailcow", "doveadm", "dsync-server",
                                     "-u", "alpha@one.invalid"])

    def test_refusals(self):
        for cmd in ("doveadm dsync-server -u bravo@one.invalid", "id", "docker compose exec -T dovecot-mailcow sh"):
            r = self.run_wrapper(cmd)
            self.assertEqual((r.returncode, r.stderr.strip()), (1, "dsync access denied"), cmd)
        self.assertFalse(self.out.exists())
        os.chmod(self.mc, 0o777)
        r = self.run_wrapper("doveadm dsync-server -u alpha@one.invalid")
        self.assertEqual(r.returncode, 1)
        os.chmod(self.mc, 0o755)
        (self.mc / "docker-compose.yml").unlink()
        self.assertEqual(self.run_wrapper("doveadm dsync-server -u alpha@one.invalid").returncode, 1)
        self.assertFalse(self.out.exists())


class TransportTests(unittest.TestCase):
    def test_transport_templates(self):
        from sync_plan import TRANSPORTS, _phase
        p = _phase("final", "dsync_sync_one_way")
        self.assertEqual(p["transport"], "ssh-dsync-push")  # default (owner decision 2026-12-11)
        self.assertIn("doveadm sync -1 -u {ACCOUNT} ssh", p["command_template"])
        self.assertNotIn(" -R ", p["command_template"])
        p = _phase("final", "dsync_sync_one_way", profile="ssh-dsync")  # pull stays selectable
        self.assertIn("doveadm sync -1 -R -u {ACCOUNT} ssh", p["command_template"])
        self.assertIn("StrictHostKeyChecking=yes", p["command_template"])
        self.assertTrue(p["command_template"].endswith("doveadm dsync-server -u {ACCOUNT}"))
        self.assertIn("maildir:{STAGING_ROOT}", _phase("final", "dsync_sync_one_way", "staged-maildir")["command_template"])
        for name, templates in TRANSPORTS.items():
            want = "doveadm backup -u" if name == "ssh-dsync-push" else "doveadm backup -R"
            self.assertTrue(templates["dsync_backup"].startswith(want), name)
        push = TRANSPORTS["ssh-dsync-push"]["dsync_sync_one_way"]
        self.assertTrue(push.startswith("doveadm sync -1 -u {ACCOUNT} ssh"))  # no -R: local source -> remote
        self.assertIn("{TARGET_SSH_USER}@{TARGET_HOST}", push)
        self.assertIn("StrictHostKeyChecking=yes", push)


if __name__ == "__main__":
    unittest.main()
