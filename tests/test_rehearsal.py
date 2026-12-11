"""Offline checks of the lab rehearsal harness (lab/rehearsal.py); the run itself needs the mailcow lab."""
from pathlib import Path
import unittest

from lab import rehearsal
import sync_plan


class RehearsalHarnessTests(unittest.TestCase):
    def rig(self):
        rig = rehearsal.Rig.__new__(rehearsal.Rig)  # no sshd: only template rendering
        rig.keys, rig.known = Path("/k"), Path("/kh")
        return rig

    def test_default_push_templates_render_to_exact_argv(self):
        t = sync_plan.TRANSPORTS[sync_plan.DEFAULT_TRANSPORT]
        argv = self.rig().render(t["dsync_backup"], "a@one.invalid")
        self.assertEqual(argv[:4], ["doveadm", "backup", "-u", "a@one.invalid"])
        self.assertEqual(argv[-5:], ["root@127.0.0.1", "doveadm", "dsync-server", "-u", "a@one.invalid"])
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertNotIn("-R", argv)
        argv = self.rig().render(t["dsync_sync_one_way"], "a@one.invalid")
        self.assertEqual(argv[:5], ["doveadm", "sync", "-1", "-u", "a@one.invalid"])

    def test_hostile_account_stays_one_argument(self):
        argv = self.rig().render(sync_plan.TRANSPORTS["ssh-dsync-push"]["dsync_backup"], "a@x.invalid; id")
        self.assertIn("a@x.invalid; id", argv)
        self.assertNotIn("id", argv)

    def test_message_sizes(self):
        self.assertIn(b"Message-ID: <t@synth.invalid>", rehearsal.message("t"))
        self.assertGreater(len(rehearsal.message("t", size=48000)), 47000)


if __name__ == "__main__":
    unittest.main()


class RollbackPhaseTests(unittest.TestCase):
    def test_reverse_templates_and_profiles(self):
        push = sync_plan.rollback_phase("ssh-dsync-push")
        self.assertTrue(push["optional"])
        self.assertTrue(push["command_template"].startswith("doveadm sync -1 -R -u {ACCOUNT} ssh"))
        pull = sync_plan.rollback_phase("ssh-dsync")
        self.assertTrue(pull["command_template"].startswith("doveadm sync -1 -u {ACCOUNT} ssh"))
        self.assertIn("{SOURCE_HOST}", pull["command_template"])
        self.assertEqual(sync_plan.rollback_phase("hybrid-push")["transport"], "ssh-dsync-push")
        for profile in ("staged-maildir", "backup-restore"):
            self.assertIsNone(sync_plan.rollback_phase(profile))  # no live path back to the source
        argv = RehearsalHarnessTests().rig().render(push["command_template"], "a@one.invalid")
        self.assertEqual(argv[:6], ["doveadm", "sync", "-1", "-R", "-u", "a@one.invalid"])
