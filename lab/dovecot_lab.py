"""Isolated Dovecot lab for integration tests (synthetic data only).

Starts a private Dovecot master with NO network protocols, its own
base_dir/state_dir and a passwd-file user database under a temporary
directory. Needs root (Dovecot switches to the `vmail` user for mail
access), the Dovecot 2.3 packages and a `vmail` system user. Never point
it at real data.
"""
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import time

CONFIG = """\
log_path = {root}/dovecot.log
base_dir = {root}/run
state_dir = {root}/state
protocols =
ssl = no
first_valid_uid = 100
mail_location = maildir:~/Maildir
passdb {{
  driver = passwd-file
  args = scheme=PLAIN {root}/users
}}
userdb {{
  driver = passwd-file
  args = {root}/users
}}
"""


def available():
    if not (os.geteuid() == 0 and shutil.which("dovecot") and shutil.which("doveadm") and _vmail()):
        return False
    version = subprocess.run(["dovecot", "--version"], capture_output=True, text=True).stdout
    return version.startswith("2.3.")  # config syntax and the lab findings are for Dovecot 2.3


def _vmail():
    try:
        return pwd.getpwnam("vmail")
    except KeyError:
        return None


class DovecotLab:
    def __init__(self, root):
        self.root = Path(root)
        self.vmail = _vmail()
        self.users = {}
        for sub in ("run", "state", "homes"):
            (self.root / sub).mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o755)
        os.chmod(self.root / "homes", 0o755)
        self.conf = self.root / "dovecot.conf"
        self.conf.write_text(CONFIG.format(root=self.root))
        self._write_users()

    def _write_users(self):
        lines = [f"{u}:{pw}:{self.vmail.pw_uid}:{self.vmail.pw_gid}::{self.root / 'homes' / u}"
                 for u, pw in self.users.items()]
        (self.root / "users").write_text("\n".join(lines) + "\n")

    def add_user(self, user, password_field="{PLAIN}synthetic", create_maildir=True):
        home = self.root / "homes" / user
        home.mkdir(parents=True, exist_ok=True)
        if create_maildir:
            for sub in ("cur", "new", "tmp"):
                (home / "Maildir" / sub).mkdir(parents=True, exist_ok=True)
        subprocess.run(["chown", "-R", f"{self.vmail.pw_uid}:{self.vmail.pw_gid}", str(home)], check=True)
        self.users[user] = password_field
        self._write_users()
        return home / "Maildir"

    def start(self):
        subprocess.run(["dovecot", "-c", str(self.conf)], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            if (self.root / "run" / "auth-userdb").exists():
                return
            time.sleep(0.1)
        raise RuntimeError("lab dovecot did not start")

    def reload(self):
        self.doveadm("reload", check=False)
        time.sleep(1)

    def stop(self):
        subprocess.run(["doveadm", "-c", str(self.conf), "stop"], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def doveadm(self, *args, check=True, input_bytes=None):
        return subprocess.run(["doveadm", "-c", str(self.conf), *args], input=input_bytes,
                              capture_output=True, check=check)

    def deliver(self, user, message, folder="INBOX"):
        """Save a message through Dovecot (doveadm save), so indexes and UIDs are real."""
        args = ["save", "-u", user] + (["-m", folder] if folder != "INBOX" else [])
        if folder != "INBOX":
            self.doveadm("mailbox", "create", "-u", user, folder, check=False)
        self.doveadm(*args, input_bytes=message)

    def export(self, user):
        """Per-message TSV, the format message_verify.py reads."""
        return self.doveadm("-f", "tab", "fetch", "-u", user,
                            "mailbox uid guid size.virtual flags hdr.message-id", "all").stdout.decode()
