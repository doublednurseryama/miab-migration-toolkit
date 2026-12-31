"""P13 complete automated migration rehearsal and recovery tests against the mailcow lab (synthetic only).

Flow, using only the toolkit's own commands (`miabmig capture`, `plan`, `sync-plan`,
`provision-apply`, `verify-messages`, `gate-status`, `access-restore`) and its sync
command templates, as an operator would run them:
  1. a MIAB-layout source (users.sqlite with SHA512-CRYPT hashes, aliases with
     permitted_senders, Maildirs under mail/mailboxes/<domain>/<user> served by
     a private Dovecot 2.3) and a fresh capture of mailcow;
  2. the provisioning plan and the sync plan with the same private policy and
     operator inputs (default transport ssh-dsync-push);
  3. `provision-apply`: dry run, execute (staged active=2 mailboxes with
     preserved hashes, aliases, send-as permissions), idempotent re-run;
     re-plan is all exists_skip;
  4. the rendered push templates run over real SSH into a forced command on
     the mailcow host; `verify-messages` after every sync;
  5. recovery: an initial copy killed mid-transfer resumes with the
     incremental template; a sync with the transport down fails without
     changing the target and succeeds once it is back;
  6. cutover: activation, mail on both sides, final sync, verification;
     credential gate: forced change, `gate-status`, `access-restore`;
     alias delivery and send-as on the migrated domain.
Everything is random per run and never printed.
"""
import datetime
import email.utils
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import signal
import smtplib
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from lab.dovecot_lab import DovecotLab  # noqa: E402

PHASE = "P13"
RDOM = "rh.test"
MIAB_SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE,
  password TEXT NOT NULL, extra, privileges TEXT NOT NULL DEFAULT '', quota TEXT NOT NULL DEFAULT '0');
CREATE TABLE aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL UNIQUE,
  destination TEXT NOT NULL, permitted_senders TEXT);
CREATE TABLE auto_aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL UNIQUE,
  destination TEXT NOT NULL, permitted_senders TEXT);
"""  # upstream MIAB schema (setup/mail-users.sh)


class MiabDovecot(DovecotLab):
    """DovecotLab with MIAB's mail layout: STORAGE_ROOT/mail/mailboxes/<domain>/<local> is the Maildir."""

    def __init__(self, root):
        super().__init__(root)
        self.mailboxes = self.root / "mail" / "mailboxes"
        self.mailboxes.mkdir(parents=True, exist_ok=True)
        for p in (self.root / "mail", self.mailboxes):
            os.chmod(p, 0o755)
        self.conf.write_text(self.conf.read_text().replace("mail_location = maildir:~/Maildir",
                                                           "mail_location = maildir:~"))

    def _write_users(self):
        lines = [f"{u}:{pw}:{self.vmail.pw_uid}:{self.vmail.pw_gid}::{self._home(u)}"
                 for u, pw in self.users.items()]
        (self.root / "users").write_text("\n".join(lines) + "\n")

    def _home(self, user):
        local, dom = user.split("@")
        return self.root / "mail" / "mailboxes" / dom / local

    def add_user(self, user, password_field="{PLAIN}synthetic", create_maildir=True):
        home = self._home(user)
        for sub in ("cur", "new", "tmp"):
            (home / sub).mkdir(parents=True, exist_ok=True)
        os.chmod(home.parent, 0o755)
        subprocess.run(["chown", "-R", f"{self.vmail.pw_uid}:{self.vmail.pw_gid}", str(home)], check=True)
        self.users[user] = password_field
        self._write_users()
        return home


def message(tag, size=0):
    body = (f"body {tag}\r\n" + ("x" * 76 + "\r\n") * (size // 78)) if size else f"body {tag}\r\n"
    return (f"From: s@synth.invalid\r\nTo: x@{RDOM}\r\nSubject: {tag}\r\nMessage-ID: <{tag}@synth.invalid>\r\n"
            f"Date: {email.utils.formatdate(0)}\r\n\r\n{body}").encode()


class Rig:
    """sshd on 127.0.0.1:22 (the runner's own SSH is disabled) with a push forced command into dovecot-mailcow."""

    def __init__(self, lab, root, accounts):
        self.lab, self.root = lab, root
        root.mkdir(mode=0o755)
        self.keys = root / "keys"
        self.keys.mkdir(mode=0o700)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "rehearsal", "-f",
                        str(self.keys / "push")], check=True)
        hostkey = root / "host_key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(hostkey)], check=True)
        self.wrapper = Path("/usr/local/sbin/miab-rehearsal-dsync-forced-command")
        shutil.copy(ROOT / "contrib" / "dsync_forced_command.py", self.wrapper)
        os.chmod(self.wrapper, 0o755)
        self.allow = root / "allow.json"
        expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)).isoformat()
        self.allow.write_text(json.dumps({"expires": expires, "accounts": sorted(accounts)}))
        os.chmod(self.allow, 0o600)
        (root / "authorized_keys").write_text(
            f'restrict,from="127.0.0.1",command="{sys.executable} {self.wrapper} --allowlist {self.allow} '
            f'--mailcow-dir {lab.mc} --docker {shutil.which("docker")}" '
            f'{(self.keys / "push.pub").read_text().strip()}\n')
        os.chmod(root / "authorized_keys", 0o600)
        self.config = root / "sshd_config"
        self.config.write_text(f"""Port 22
ListenAddress 127.0.0.1
HostKey {hostkey}
PidFile {root}/sshd.pid
AuthorizedKeysFile {root}/authorized_keys
PermitRootLogin forced-commands-only
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers root
StrictModes yes
UsePAM no
X11Forwarding no
AllowTcpForwarding no
""")
        self.known = root / "known_hosts"
        self.known.write_text("127.0.0.1 " + " ".join((root / "host_key.pub").read_text().split()[:2]) + "\n")
        Path("/run/sshd").mkdir(exist_ok=True)
        self.start()

    def start(self):
        subprocess.run(["/usr/sbin/sshd", "-f", str(self.config)], check=True)
        time.sleep(1)

    def stop(self):
        pid = self.root / "sshd.pid"
        if pid.exists():
            subprocess.run(["kill", pid.read_text().strip()], check=False)
            for _ in range(50):
                if not pid.exists():
                    break
                time.sleep(0.1)

    def render(self, template, account):
        """The toolkit's template with lab values; doveadm gets the source Dovecot's config."""
        text = template.format(ACCOUNT=shlex.quote(account), KEY_FILE=shlex.quote(str(self.keys / "push")),
                               KNOWN_HOSTS=shlex.quote(str(self.known)), TARGET_SSH_USER="root",
                               TARGET_HOST="127.0.0.1")
        argv = shlex.split(text)
        assert argv[0] == "doveadm"
        return argv

    def close(self):
        self.stop()
        self.wrapper.unlink(missing_ok=True)
        shutil.rmtree(self.keys, ignore_errors=True)


def run(lab, fetch_fields, host, base_domain):
    check = lambda name, ok, **d: lab.check(PHASE, name, ok, **d)  # noqa: E731
    work = lab.work / "rehearsal"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(mode=0o700)
    users = {f"h1@{RDOM}": "human", f"h2@{RDOM}": "human", f"svc@{RDOM}": "service"}
    pw = {u: secrets.token_urlsafe(18) for u in users}
    lab.pw.update({f"rehearsal:{u}": v for u, v in pw.items()})  # redacted from the report
    hashes = {u: lab.miab_hash(pw[u]) for u in users}
    lab.src_hash.update({f"rehearsal:{u}": h for u, h in hashes.items()})  # redacted from the report

    # 1. Source.
    srcroot = Path("/var/lib/miab-rehearsal-src")
    shutil.rmtree(srcroot, ignore_errors=True)
    src = MiabDovecot(srcroot)
    for u in users:
        src.add_user(u)
    src.start()
    db = work / "users.sqlite"
    with sqlite3.connect(db) as c:
        c.executescript(MIAB_SCHEMA)
        c.executemany("INSERT INTO users(email,password,quota) VALUES (?,?,?)",
                      [(u, hashes[u], "256M") for u in users])
        c.executemany("INSERT INTO aliases(source,destination,permitted_senders) VALUES (?,?,?)", [
            (f"team@{RDOM}", f"h1@{RDOM},h2@{RDOM}", None),
            (f"info@{RDOM}", f"h1@{RDOM}", f"h2@{RDOM}")])
    c.close()
    os.chmod(db, 0o600)
    h1, h2, svc = f"h1@{RDOM}", f"h2@{RDOM}", f"svc@{RDOM}"
    for u in (h1, svc):
        for n in range(1, 6):
            src.deliver(u, message(f"{u.split('@')[0]}-{n}"))
        src.deliver(u, message(f"{u.split('@')[0]}-sent"), folder="Sent")
        src.doveadm("flags", "add", "-u", u, "\\Seen \\Flagged", "mailbox", "INBOX", "uid", "1")
    # Large enough that an initial copy can be interrupted (run 48878893116: 400 x 48 KB finished in
    # under 1.5 s). Written straight into the Maildir, then indexed by Dovecot.
    big = 1500
    cur = src._home(h2) / "cur"
    for n in range(big):
        data = message(f"h2-{n}", size=48000)
        (cur / f"{1700000000 + n}.M{n}P1.rehearsal,S={len(data)}:2,").write_bytes(data)
    subprocess.run(["chown", "-R", f"{src.vmail.pw_uid}:{src.vmail.pw_gid}", str(cur)], check=True)
    src.doveadm("force-resync", "-u", h2, "INBOX")
    check("source_ready", count(src.export(h2)) == big, messages=count(src.export(h2)))

    # Every step below runs the toolkit's own commands (`miabmig ...`), as an operator would.
    key = work / "api-key"
    key.write_text(lab.api_key + "\n")
    os.chmod(key, 0o600)
    env = dict(os.environ, SSL_CERT_FILE=str(lab.ca))  # the lab's self-signed CA for `capture`
    base_url = f"https://{host}"

    def cli(*args):
        r = subprocess.run([sys.executable, str(ROOT / "miabmig.py"), *map(str, args)], capture_output=True,
                           text=True, env=env, timeout=900, cwd=str(work))
        try:
            out = json.loads(r.stdout) if r.stdout.strip() else None
        except ValueError:
            out = None
        return r.returncode, out, lab.redact(r.stderr)[-300:]

    def capture(name):
        rc, _, err = cli("capture", "--base-url", base_url, "--api-key-file", key, "--out", work / name)
        if rc != 0:
            raise RuntimeError(f"miabmig capture exited {rc}: {err}")
        return work / name

    def private(path):
        return json.loads(Path(path).read_text())

    # 2. Plans.
    pol_file = work / "policy.json"
    pol_file.write_text(json.dumps({"accounts": {svc: {"class": "service", "rotation_plan_ref": "lab"}}}))
    inputs_file = work / "inputs.json"
    inputs_file.write_text(json.dumps({"domains": {RDOM: {"maxquota_mib": 1024, "defquota_mib": 256,
                                                          "quota_mib": 4096, "mailboxes": 10, "aliases": 10}}}))
    for f in (pol_file, inputs_file):
        os.chmod(f, 0o600)
    cap0 = capture("cap0")
    plan_file = work / "provisioning-plan.json"
    rc, _, err = cli("plan", "--db", db, "--api-dir", cap0, "--out", plan_file, "--domain", RDOM,
                     "--policy", pol_file, "--inputs", inputs_file)
    check("cli_plan", rc == 0, rc=rc, stderr=err)
    prov = private(plan_file)
    st = {(a["op"], a["object"]): a for a in prov["actions"]}
    check("plan_domain_and_humans_proposed", st[("create_domain", RDOM)]["status"] == "proposed"
          and all(st[("create_mailbox", u)]["status"] == "proposed" for u in (h1, h2))
          and all(st[("create_mailbox", u)]["params"]["credential"] == "preserve_source_hash" for u in (h1, h2)))
    check("plan_service_needs_verification", st[("create_mailbox", svc)]["status"] == "needs_verification")
    check("plan_humans_gated_and_webmail_locked", all(
        st[("create_mailbox", u)]["params"].get("protocol_gate") and st[("create_mailbox", u)]["params"]["sogo_access"] == 0
        for u in (h1, h2)))
    sync_file = work / "sync-plan.json"
    rc, _, err = cli("sync-plan", "--db", db, "--api-dir", cap0, "--mailboxes-root", src.mailboxes, "--out",
                     sync_file, "--domain", RDOM, "--policy", pol_file, "--inputs", inputs_file)
    check("cli_sync_plan", rc == 0, rc=rc, stderr=err)
    sync = private(sync_file)
    items = {i["account"]: i for i in sync["accounts"]}
    check("sync_plan_default_push_and_initial_backup", sync["transport"] == "ssh-dsync-push" and all(
        items[u]["phases"][0]["method"] == "dsync_backup" and items[u]["phases"][0]["transport"] == "ssh-dsync-push"
        for u in users), statuses=sorted({i["status"] for i in items.values()}))

    # 3. Apply with the guarded executor (`miabmig provision-apply`), dry run first.
    apply_args = ["provision-apply", "--plan", plan_file, "--source-db", db, "--base-url", base_url,
                  "--api-key-file", key, "--ca-file", lab.ca, "--receipt-dir", work / "apply-receipts",
                  "--accept-needs-verification"]  # svc: reviewed rotation reference
    rc, out, err = cli(*apply_args)
    check("cli_provision_apply_dry_run_writes_nothing", rc == 0 and out and set(out["result_counts"]) == {"would_apply"}
          and lab.api()._call("GET", f"/api/v1/get/domain/{RDOM}") in ({}, []),
          counts=(out or {}).get("result_counts"), stderr=err)
    rc, out, err = cli(*apply_args, "--execute")
    check("cli_provision_apply_executes_verified", rc == 0 and out and out["result_counts"] == {"applied_verified": 7},
          counts=(out or {}).get("result_counts"), stderr=err)
    lab.wait_sogo()  # restart_sogo=1 (follow-up reported by the executor)
    rc, out, err = cli(*apply_args, "--execute")
    check("cli_provision_apply_rerun_idempotent", rc == 0 and out and out["result_counts"] == {"already_applied": 7},
          counts=(out or {}).get("result_counts"))
    receipts = "".join(p.read_text() for p in (work / "apply-receipts").glob("provision-apply-*.json"))
    check("apply_receipts_without_secrets", receipts and not any(h in receipts for h in hashes.values())
          and not any(v in receipts for v in pw.values()))
    state, _ = lab.api().mailbox(h1)
    check("staged_mailboxes_login_disabled", state["active"] == "2" and state["force_pw_update"] == "1"
          and state["sogo_access"] == "0")
    replan_file = work / "replan.json"
    rc, _, _ = cli("plan", "--db", db, "--api-dir", capture("cap1"), "--out", replan_file, "--domain", RDOM,
                   "--policy", pol_file, "--inputs", inputs_file)
    replan = private(replan_file)
    rest = {a["status"] for a in replan["actions"]}
    check("replan_after_apply_all_exists_skip", rest == {"exists_skip"}, statuses=sorted(rest))

    # 4. Sync over real SSH with the toolkit's templates.
    rig = Rig(lab, Path("/var/lib/miab-rehearsal-ssh"), users)
    try:
        def go(account, phase_index, timeout=900):
            argv = rig.render(items[account]["phases"][phase_index]["command_template"], account)
            argv = [argv[0], "-c", str(src.conf)] + argv[1:]
            return subprocess.run(argv, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)

        def target(account):
            return lab.dovecot("doveadm", "-f", "tab", "fetch", "-u", account, fetch_fields, "all",
                               check=False).stdout

        def compare(account, drop=()):
            t = "".join(line + "\n" for line in target(account).splitlines() if not any(d in line for d in drop))
            d = Path(tempfile.mkdtemp(prefix="rh-", dir=work))
            (d / "s").mkdir()
            (d / "t").mkdir()
            (d / "s" / f"{account}.tsv").write_text(src.export(account))
            (d / "t" / f"{account}.tsv").write_text(t)
            _, summary, _ = cli("verify-messages", "--source-dir", d / "s", "--target-dir", d / "t")
            shutil.rmtree(d, ignore_errors=True)
            return summary or {"verdict": "verify_messages_failed", "messages_compared": 0}

        for u in (h1, svc):
            r = go(u, 0)
            sm = compare(u)
            check(f"initial_backup_{u.split('@')[0]}", r.returncode == 0 and sm["verdict"] == "consistent_messages"
                  and sm["messages_compared"] == 6, rc=r.returncode, verdict=sm["verdict"])

        # Recovery A: initial copy killed mid-transfer, then the incremental template.
        argv = rig.render(items[h2]["phases"][0]["command_template"], h2)
        stored = vmail_counter(lab, RDOM, "h2")
        proc = subprocess.Popen([argv[0], "-c", str(src.conf)] + argv[1:], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        end = time.time() + 120
        while proc.poll() is None and time.time() < end and stored() < 50:  # kill once copying is under way
            time.sleep(0.05)
        killed = proc.poll() is None
        if killed:
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        partial = count(target(h2))
        interrupted = killed and partial < big
        lab.report.setdefault("notes", []).append(
            f"P13 interruption: killed={killed} stored_files_at_kill={stored()} "
            f"target_messages_after_kill={partial}/{big}")
        if not interrupted:
            lab.report.setdefault("skipped", []).append(
                {"phase": PHASE, "check": "interrupted_initial_copy_resumes",
                 "reason": "the copy finished before it could be interrupted"})
        deadline = time.time() + 300
        r = go(h2, 1)
        while r.returncode != 0 and time.time() < deadline:  # a killed dsync can leave a lock behind
            time.sleep(10)
            r = go(h2, 1)
        sm = compare(h2)
        if interrupted:
            check("interrupted_initial_copy_resumes", r.returncode == 0 and sm["verdict"] == "consistent_messages"
                  and sm["messages_compared"] == big and count(target(h2)) == big,
                  rc=r.returncode, verdict=sm["verdict"], partial_before=partial,
                  **{k: sm.get(k, 0) for k in ("missing_on_target", "uid_changed", "extra_on_target")})
        else:
            check("h2_copy_complete", r.returncode == 0 and sm["verdict"] == "consistent_messages")

        # Recovery B: transport down.
        src.deliver(h1, message("h1-6"))
        before = target(h1)
        rig.stop()
        r = go(h1, 1, timeout=120)
        check("transport_down_sync_fails_target_unchanged", r.returncode != 0 and target(h1) == before,
              rc=r.returncode)
        rig.start()
        r = go(h1, 1)
        sm = compare(h1)
        check("transport_back_sync_succeeds", r.returncode == 0 and sm["verdict"] == "consistent_messages"
              and sm["messages_compared"] == 7, rc=r.returncode, verdict=sm["verdict"])

        # 6. Cutover: activate, mail arrives on mailcow (new MX) while the source still has a late message.
        r = lab.post("/api/v1/edit/mailbox", {"items": sorted(users), "attr": {"active": "1"}})
        state, _ = lab.api().mailbox(h1)
        check("activation_only_changes_active", state["active"] == "1" and state["force_pw_update"] == "1"
              and state["imap_access"] == "0" and state["sogo_access"] == "0")
        src.deliver(h1, message("h1-late-on-source"))
        mid = submit(lab, f"ann@{base_domain}", lab.pw["alias"], [h1], "after-mx")
        got = wait_for(lab, h1, mid)
        check("post_cutover_mail_delivered_to_mailcow", got)
        r = go(h1, 2)
        sm = compare(h1, drop=("after-mx",))
        check("final_sync_complete_and_new_mail_kept", r.returncode == 0 and not any(
              sm.get(k, 0) for k in ("missing_on_target", "size_mismatch", "flag_mismatch", "message_id_mismatch"))
              and sm["messages_compared"] == 8 and mid.strip("<>") in target(h1),
              rc=r.returncode, uid_changed=sm.get("uid_changed", 0))
        # Cutover rollback (owner decision in production): mail that reached mailcow after the MX switch and
        # a flag set on mailcow go back to the source with the plan's reverse template; mailcow is unchanged.
        lab.dovecot("doveadm", "flags", "add", "-u", h1, "\\Answered", "mailbox", "INBOX", "header",
                    "Message-ID", mid, check=False)
        on_mailcow = target(h1)
        argv = rig.render(items[h1]["rollback"]["command_template"], h1)
        r = subprocess.run([argv[0], "-c", str(src.conf)] + argv[1:], capture_output=True, timeout=900,
                           stdin=subprocess.DEVNULL)
        back = src.export(h1)
        line = next((x for x in back.splitlines() if mid.strip("<>") in x), "")
        check("rollback_reverse_sync_brings_post_cutover_mail_back", r.returncode == 0 and bool(line)
              and "\\Answered" in line, rc=r.returncode)
        check("rollback_reverse_sync_leaves_mailcow_unchanged", target(h1) == on_mailcow)
        sm = compare(h1)
        check("after_rollback_source_and_mailcow_match", sm["messages_compared"] == 9 and not any(
              sm.get(k, 0) for k in ("missing_on_target", "size_mismatch", "flag_mismatch", "message_id_mismatch")),
              messages=sm["messages_compared"], uid_changed=sm.get("uid_changed", 0))
        for u in (h2, svc):
            r = go(u, 2)
            sm = compare(u)
            check(f"final_sync_{u.split('@')[0]}", r.returncode == 0 and sm["verdict"] == "consistent_messages",
                  rc=r.returncode, verdict=sm["verdict"])
    finally:
        rig.close()
        src.stop()

    # Credentials: preserved password is gated; forced change; release (protocols and webmail).
    lab.flush_auth_cache()
    lab.expect(PHASE, "preserved_password_gated_imap_refused", lab.imap, h1, pw[h1], "refused")
    before_change = lab.sql_now()
    new = secrets.token_urlsafe(18)
    lab.pw["rehearsal_new"] = new
    check("forced_change_with_preserved_password", lab.ui_change(h1, pw[h1], new))
    gate_file = work / "gate.json"
    rc, summary, err = cli("gate-status", "--plan", plan_file, "--api-dir", capture("cap-gate"), "--changed-after",
                           before_change, "--out", gate_file)
    by = {d["object"]: d for d in private(gate_file)["details"]} if rc == 0 else {}
    check("gate_status_h1_release_candidate_h2_pending", by[h1]["state"] == "release_candidate"
          and by[h2]["state"] == "pending_change" and by[h1]["proposed_action"]["params"].get("sogo_access") == 1,
          states=(summary or {}).get("state_counts"))
    rc, result, err = cli("access-restore", "--gate-file", gate_file, "--base-url", base_url, "--api-key-file", key,
                          "--ca-file", lab.ca, "--receipt-dir", work / "restore-receipts", "--execute")
    check("cli_access_restore_h1_verified", rc == 0 and result and result["result_counts"] == {"enabled_verified": 1},
          counts=(result or {}).get("result_counts"), stderr=err)
    lab.flush_auth_cache()
    lab.expect(PHASE, "released_new_password_imap_ok", lab.imap, h1, new, "ok")
    lab.expect(PHASE, "released_old_password_refused", lab.imap, h1, pw[h1], "refused")
    lab.expect(PHASE, "h2_still_gated", lab.imap, h2, pw[h2], "refused")

    # Aliases on the migrated domain.
    mid = submit(lab, f"ann@{base_domain}", lab.pw["alias"], [f"team@{RDOM}"], "team")
    check("migrated_alias_delivers_to_both", wait_for(lab, h1, mid) and wait_for(lab, h2, mid))
    try:
        mid = submit(lab, h1, new, [f"ann@{base_domain}"], "send-as-info", sender=f"info@{RDOM}")
        refused = False
    except smtplib.SMTPException:
        refused = True
    check("send_as_alias_with_permitted_senders_refused_for_destination", refused)

    # Optional Sieve import (`miabmig sieve-import`, opt-in per account) from the MIAB mail/sieve layout.
    sieve_root = srcroot / "mail" / "sieve"
    sdir = sieve_root / RDOM / "h1"
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "rules.sieve").write_text('require ["fileinto", "mailbox"];\n'
                                      'if header :contains "subject" "lab-filter" { fileinto :create "Lab-Filtered"; }\n')
    (sdir / "vacation.sieve").write_text('require "vacation";\nvacation :days 1 "Away (synthetic)";\n')
    os.symlink(sdir / "rules.sieve", sieve_root / RDOM / "h1.sieve")
    sargs = ["sieve-import", "--sieve-root", sieve_root, "--mailcow-dir", lab.mc, "--account", h1,
             "--receipt-dir", work / "sieve-receipts"]

    def sieve_list():
        out = lab.dovecot("doveadm", "sieve", "list", "-u", h1, check=False).stdout
        return [line.split() for line in out.splitlines() if line.strip()]

    rc, out, err = cli(*sargs)
    check("cli_sieve_import_dry_run_writes_nothing", rc == 0 and out and out["result_counts"] == {"ok": 1}
          and not any(x[:1] == ["rules"] for x in sieve_list()), rc=rc, stderr=err)
    rc, out, err = cli(*sargs, "--execute")
    listed = sieve_list()
    receipts = sorted((work / "sieve-receipts").glob("sieve-import-*.json"))
    exec_entry = (json.loads(receipts[-1].read_text()).get("accounts") or [{}])[0] if receipts else {}
    check("cli_sieve_import_executes", rc == 0 and out and out["result_counts"] == {"ok": 1}
          and ["rules", "ACTIVE"] in [x[:2] for x in listed] and ["vacation"] in [x[:1] for x in listed],
          rc=rc, listed=len(listed), stderr=err, result=exec_entry.get("result"), active=exec_entry.get("active"),
          error=exec_entry.get("error"), scripts=exec_entry.get("scripts"),
          raw_get_edges=[(x[:20], x[-12:]) for x in [lab.dovecot("doveadm", "sieve", "get", "-u", h1, "rules",
                                                                   check=False).stdout]])  # synthetic script
    rc, out, _ = cli(*sargs, "--execute")
    receipts = sorted((work / "sieve-receipts").glob("sieve-import-*.json"))
    last = json.loads(receipts[-1].read_text()) if receipts else {}
    entry = (last.get("accounts") or [{}])[0]
    check("cli_sieve_import_rerun_idempotent", rc == 0 and entry.get("active") == "already_active"
          and all(x["result"] == "already_imported" for x in entry.get("scripts", [{"result": "x"}])))
    check("sieve_receipts_without_script_content", bool(receipts) and not any(
        "fileinto :create" in r.read_text() for r in receipts))
    mid = submit(lab, f"ann@{base_domain}", lab.pw["alias"], [h1], "lab-filter")
    end, folder = time.time() + 90, None
    while time.time() < end and folder is None:
        for line in lab.dovecot("doveadm", "-f", "tab", "fetch", "-u", h1, "mailbox hdr.message-id", "all",
                                check=False).stdout.splitlines():
            if mid.strip("<>") in line:
                folder = line.split("\t")[0]
        if folder is None:
            time.sleep(3)
    check("imported_sieve_rule_files_delivery", folder == "Lab-Filtered", folder=folder)

    # External inbound SMTP (`miabmig inbound-smtp-test`). Postfix's observed client address is recorded for
    # every probe, because mailcow trusts its own Docker subnet (mynetworks_style = subnet).
    inbound = work / "inbound"
    inbound.mkdir(mode=0o700, exist_ok=True)
    primary = subprocess.run(["ip", "-4", "route", "get", "192.0.2.1"], capture_output=True, text=True).stdout
    primary = primary.split(" src ")[1].split()[0]
    args = ["inbound-smtp-test", "--host", host, "--recipient", h2, "--recipient", f"team@{RDOM}",
            "--expect-reject", f"nobody@{RDOM}", "--relay-probe", "probe@elsewhere.invalid",
            # An outside MTA's domain with DNS (lab records below): .invalid gets 450 at every RCPT
            # (reject_unknown_sender_domain, run 48891755720); a domain mailcow serves is refused unauthenticated
            # (554 5.7.1, run 48894038117).
            "--mail-from", "probe@probe-sender.test", "--helo", "probe-sender.test"]

    def observed(since):
        logs = lab.sh("docker", "compose", "logs", "--no-color", "--since", str(int(since) - 5), "postfix-mailcow",
                      check=False).stdout
        return sorted({ln.split("CONNECT from [")[1].split("]")[0] for ln in logs.splitlines()
                       if "CONNECT from [" in ln})

    def result(name):
        f = inbound / name
        return json.loads(f.read_text()) if f.exists() else {}

    # (a) Through Docker's proxy (a container on another bridge): postfix sees mailcow's gateway and trusts it.
    since = time.time()
    subprocess.run(["docker", "run", "--rm", "--add-host", f"{host}:{primary}", "-v", f"{ROOT}:/t:ro",
                    "-v", f"{inbound}:/w", "python:3.12-alpine", "python", "-B", "/t/miabmig.py", *args,
                    "--out", "/w/proxied.json"], capture_output=True, text=True, timeout=600)
    proxied = {d["kind"]: d.get("result") for d in result("proxied.json").get("details", [])}
    clients = observed(since)
    check("known_finding_proxied_source_is_trusted_and_relays", clients == ["172.22.1.1"]
          and proxied.get("relay_probe") == "open_relay", clients=clients, relay=proxied.get("relay_probe"))

    # (b) A real external client: a network namespace routed through the host (DNAT keeps its address).
    ns, ext, gw = "rhext", "198.51.100.2", "198.51.100.1"
    setup = [["ip", "netns", "add", ns], ["ip", "link", "add", "rhext0", "type", "veth", "peer", "name", "rhext1"],
             ["ip", "link", "set", "rhext1", "netns", ns], ["ip", "addr", "add", f"{gw}/30", "dev", "rhext0"],
             ["ip", "link", "set", "rhext0", "up"], ["ip", "-n", ns, "addr", "add", f"{ext}/30", "dev", "rhext1"],
             ["ip", "-n", ns, "link", "set", "rhext1", "up"], ["ip", "-n", ns, "link", "set", "lo", "up"],
             ["ip", "-n", ns, "route", "add", "default", "via", gw]]
    # Run 48892978457: postscreen refused the documentation-range client via zen.spamhaus.org (mailcow enables the
    # open Spamhaus lists when its ASN check passes). Lab only: mailcow's operator-editable dns_blocklists.cf with
    # comments only disables postscreen DNSBL for this probe; the original file is restored afterwards.
    dnsbl = lab.mc / "data" / "conf" / "postfix" / "dns_blocklists.cf"
    dnsbl_saved = dnsbl.read_text() if dnsbl.exists() else None

    def restart_postfix():
        lab.sh("docker", "compose", "restart", "postfix-mailcow")
        end = time.time() + 180
        while time.time() < end:
            try:
                with smtplib.SMTP("127.0.0.1", 25, timeout=15) as c:
                    if c.noop()[0] == 250:
                        return True
            except (smtplib.SMTPException, OSError):
                time.sleep(3)
        return False

    dnsbl.write_text("# Lab: postscreen DNSBL disabled for the synthetic external client.\n")
    # Lab only: DNS for the synthetic outside MTA (A, MX, PTR) in mailcow's editable unbound.conf; restored after.
    unbound = lab.mc / "data" / "conf" / "unbound" / "unbound.conf"
    unbound_saved = unbound.read_text()
    unbound.write_text(unbound_saved.rstrip("\n") + "\n\nserver:\n"
                       '  local-zone: "probe-sender.test." static\n'
                       f'  local-data: "probe-sender.test. A {ext}"\n'
                       '  local-data: "probe-sender.test. MX 10 probe-sender.test."\n'
                       '  local-zone: "100.51.198.in-addr.arpa." static\n'
                       f'  local-data: "{".".join(reversed(ext.split(".")))}.in-addr.arpa. PTR probe-sender.test."\n')
    lab.sh("docker", "compose", "restart", "unbound-mailcow")
    check("lab_postfix_restarted_without_dnsbl", restart_postfix())
    Path(f"/etc/netns/{ns}").mkdir(parents=True, exist_ok=True)
    Path(f"/etc/netns/{ns}/hosts").write_text(f"127.0.0.1 localhost\n{primary} {host}\n")
    try:
        for cmd in setup:
            subprocess.run(cmd, check=True, capture_output=True, timeout=30)
        time.sleep(6)  # keep the proxied probe's log lines out of this window
        since = time.time()
        # Content-filter view of a probe-like message from this client (symbols and score only; synthetic).
        sample = (f"From: probe@probe-sender.test\r\nTo: {h2}\r\nSubject: inbound delivery probe sample\r\n"
                  f"Message-ID: <inbound-probe-sample@probe-sender.test>\r\nDate: {email.utils.formatdate()}\r\n"
                  "\r\nSynthetic inbound delivery probe from the migration toolkit.\r\n")
        sc = lab.sh("docker", "compose", "exec", "-T", "rspamd-mailcow", "rspamc", "-j", "--ip", ext, "--helo",
                    "probe-sender.test", "--from", "probe@probe-sender.test", "--rcpt", h2, "symbols",
                    input_text=sample, check=False)
        try:
            scan = json.loads(sc.stdout)
            check("info_rspamd_view_of_probe", True, score=scan.get("score"), action=scan.get("action"),
                  symbols=sorted(scan.get("symbols", {}))[:40])
        except ValueError:
            check("info_rspamd_view_of_probe", True, unparsed=sc.stdout[-300:])
        since = time.time()
        r = subprocess.run(["ip", "netns", "exec", ns, sys.executable, "-B", str(ROOT / "miabmig.py"), *args,
                            "--retry-deferred", "1", "--retry-wait", "330",
                            "--out", str(inbound / "external.json")], capture_output=True, text=True, timeout=1500)
        clients = observed(since)
    finally:
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)
        subprocess.run(["ip", "link", "del", "rhext0"], capture_output=True)
        shutil.rmtree(f"/etc/netns/{ns}", ignore_errors=True)
        unbound.write_text(unbound_saved)
        lab.sh("docker", "compose", "restart", "unbound-mailcow", check=False)
        if dnsbl_saved is None:
            dnsbl.unlink(missing_ok=True)
        else:
            dnsbl.write_text(dnsbl_saved)
        restored = restart_postfix()
    check("lab_postfix_dnsbl_and_unbound_config_restored", restored and unbound.read_text() == unbound_saved
          and (dnsbl.read_text() if dnsbl.exists() else None) == dnsbl_saved)
    res = result("external.json")
    sm = res.get("summary", {})
    check("inbound_client_address_is_external", clients == [ext], clients=clients)
    check("cli_inbound_smtp_as_expected_from_outside", r.returncode == 0 and sm.get("verdict") == "inbound_as_expected",
          rc=r.returncode, tls=sm.get("tls"), accepted=sm.get("recipients_accepted"),
          unknown_rejected=sm.get("unknown_rejected"), relay_refused=sm.get("relay_refused"),
          deferred=sm.get("deferred"), retried=sm.get("retried"), stderr=lab.redact(r.stderr)[-300:])
    codes = {d["kind"]: d.get("code") for d in res.get("details", [])}
    replies = [(d["kind"], d.get("code"), d.get("reply")) for d in res.get("details", [])]
    check("inbound_unknown_user_5xx_and_relay_refused", isinstance(codes.get("expect_reject"), int)
          and 500 <= codes["expect_reject"] < 600 and isinstance(codes.get("relay_probe"), int)
          and not 200 <= codes["relay_probe"] < 300, codes=codes, replies=replies)
    ids = {d["address"]: d.get("message_id") for d in res.get("details", []) if d["kind"] == "recipient"}
    check("inbound_mail_delivered_into_mailboxes", bool(ids.get(h2)) and wait_for(lab, h2, ids[h2])
          and bool(ids.get(f"team@{RDOM}")) and wait_for(lab, h1, ids[f"team@{RDOM}"])
          and wait_for(lab, h2, ids[f"team@{RDOM}"]))
    shutil.rmtree(srcroot, ignore_errors=True)

    # Separate synthetic policy probe. The forced-change rehearsal above stays unchanged.
    # A new domain with positive limits, an unlimited user, corrected configured route,
    # and a reviewed automatic route from an alias-only domain.
    dom, routing = "approval.test", "routing.test"
    account, landing, automatic = f"user@{dom}", f"route@{dom}", f"postmaster@{routing}"
    password = secrets.token_urlsafe(18)
    lab.pw["approval_probe"] = password
    hashed = lab.miab_hash(password)
    lab.src_hash["approval_probe"] = hashed
    probe_db = work / "approval.sqlite"
    with sqlite3.connect(probe_db) as c:
        c.executescript(MIAB_SCHEMA)
        c.execute("INSERT INTO users(email,password,quota) VALUES (?,?,?)", (account, hashed, "0"))
        c.execute("INSERT INTO aliases(source,destination) VALUES (?,?)", (landing, "old@other.invalid"))
        c.execute("INSERT INTO auto_aliases(source,destination) VALUES (?,?)", (automatic, landing))
    os.chmod(probe_db, 0o600)
    limits = {"maxquota_mib": 512, "defquota_mib": 256, "quota_mib": 2048,
              "mailboxes": 10, "aliases": 20}
    probe_inputs, probe_policy = work / "approval-inputs.json", work / "approval-policy.json"
    probe_inputs.write_text(json.dumps({"domains": {dom: limits, routing: limits},
        "allow_unlimited_quota": [dom], "alias_routes": [
            {"source_kind": "configured", "source": landing,
             "expected_destinations": ["old@other.invalid"], "destinations": [account]},
            {"source_kind": "automatic", "source": automatic,
             "expected_destinations": [landing], "destinations": [landing]}]}))
    probe_policy.write_text(json.dumps({"classes": {"human": {"force_pw_update": False}}}))
    for f in (probe_inputs, probe_policy):
        os.chmod(f, 0o600)
    probe_plan = work / "approval-plan.json"
    rc, _, err = cli("plan", "--db", probe_db, "--api-dir", capture("cap-approval"), "--out", probe_plan,
                     "--policy", probe_policy, "--inputs", probe_inputs)
    if not check("approved_routes_unlimited_plan_ready", rc == 0 and probe_plan.exists()
                 and private(probe_plan)["readiness"]["ready"], rc=rc, stderr=err):
        return
    args = ["provision-apply", "--plan", probe_plan, "--source-db", probe_db, "--base-url", base_url,
            "--api-key-file", key, "--ca-file", lab.ca, "--receipt-dir", work / "approval-receipts"]
    rc, result, err = cli(*args, "--execute")
    if not check("approved_routes_unlimited_apply_verified",
                 rc == 0 and result and result["result_counts"] == {"applied_verified": 5},
                 rc=rc, counts=(result or {}).get("result_counts"), stderr=err):
        return
    lab.wait_sogo()
    state, _ = lab.api().mailbox(account)
    mailbox = lab.api()._call("GET", f"/api/v1/get/mailbox/{account}")
    check("unlimited_no_forced_change_staged", str(mailbox.get("quota")) == "0"
          and state["active"] == "2" and state["force_pw_update"] == "0" and state["sogo_access"] == "0")
    lab.flush_auth_cache()
    lab.expect(PHASE, "approval_staged_login_refused", lab.imap, account, password, "refused")
    mid = submit(lab, f"ann@{base_domain}", lab.pw["alias"], [automatic], "approved-chain")
    check("approved_automatic_chain_delivers", wait_for(lab, account, mid))
    rc, result, _ = cli(*args, "--execute")
    check("approved_routes_idempotent", rc == 0 and result
          and result["result_counts"] == {"already_applied": 5})
    lab.post("/api/v1/edit/mailbox", {"items": [account], "attr": {"active": "1"}})
    lab.flush_auth_cache()
    lab.expect(PHASE, "approval_original_password_after_activation", lab.imap, account, password, "ok")
    lab.expect(PHASE, "approval_original_password_smtp", lab.smtp, account, password, "ok")
    release = work / "approval-gate.json"
    rc, result, err = cli("gate-status", "--plan", probe_plan, "--api-dir", capture("cap-approval-release"),
                          "--changed-after", lab.sql_now(), "--release-webmail-only", "--out", release)
    if not check("approval_explicit_webmail_release_candidate", rc == 0 and result
                 and result["state_counts"] == {"release_candidate": 1}, rc=rc, stderr=err):
        return
    rc, result, err = cli("access-restore", "--gate-file", release, "--base-url", base_url,
                          "--api-key-file", key, "--ca-file", lab.ca,
                          "--receipt-dir", work / "approval-release-receipts", "--execute")
    check("approval_webmail_release_verified", rc == 0 and result
          and result["result_counts"] == {"enabled_verified": 1}, rc=rc, stderr=err)
    lab.flush_auth_cache()
    lab.expect(PHASE, "approval_original_password_webmail", lab.sogo_session, account, password, "ok")
    state, _ = lab.api().mailbox(account)
    check("approval_no_forced_password_change_after_release", state["force_pw_update"] == "0"
          and state["active"] == "1" and state["sogo_access"] == "1")


    # Exercise the new finite quota mapping on real isolated mailcow, without
    # invoking the production entry point or weakening any lab guard.
    finite_dom = "finite-approval.test"
    finite_user = "user@" + finite_dom
    finite_db = work / "finite-approval.sqlite"
    with sqlite3.connect(finite_db) as c:
        c.executescript(MIAB_SCHEMA)
        c.execute("INSERT INTO users(email,password,quota) VALUES (?,?,?)", (finite_user, hashed, "0"))
    os.chmod(finite_db, 0o600)
    finite_inputs = work / "finite-approval-inputs.json"
    finite_inputs.write_text(json.dumps({
        "domains": {finite_dom: {"maxquota_mib": 15360, "defquota_mib": 15360,
                                 "quota_mib": 204800, "mailboxes": 30, "aliases": 100}},
        "unlimited_to_finite_mib": {finite_user: 15360}}))
    os.chmod(finite_inputs, 0o600)
    finite_plan = work / "finite-approval-plan.json"
    rc, _, err = cli("plan", "--db", finite_db, "--api-dir", capture("cap-finite-approval"),
                     "--out", finite_plan, "--policy", probe_policy, "--inputs", finite_inputs)
    if not check("approved_finite_quota_plan_ready", rc == 0 and finite_plan.exists()
                 and private(finite_plan)["readiness"]["ready"], rc=rc, stderr=err):
        return
    rc, result, err = cli("provision-apply", "--plan", finite_plan, "--source-db", finite_db,
                          "--base-url", base_url, "--api-key-file", key, "--ca-file", lab.ca,
                          "--receipt-dir", work / "finite-approval-receipts", "--execute")
    if not check("approved_finite_quota_apply_verified", rc == 0 and result
                 and result["result_counts"] == {"applied_verified": 2}, rc=rc, stderr=err):
        return
    lab.wait_sogo()
    state, _ = lab.api().mailbox(finite_user)
    mailbox = lab.api()._call("GET", f"/api/v1/get/mailbox/{finite_user}")
    check("approved_finite_quota_readback", str(mailbox.get("quota")) == str(15360 * 1024**2)
          and state["active"] == "2" and state["force_pw_update"] == "0" and state["sogo_access"] == "0")
    lab.flush_auth_cache()
    lab.expect(PHASE, "finite_quota_staged_login_refused", lab.imap, finite_user, password, "refused")
    lab.post("/api/v1/edit/mailbox", {"items": [finite_user], "attr": {"active": "1"}})
    lab.flush_auth_cache()
    lab.expect(PHASE, "finite_quota_original_password_after_activation", lab.imap, finite_user, password, "ok")


def count(tsv):
    """Messages in a doveadm -f tab export (the first line is the header)."""
    return sum(1 for line in tsv.splitlines() if line.strip() and not line.startswith("mailbox\t"))


def vmail_counter(lab, domain, local):
    """Callable counting mail files mailcow has stored for one mailbox, read from the host side of the
    vmail volume (mail_crypt-encrypted; only file names are counted)."""
    r = lab.sh("docker", "volume", "ls", "-q", "--filter", "name=vmail-vol-1", check=False)
    names = [n for n in r.stdout.split() if n.endswith("vmail-vol-1")]
    if not names:
        return lambda: 0
    mount = lab.sh("docker", "volume", "inspect", "-f", "{{.Mountpoint}}", names[0]).stdout.strip()
    base = Path(mount) / domain / local

    def stored():
        n = 0
        for dirpath, _, files in os.walk(base):
            if os.path.basename(dirpath) in ("cur", "new"):
                n += len(files)
        return n
    return stored


def submit(lab, user, password, rcpts, tag, sender=None):
    mid = f"<rh-{tag}-{secrets.token_hex(4)}@synth.invalid>"
    sender = sender or user
    body = (f"From: {sender}\r\nTo: {', '.join(rcpts)}\r\nSubject: {tag}\r\nMessage-ID: {mid}\r\n"
            f"Date: {email.utils.formatdate()}\r\n\r\nbody {tag}\r\n")
    with smtplib.SMTP("127.0.0.1", 587, timeout=30) as c:
        c.starttls(context=lab._loose())
        c.login(user, password)
        c.sendmail(sender, rcpts, body)
    return mid


def wait_for(lab, user, mid, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        if mid in lab.dovecot("doveadm", "-f", "tab", "fetch", "-u", user, "hdr.message-id", "all",
                              check=False).stdout:
            return True
        time.sleep(3)
    return False
