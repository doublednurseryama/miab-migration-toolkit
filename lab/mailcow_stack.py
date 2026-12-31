"""Isolated mailcow integration lab (synthetic only; an ephemeral CI runner or a disposable VM).

Brings up mailcow-dockerized at the pinned commit under the lab name
mail.lab.test (127.0.0.1 via /etc/hosts), then proves end to end:

  P1  stack up, API reachable (self-signed CA of the lab used for TLS)
  P2  provisioning through the API: domain, a gated human mailbox
      (force_pw_update=1, six *_access flags 0), an ungated mailbox, a
      shared mailbox (shared=1) and a never-used import mailbox
  P3  guarded hash import (`hash_import.py`): a plan whose gate state differs
      from the target is refused as a whole; preflight-only by default;
      MIAB-format {SHA512-CRYPT} hashes imported with compare-and-swap,
      read-back and auth-cache flush; re-run idempotent; passwd_update
      untouched; a password changed between preflight and write is not
      overwritten; receipts are 0600 without hashes
  P4  login matrix: preserved password works for IMAP, SMTP AUTH and DAV on
      the ungated mailbox, a wrong one fails; the gated mailbox is denied on
      IMAP, POP3, SMTP and DAV; the shared mailbox is denied
  P5  forced change through the mailcow UI (CSRF-aware session): the
      preserved password signs in, the API is held back until the change,
      `edit/self` sets the new password; force_pw_update becomes 0
  P6  release: `gate-status` on a fresh capture marks the account a
      release candidate, `access-restore --execute` re-enables it with exact
      read-back, auth cache flushed; old password fails, new one works on
      IMAP, SMTP and DAV
  P7  backup-assisted import: a synthetic MIAB-style STORAGE_ROOT is backed
      up with MIAB's Duplicity arguments, restored with `restore-stage`,
      copied into the Dovecot container's private /tmp staging, imported
      with `doveadm backup -R` into the never-used mailbox, and compared
      message by message (`message_verify`); stored files are checked to be
      mail_crypt-encrypted
  P8  credential lifecycle: a UI change rewrites the hash with
      MAILCOW_PASS_SCHEME while a preserved hash is never re-hashed on login;
      a pre-hashed API password is stored verbatim and logs in; rollback
      (`hash-import --rollback`) restores the source hash and gate; without
      a flush the auth cache keeps the rolled-back password working, after
      flush + kick it is refused everywhere and open sessions end;
      gate-status (changed-after = rollback time) is pending again; an
      interrupted rollback is recorded and flushed, and the next run resumes
  P9  native dsync over SSH from a synthetic MIAB-style source Dovecot: push
      (source runs doveadm; mailcow host forced command enters
      dovecot-mailcow) full copy, incremental one-way sync keeping
      target-only mail, source unchanged; refusals over real SSH; pull from
      inside dovecot-mailcow (stock image has no SSH client; added in the
      lab container only)
  P10 (phase key "A") alias and domain-alias migration: a MIAB-schema source
      with a multi-destination alias, an alias with permitted_senders, a
      catch-all and a domain alias is planned with the real planner against
      a fresh capture, applied through the API (lab harness), and checked
      over SMTP: delivery for each kind, unknown address refused, and
      send-as rules (destinations may send as an alias without
      permitted_senders; with them only the listed mailbox may); sender_acl
      read-back; re-plan is all exists_skip; re-apply is idempotent
  P11 (phase key "B") webmail staging lock: a mailbox created with the default
      policy's flags (sogo_access=0) gets no webmail redirect after its
      forced change; the SOGo SSO outcome is measured and recorded; gate-status
      proposes sogo_access with the protocols; access-restore releases it
  P12 (phase key "C") access-control semantics that suspension tooling relies
      on: a protocol_access list switches unlisted protocols (EAS, DAV) off
      and DAV/EAS then fail; explicit single fields change only themselves;
      active is tri-state (2: login refused, mail accepted), kept when
      omitted, activated when sent as 1; after suspension a cached IMAP
      login keeps working until the auth cache is flushed, while DAV/EAS
      (no Dovecot cache) are refused at once
  P13 (phase key "D") complete automated migration rehearsal and recovery
      tests (lab/rehearsal.py): planners -> apply -> push sync over SSH with
      the toolkit's templates -> interruption and transport-failure recovery
      -> cutover and final sync -> credential release -> aliases

Every password is random per run and never printed. The report (JSON) has
results only. Needs root (Docker), git, Duplicity and GnuPG. Never point it
at real hosts or data.
"""
import argparse
import socket
import base64
import email.utils
import http.cookiejar
import http.client
import imaplib
import json
import mailbox
import os
from pathlib import Path
import poplib
import re
import secrets
import shutil
import smtplib
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import access_restore  # noqa: E402
import capture_target  # noqa: E402
import credential_gate  # noqa: E402
from lab import duplicity_lab  # noqa: E402
from lab.mailcow_verify import MAILCOW_COMMIT  # noqa: E402
import message_verify  # noqa: E402
from policy import GATED_PROTOCOLS  # noqa: E402
import restore_stage  # noqa: E402
import hash_import  # noqa: E402

HOST = "mail.lab.test"
DOMAIN = "lab.test"
FETCH_FIELDS = "mailbox uid guid size.virtual flags hdr.message-id"


def sieve_capabilities(stream):
    """Read the quoted capability lines and terminal status of the lab server."""
    capabilities = {}
    for _ in range(32):
        line = stream.readline(4097)
        if re.fullmatch(rb'OK(?: "[^"\r\n]*")?\r\n', line, re.I):
            return capabilities
        match = re.fullmatch(rb'"([A-Z0-9-]+)"(?: "([^"\r\n]*)")?\r\n', line, re.I)
        if not match or len(line) > 4096:
            break
        capabilities[match[1].upper()] = (match[2] or b"").upper().split()
    raise ValueError("invalid ManageSieve capabilities")


def sieve_auth_outcome(line):
    if len(line) <= 4096 and re.fullmatch(rb'OK(?: "[^"\r\n]*")?\r\n', line, re.I):
        return "ok", "authentication accepted"
    if re.fullmatch(rb'NO "(?:Authentication|Authorization) failed\.?"\r\n', line, re.I):
        return "refused", "authentication denied"
    return "error", "unexpected authentication reply"
FETCH_FIELDS = "mailbox uid guid size.virtual flags hdr.message-id"


class LabWebRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.hops = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        destination = urllib.parse.urlsplit(newurl)
        if destination.scheme != "https" or destination.netloc != HOST:
            raise ValueError("redirect left the disposable HTTPS lab")
        self.hops.append((urllib.parse.urlsplit(req.full_url).path, destination.path))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def web_csrf(html):
    match = re.search(r"csrf_token\W{1,6}([0-9a-f]{64})", html)
    return match.group(1) if match else ""


def sogo_login_form(html, user, password):
    # The pinned mailcow template renders the initial public login without a CSRF token.
    if 'name="login_user"' not in html or 'name="pass_user"' not in html:
        raise ValueError("mailcow login form missing")
    form = {"login_user": user, "pass_user": password}
    csrf = web_csrf(html)
    if csrf:
        form["csrf_token"] = csrf
    return urllib.parse.urlencode(form).encode()


def sogo_web_result(user, status, url, content_type, hops):
    if ("/sogo-auth.php", "/") in hops:
        return "refused", "mailcow declined the SSO handoff"
    path = urllib.parse.unquote(urllib.parse.urlsplit(url).path)
    view = path.removeprefix(f"/SOGo/so/{user}/").split("/", 1)[0]
    if (("/sogo-auth.php", "/SOGo/so/") in hops and status == 200 and content_type == "text/html"
            and view in ("Mail", "Calendar", "Contacts")):
        return "ok", "authenticated SOGo module loaded"
    module_url = path.startswith("/SOGo/so/")
    handoff = ("/sogo-auth.php", "/SOGo/so/") in hops
    return "error", f"unexpected SOGo web response: HTTP {status}, handoff={handoff}, module_url={module_url}"
FETCH_FIELDS = "mailbox uid guid size.virtual flags hdr.message-id"


class LabCommandError(RuntimeError):
    pass


class Lab:
    def __init__(self, workdir, report):
        self.work = Path(workdir)
        self.mc = self.work / "mailcow"
        self.report = report
        self.api_key = "lab-" + secrets.token_hex(24)
        self.pw = {name: secrets.token_urlsafe(18)
                   for name in ("gated", "open", "temp", "new", "wrong", "api_hash", "later_g", "later_o", "alias")}
        self.src_hash = {}
        self.ca = None
        self.project = "miablab-" + secrets.token_hex(16)

    # ---- helpers -------------------------------------------------------
    def secrets(self):
        values = [self.api_key, *self.pw.values(), *getattr(self, "src_hash", {}).values()]
        conf = self.mc / "mailcow.conf"
        if conf.exists():
            values += re.findall(r"^(?:DBPASS|DBROOT|REDISPASS)=(.+)$", conf.read_text(), re.M)
        return [v for v in values if v]

    def redact(self, text):
        for value in self.secrets():
            text = text.replace(value, "***")
        return text

    def check(self, phase, name, ok, **detail):
        self.report.setdefault("checks", []).append({"phase": phase, "check": name, "pass": bool(ok), **detail})
        print(f"[{phase}] {name}: {'PASS' if ok else 'FAIL'}", flush=True)
        return ok

    def sh(self, *args, input_text=None, check=True, cwd=None):
        r = subprocess.run(args, input=input_text, capture_output=True, text=True, check=False,
                           cwd=cwd or self.mc, timeout=1800)
        if check and r.returncode != 0:
            tail = (r.stderr or r.stdout or "")[-1200:]
            raise LabCommandError(f"{' '.join(args[:4])} exited {r.returncode}: {tail}")
        return r

    def compose(self, *args, input_text=None, check=True):
        return self.sh(*hash_import.lab_compose(self.mc.resolve(), self.project), *args,
                       input_text=input_text, check=check)

    def dovecot(self, *args, input_text=None, check=True):
        return self.compose("exec", "-T", "dovecot-mailcow", *args, input_text=input_text, check=check)

    def flush_auth_cache(self):
        self.dovecot("doveadm", "auth", "cache", "flush", check=False)

    def tls(self):
        return ssl.create_default_context(cafile=str(self.ca))

    def api(self):
        return access_restore.Api(f"https://{HOST}", self.api_key, self.ca)

    def post(self, path, payload):
        return self.api()._call("POST", path, payload)

    # ---- P1 ------------------------------------------------------------
    def up(self):
        hash_import.check_docker_environment()
        self.work.mkdir(parents=True, exist_ok=True)
        if self.mc.exists() or self.mc.is_symlink():
            raise LabCommandError("synthetic target requires a fresh mailcow checkout")
        self.sh("git", "init", "-q", str(self.mc), cwd=self.work)
        self.sh("git", "remote", "add", "origin", "https://github.com/mailcow/mailcow-dockerized.git")
        self.sh("git", "fetch", "-q", "--depth", "1", "origin", MAILCOW_COMMIT)
        self.sh("git", "checkout", "-q", "FETCH_HEAD")
        env_file = self.mc / ".env"
        if not env_file.exists() and not env_file.is_symlink():
            env_file.symlink_to("mailcow.conf")
        if not env_file.is_symlink() or env_file.resolve() != (self.mc / "mailcow.conf").resolve():
            raise LabCommandError("unexpected Compose environment file")
        # ENABLE_IPV6=false skips mailcow's IPv6/daemon.json configuration (runners have no IPv6).
        env = dict(os.environ, MAILCOW_HOSTNAME=HOST, MAILCOW_TZ="UTC", SKIP_CLAMD="y", ENABLE_IPV6="false")
        r = subprocess.run(["./generate_config.sh", "--dev"], cwd=self.mc, env=env, input="y\n", text=True,
                           capture_output=True, timeout=600)
        if r.returncode != 0 or not (self.mc / "mailcow.conf").exists():
            raise LabCommandError(f"generate_config exited {r.returncode}: {(r.stderr or r.stdout)[-1200:]}")
        conf = (self.mc / "mailcow.conf").read_text()
        for key, value in {"SKIP_LETS_ENCRYPT": "y", "SKIP_IP_CHECK": "y", "SKIP_HTTP_VERIFICATION": "y",
                           "SKIP_FTS": "y", "SKIP_OLEFY": "y", "API_KEY": self.api_key,
                           "API_ALLOW_FROM": "0.0.0.0/0,::/0", "ENABLE_IPV6": "false",
                           "COMPOSE_PROJECT_NAME": self.project,
                           # run 48844378464: unbound's healthcheck (external DNS) failed on the runner
                           "SKIP_UNBOUND_HEALTHCHECK": "y"}.items():
            conf = re.sub(rf"^#?\s*{key}=.*$", f"{key}={value}", conf, flags=re.M) if re.search(
                rf"^#?\s*{key}=", conf, re.M) else conf + f"\n{key}={value}\n"
        (self.mc / "mailcow.conf").write_text(conf)
        os.chmod(self.mc / "mailcow.conf", 0o600)
        self.private_json(self.mc / hash_import.LAB_OVERRIDE, {"services": {
            service: {"labels": {hash_import.LAB_LABEL: self.project}}
            for service in hash_import.LAB_SERVICES
        }})
        hosts = Path("/etc/hosts")
        if HOST not in hosts.read_text():
            with hosts.open("a") as f:
                f.write(f"\n127.0.0.1 {HOST}\n")
        self.compose("pull", "-q")
        try:
            self.compose("up", "-d")
        except LabCommandError as first:  # transient container health failures: one retry, both recorded
            self.report.setdefault("notes", []).append(
                {"phase": "P1", "event": "compose_up_retried", "first_error": self.redact(str(first))[-600:]})
            time.sleep(30)
            self.compose("up", "-d")
        self.private_json(self.mc / hash_import.LAB_BINDING, {
            "project": self.project,
            "files": hash_import.lab_file_digests(self.mc),
            "config": hash_import.digest(json.loads(self.compose("config", "--format", "json").stdout)),
            "engine": self.sh(*hash_import.DOCKER, "info", "--format", "{{.ID}}").stdout.strip(),
            "containers": {service: self.compose("ps", "--no-trunc", "-q", service).stdout.strip()
                           for service in hash_import.LAB_SERVICES},
        })
        self.ca = self.mc / "data" / "assets" / "ssl" / "cert.pem"
        deadline = time.time() + 900
        while time.time() < deadline:
            try:
                if self.ca.exists():
                    version = self.api()._call("GET", "/api/v1/get/status/version")
                    if isinstance(version, dict) and version.get("version"):
                        self.report["mailcow_version"] = str(version["version"])[:40]
                        self.check("P1", "stack_up_api_reachable", True)
                        return self.wait_mail_services(deadline)
            except Exception:  # noqa: BLE001 - still starting
                pass
            time.sleep(10)
        return self.check("P1", "stack_up_api_reachable", False)

    def wait_mail_services(self, deadline):
        """Run 48844887560: the first SMTP connection closed early although later ones worked."""
        import socket
        ready = {}
        for name, port, greeting in (("imap", 143, b"* OK"), ("smtp", 587, b"220")):
            while time.time() < deadline + 300:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=10) as c:
                        if c.recv(64).startswith(greeting):
                            ready[name] = True
                            break
                except OSError:
                    pass
                time.sleep(5)
            ready.setdefault(name, False)
        time.sleep(20)  # postscreen/submission settle
        return self.check("P1", "mail_services_greeting", all(ready.values()), **ready)

    def wait_sogo(self, timeout=300):
        """After the SOGo restart, wait until an unauthenticated DAV request reaches nginx's challenge
        and SOGo answers again (any status other than a 502/503/504 from the proxy)."""
        deadline = time.time() + timeout
        status = None
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"https://{HOST}/SOGo/", timeout=15, context=self.tls()) as r:
                    status = r.status
            except urllib.error.HTTPError as e:
                status = e.code
            except OSError as e:
                status = type(e).__name__
            if isinstance(status, int) and status not in (502, 503, 504):
                time.sleep(10)
                return self.check("P2", "sogo_restarted_and_reachable", True, status=status)
            time.sleep(5)
        return self.check("P2", "sogo_restarted_and_reachable", False, status=str(status))

    # ---- P2 ------------------------------------------------------------
    def provision(self):
        def ok(result):
            entries = result if isinstance(result, list) else [result]
            return all(isinstance(e, dict) and e.get("type") == "success" for e in entries)

        r = self.post("/api/v1/add/domain", {"domain": DOMAIN, "active": "1", "aliases": "20", "mailboxes": "20",
                                             "defquota": "512", "maxquota": "1024", "quota": "4096",
                                             # SOGo builds per-domain user sources at container start
                                             # (bootstrap-sogo.sh); without a restart DAV answers 403
                                             # after nginx auth succeeds (run 48845801751).
                                             "restart_sogo": "1"})
        self.check("P2", "add_domain", ok(r))
        self.wait_sogo()
        gated = {p: "0" for p in GATED_PROTOCOLS}
        boxes = {
            "gated": dict(gated, force_pw_update="1"),
            "open": {"force_pw_update": "0"},
            "import": {"force_pw_update": "0"},
        }
        for local, extra in boxes.items():
            payload = dict({"local_part": local, "domain": DOMAIN, "name": f"Lab {local}", "quota": "512",
                            "password": self.pw["temp"], "password2": self.pw["temp"], "active": "1"}, **extra)
            self.check("P2", f"add_mailbox_{local}", ok(self.post("/api/v1/add/mailbox", payload)))
        r = self.post("/api/v1/add/mailbox", {"local_part": "shared", "domain": DOMAIN, "name": "Lab shared",
                                              "quota": "512", "password": "", "password2": "", "active": "1",
                                              "shared": "1"})
        self.check("P2", "add_shared_mailbox", ok(r))
        state, _ = self.api().mailbox(f"gated@{DOMAIN}")
        self.check("P2", "gated_flags_read_back", all(state[p] == "0" for p in GATED_PROTOCOLS)
                   and state["force_pw_update"] == "1")

    # ---- P3 ------------------------------------------------------------
    def sql_now(self):
        """mailcow database time (the reference for passwd_update)."""
        return hash_import.ComposeTarget(self.mc).sql("SELECT NOW();\n")[0]

    def ui_change(self, user, old, new):
        """The user's own password change through the mailcow UI (CSRF-aware session)."""
        page, token, login = self.web()
        login(user, old)
        _, html = page("/user")
        attr = json.dumps({"user_old_pass": old, "user_new_pass": new, "user_new_pass2": new})
        try:
            _, out = page("/api/v1/edit/self", {"attr": attr, "csrf_token": token(html)})
            return '"success"' in out
        except urllib.error.HTTPError:
            return False

    def miab_hash(self, password):
        crypt = subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=password + "\n",
                               capture_output=True, text=True, check=True).stdout.strip()
        return "{SHA512-CRYPT}" + crypt  # exactly the format MIAB stores (doveadm pw -s SHA512-CRYPT)

    def private_json(self, path, data):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        return path

    def preserve_hashes(self):
        """Import MIAB-format hashes with the toolkit's guarded `hash-import` (hash_import.py)."""
        import sqlite3
        work = self.work / "hash-import"
        work.mkdir(mode=0o700, exist_ok=True)
        self.pw["import"] = secrets.token_urlsafe(18)
        db = work / "users.sqlite"
        with sqlite3.connect(db) as c:  # the MIAB users table columns hash_import reads
            c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT)")
            for local in ("gated", "open", "import"):
                self.src_hash[local] = self.miab_hash(self.pw[local])
            c.executemany("INSERT INTO users(email, password) VALUES (?, ?)",
                          [(f"{local}@{DOMAIN}", self.src_hash[local]) for local in ("gated", "open", "import")])
        c.close()
        os.chmod(db, 0o600)
        gated = dict({p: 0 for p in GATED_PROTOCOLS}, force_pw_update=1)

        def action(local, params, status="proposed"):
            return {"op": "create_mailbox", "object": f"{local}@{DOMAIN}", "status": status,
                    "params": dict(params, credential="preserve_source_hash")}
        good = self.private_json(work / "plan.json", {"actions": [
            action("gated", gated), action("open", {"force_pw_update": 0}),
            action("import", {"force_pw_update": 0}, status="needs_verification")]})  # not proposed: skipped
        drift = self.private_json(work / "plan-drift.json", {"actions": [
            action("open", {"force_pw_update": 0}), action("import", gated)]})  # import is not gated on target
        receipts = work / "receipts"
        hostname = hash_import.mailcow_hostname(self.mc)
        self.check("P3", "lab_hostname_accepted", hash_import.check_lab_hostname(hostname) == HOST)

        def run(plan_file, execute=False, target=None):
            plan = hash_import.load_plan(plan_file)
            hashes = hash_import.load_source_hashes(db, set(plan))
            return hash_import.run(target or hash_import.ComposeTarget(self.mc), plan, hashes, receipts, execute)

        def passwd_update(local):
            rows = hash_import.ComposeTarget(self.mc).sql(
                f"SELECT IFNULL(JSON_UNQUOTE(JSON_EXTRACT(attributes,'$.passwd_update')),'unset') "
                f"FROM mailbox WHERE username='{local}@{DOMAIN}';\n")
            return rows[0] if rows else None

        before_pu = passwd_update("gated")
        r = run(drift, execute=True)
        self.check("P3", "drifted_gate_refuses_whole_run", r["refused"] == "preflight"
                   and r["result_counts"].get("gate_state_differs_from_plan") == 1, counts=r["result_counts"])
        self.expect("P3", "refused_run_wrote_nothing", self.imap, f"open@{DOMAIN}", self.pw["open"], "refused")
        r = run(good)
        self.check("P3", "preflight_only_by_default", r["result_counts"] == {"would_import": 2},
                   counts=r["result_counts"])
        self.hash_db, self.gated_params = db, gated
        r = run(good, execute=True)
        self.imported_at = hash_import.ComposeTarget(self.mc).sql("SELECT NOW();\n")[0]
        self.check("P3", "imported_verified_and_flushed", r["result_counts"] == {"imported_verified": 2}
                   and r["cache_flushed"], counts=r["result_counts"])
        r = run(good, execute=True)
        self.check("P3", "rerun_is_idempotent", r["result_counts"] == {"already_imported": 2},
                   counts=r["result_counts"])
        self.check("P3", "passwd_update_untouched", passwd_update("gated") == before_pu)

        class UserChangesFirst(hash_import.ComposeTarget):
            """Simulates a password change between preflight and write: the real CAS must not overwrite it."""
            def swap(inner, address, *args, **kwargs):
                inner.sql(f"UPDATE mailbox SET password='{{BLF-CRYPT}}changed-by-user' WHERE username='{address}';\n")
                return super().swap(address, *args, **kwargs)
        single = self.private_json(work / "plan-import.json", {"actions": [action("import", {"force_pw_update": 0})]})
        r = run(single, execute=True, target=UserChangesFirst(self.mc))
        rows = hash_import.ComposeTarget(self.mc).sql(
            f"SELECT password='{{BLF-CRYPT}}changed-by-user' FROM mailbox WHERE username='import@{DOMAIN}';\n")
        self.check("P3", "concurrent_change_not_overwritten", r["result_counts"] == {"changed_concurrently": 1}
                   and r["stopped_early"] and rows == ["1"], counts=r["result_counts"])
        receipt_modes = {oct(f.stat().st_mode & 0o777) for f in receipts.glob("hash-import-*.json")}
        leaked = any(self.pw[k] in f.read_text() or "$6$" in f.read_text()
                     for f in receipts.glob("hash-import-*.json") for k in ("gated", "open", "import"))
        self.check("P3", "receipts_private_without_hashes", receipt_modes == {"0o600"} and not leaked,
                   receipts=len(list(receipts.glob("hash-import-*.json"))))

    # ---- protocol probes ----------------------------------------------
    # Probes return (outcome, detail): "ok", "refused" (the server rejected the credentials) or
    # "error" (anything else). Denial checks require "refused", so a broken probe cannot pass them.
    def imap(self, user, password):
        try:
            c = imaplib.IMAP4("127.0.0.1", 143, timeout=20)
            c.starttls(ssl_context=self._loose())
            try:
                c.login(user, password)
            except imaplib.IMAP4.error as e:
                return "refused", str(e)[:200]
            c.logout()
            return "ok", ""
        except (imaplib.IMAP4.error, OSError) as e:
            return "error", f"{type(e).__name__}: {e}"[:200]

    def pop3(self, user, password):
        try:
            c = poplib.POP3("127.0.0.1", 110, timeout=20)
            c.stls(context=self._loose())
            try:
                c.user(user)
                c.pass_(password)
            except poplib.error_proto as e:
                return "refused", str(e)[:200]
            c.quit()
            return "ok", ""
        except (poplib.error_proto, OSError) as e:
            return "error", f"{type(e).__name__}: {e}"[:200]

    def smtp(self, user, password):
        try:
            with smtplib.SMTP("127.0.0.1", 587, timeout=20) as c:
                c.starttls(context=self._loose())
                c.ehlo()
                mechs = c.esmtp_features.get("auth", "")
                try:
                    c.login(user, password)
                except smtplib.SMTPAuthenticationError as e:
                    return "refused", f"{e.smtp_code} {e.smtp_error[:120]!r} mechs={mechs}"
            return "ok", f"mechs={mechs}"
        except (smtplib.SMTPException, OSError) as e:
            return "error", f"{type(e).__name__}: {e}"[:200]

    DAV_PATHS = ("/SOGo/dav/{u}/Calendar/personal/", "/SOGo/dav/{u}/Contacts/personal/", "/SOGo/dav/{u}/")

    def dav(self, user, password):
        """ok if any standard collection answers 207/200; refused only if every path answers 401."""
        token = __import__("base64").b64encode(f"{user}:{password}".encode()).decode()
        statuses = []
        for template in self.DAV_PATHS:
            req = urllib.request.Request(f"https://{HOST}{template.format(u=user)}", method="PROPFIND",
                                         headers={"Depth": "0", "Content-Type": "application/xml",
                                                  "Authorization": f"Basic {token}"},
                                         data=b'<?xml version="1.0"?><propfind xmlns="DAV:"><prop>'
                                              b'<displayname/></prop></propfind>')
            try:
                with urllib.request.urlopen(req, timeout=30, context=self.tls()) as r:
                    statuses.append(r.status)
            except urllib.error.HTTPError as e:
                statuses.append(e.code)
            except OSError as e:
                statuses.append(type(e).__name__)
        detail = "statuses=" + ",".join(map(str, statuses))
        if any(st in (200, 207) for st in statuses):
            return "ok", detail
        if all(st == 401 for st in statuses):
            return "refused", detail
        return "error", detail

    def sieve(self, user, password):
        """Authenticate only after STARTTLS verifies the disposable lab's certificate."""
        try:
            with socket.create_connection(("127.0.0.1", 4190), timeout=20) as plain:
                with plain.makefile("rb") as stream:
                    if b"STARTTLS" not in sieve_capabilities(stream):
                        return "error", "STARTTLS unavailable"
                    plain.sendall(b"STARTTLS\r\n")
                    if sieve_auth_outcome(stream.readline(4097))[0] != "ok":
                        return "error", "STARTTLS rejected"
                with self.tls().wrap_socket(plain, server_hostname=HOST) as secure:
                    with secure.makefile("rb") as stream:
                        if b"PLAIN" not in sieve_capabilities(stream).get(b"SASL", []):
                            return "error", "SASL PLAIN unavailable after TLS"
                        auth = base64.b64encode(f"\0{user}\0{password}".encode())
                        secure.sendall(b'AUTHENTICATE "PLAIN" "' + auth + b'"\r\n')
                        return sieve_auth_outcome(stream.readline(4097))
        except (OSError, ValueError) as exc:
            return "error", type(exc).__name__

    def eas(self, user, password):
        """Check authenticated ActiveSync capability negotiation on the disposable stack."""
        token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
        client = http.client.HTTPSConnection(HOST, timeout=20, context=self.tls())
        try:
            # An explicit connection prevents forwarding credentials on redirects.
            client.request("OPTIONS", "/Microsoft-Server-ActiveSync",
                           headers={"Authorization": f"Basic {token}"})
            response = client.getresponse()
            if (response.status == 200 and response.getheader("MS-ASProtocolVersions")
                    and response.getheader("MS-ASProtocolCommands")):
                return "ok", "ActiveSync protocol versions and commands advertised"
            if response.status == 401:
                return "refused", "HTTP 401"
            return "error", f"unexpected ActiveSync response: HTTP {response.status}"
        except (OSError, http.client.HTTPException) as exc:
            return "error", type(exc).__name__
        finally:
            client.close()

    def web(self):
        """A mailcow UI session: returns (page, token, login). login(user, pw) -> final URL path after redirects."""
        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar),
                                             urllib.request.HTTPSHandler(context=self.tls()))

        def page(path="/", data=None, final=False):
            body = urllib.parse.urlencode(data).encode() if data is not None else None
            with opener.open(f"https://{HOST}{path}", data=body, timeout=60) as r:
                text = r.read().decode("utf-8", "replace")
                return (r.status, text, urllib.parse.urlsplit(r.geturl()).path) if final else (r.status, text)

        def token(html):
            m = re.search(r"csrf_token\W{1,6}([0-9a-f]{64})", html)
            return m.group(1) if m else ""

        def login(user, password):
            _, html = page("/")
            _, _, path = page("/", {"login_user": user, "pass_user": password, "csrf_token": token(html)},
                              final=True)
            return path
        return page, token, login

    def sogo_web(self, page, user):
        """SOGo SSO from an existing UI session: ok if we land in the user's SOGo, refused otherwise."""
        try:
            _, _, path = page(f"/sogo-auth.php?login={urllib.parse.quote(user)}", final=True)
        except urllib.error.HTTPError as e:
            return "refused", f"status={e.code}"
        return ("ok" if path.startswith(f"/SOGo/so/{user}") else "refused"), f"path={path.split('/', 4)[:4]}"

    def sogo_session(self, user, password):
        """Follow mailcow's web SSO handoff using a new synthetic browser session."""
        redirect = LabWebRedirect()
        try:
            opener = urllib.request.build_opener(redirect, urllib.request.ProxyHandler({}),
                                                 urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                                 urllib.request.HTTPSHandler(context=self.tls()))
            root = f"https://{HOST}/"
            with opener.open(root, timeout=20) as response:
                data = sogo_login_form(response.read(1024 * 1024).decode("utf-8", "replace"), user, password)
            with opener.open(root, data=data, timeout=20) as response:
                if response.status != 200:
                    return "error", "unexpected mailcow login response"
            route = "sogo-auth.php?" + urllib.parse.urlencode({"login": user})
            with opener.open(root + route, timeout=20) as response:
                return sogo_web_result(user, response.status, response.geturl(), response.headers.get_content_type(),
                                       redirect.hops)
        except (OSError, ValueError) as exc:
            return "error", type(exc).__name__

    def sogo_direct(self, user, password):
        """SOGo's own login form; mailcow sets random SOGo passwords, so this should never succeed."""
        req = urllib.request.Request(f"https://{HOST}/SOGo/connect", method="POST",
                                     data=json.dumps({"userName": user, "password": password}).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30, context=self.tls()) as r:
                return ("ok" if r.status == 200 else "error"), f"status={r.status}"
        except urllib.error.HTTPError as e:
            return ("refused" if e.code in (401, 403) else "error"), f"status={e.code}"
        except OSError as e:
            return "error", f"{type(e).__name__}: {e}"[:200]

    def expect(self, phase, name, probe, user, password, want):
        outcome, detail = probe(user, password)
        return self.check(phase, name, outcome == want, outcome=outcome, detail=self.redact(detail))

    @staticmethod
    def _loose():
        ctx = ssl.create_default_context()
        ctx.check_hostname = False  # IMAP/SMTP connect to 127.0.0.1; certificate is for the lab name
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    # ---- P4 ------------------------------------------------------------
    def login_matrix(self):
        o, g, s = f"open@{DOMAIN}", f"gated@{DOMAIN}", f"shared@{DOMAIN}"
        self.expect("P4", "preserved_hash_imap", self.imap, o, self.pw["open"], "ok")
        self.expect("P4", "preserved_hash_smtp", self.smtp, o, self.pw["open"], "ok")
        self.expect("P4", "preserved_hash_pop3", self.pop3, o, self.pw["open"], "ok")
        self.expect("P4", "preserved_hash_dav", self.dav, o, self.pw["open"], "ok")
        self.expect("P4", "preserved_hash_sieve", self.sieve, o, self.pw["open"], "ok")
        self.expect("P4", "preserved_hash_eas", self.eas, o, self.pw["open"], "ok")
        self.expect("P4", "wrong_password_sieve_refused", self.sieve, o, self.pw["wrong"], "refused")
        self.expect("P4", "wrong_password_eas_refused", self.eas, o, self.pw["wrong"], "refused")
        page, _, login = self.web()
        landed = login(o, self.pw["open"])
        self.check("P4", "preserved_hash_ui_login_lands_in_sogo", landed.startswith(f"/SOGo/so/{o}"),
                   path=landed.split("/", 4)[:4])
        self.expect("P4", "preserved_hash_sogo_web_sso", self.sogo_session, o, self.pw["open"], "ok")
        self.expect("P4", "wrong_password_sogo_web_refused", self.sogo_session, o, self.pw["wrong"], "refused")
        self.expect("P4", "sogo_direct_login_not_available", self.sogo_direct, o, self.pw["open"], "refused")
        self.expect("P4", "wrong_password_imap_refused", self.imap, o, self.pw["wrong"], "refused")
        self.expect("P4", "temporary_api_password_replaced", self.imap, o, self.pw["temp"], "refused")
        for proto, fn in (("imap", self.imap), ("pop3", self.pop3), ("smtp", self.smtp), ("dav", self.dav),
                          ("sieve", self.sieve), ("eas", self.eas)):
            self.expect("P4", f"gated_{proto}_denied", fn, g, self.pw["gated"], "refused")
        self.expect("P4", "shared_mailbox_has_no_login", self.imap, s, self.pw["temp"], "refused")

    # ---- P5 ------------------------------------------------------------
    def forced_change(self):
        g = f"gated@{DOMAIN}"
        page, token, login = self.web()
        landed = login(g, self.pw["gated"])
        self.check("P5", "pending_change_ui_login_not_sent_to_sogo", not landed.startswith("/SOGo/"),
                   path=landed.split("/", 4)[:4])
        self.expect("P5", "sogo_web_sso_blocked_until_change", lambda u, _p: self.sogo_web(page, u), g, "",
                    "refused")
        try:
            status, held = page("/api/v1/get/mailbox/all")
            api_held = "pending account setup" in held
        except urllib.error.HTTPError as e:
            api_held = e.code == 403
        self.check("P5", "api_held_until_change", api_held)
        _, html = page("/user")
        attr = json.dumps({"user_old_pass": self.pw["gated"], "user_new_pass": self.pw["new"],
                           "user_new_pass2": self.pw["new"]})
        try:
            _, out = page("/api/v1/edit/self", {"attr": attr, "csrf_token": token(html)})
            changed = '"success"' in out
        except urllib.error.HTTPError:
            changed = False
        self.check("P5", "ui_password_change", changed)
        state, recorded = self.api().mailbox(f"gated@{DOMAIN}")
        self.check("P5", "force_flag_cleared_and_change_recorded", state["force_pw_update"] == "0" and recorded)
        self.check("P5", "flags_still_gated_after_change", all(state[p] == "0" for p in GATED_PROTOCOLS))
        # mailcow does not gate SOGo webmail with the six *_access flags (sogo_access is separate and
        # SOGo's own IMAP connection skips the protocol check, mailcowauth.php L86-89): after the change,
        # webmail is available before the protocols are released.
        page2, _, login2 = self.web()
        landed = login2(g, self.pw["new"])
        self.check("P5", "after_change_webmail_available_before_release", landed.startswith(f"/SOGo/so/{g}"),
                   path=landed.split("/", 4)[:4])
        self.expect("P5", "after_change_sieve_still_gated", self.sieve, g, self.pw["new"], "refused")
        self.expect("P5", "after_change_eas_still_gated", self.eas, g, self.pw["new"], "refused")

    # ---- P6 ------------------------------------------------------------
    def release(self):
        tmp = Path(tempfile.mkdtemp(prefix="lab-gate-"))
        cap = tmp / "capture"
        capture_target.capture(f"https://{HOST}", self.api_key, cap,
                               opener=lambda req, timeout: urllib.request.urlopen(req, timeout=timeout,
                                                                                  context=self.tls()))
        plan = {"actions": [{"op": "create_mailbox", "object": f"gated@{DOMAIN}",
                             "params": dict({p: 0 for p in GATED_PROTOCOLS},
                                            protocol_gate="enable_after_confirmed_password_change")}]}
        summary, details = credential_gate.evaluate(plan, json.loads((cap / "mailbox_all.json").read_text()),
                                                    changed_after=self.imported_at)
        self.check("P6", "gate_status_release_candidate", summary["state_counts"] == {"release_candidate": 1})
        proposals = [(d["object"], list(d["proposed_action"]["params"])) for d in details if "proposed_action" in d]
        result = access_restore.run(self.api(), proposals, tmp / "receipts", execute=True)
        self.check("P6", "access_restore_verified", result["result_counts"] == {"enabled_verified": 1})
        self.flush_auth_cache()
        g = f"gated@{DOMAIN}"
        self.expect("P6", "old_password_refused_imap", self.imap, g, self.pw["gated"], "refused")
        self.expect("P6", "new_password_imap", self.imap, g, self.pw["new"], "ok")
        self.expect("P6", "new_password_smtp", self.smtp, g, self.pw["new"], "ok")
        self.expect("P6", "new_password_pop3", self.pop3, g, self.pw["new"], "ok")
        self.expect("P6", "new_password_dav", self.dav, g, self.pw["new"], "ok")
        self.expect("P6", "new_password_sieve", self.sieve, g, self.pw["new"], "ok")
        self.expect("P6", "new_password_eas", self.eas, g, self.pw["new"], "ok")
        self.expect("P6", "old_password_refused_sieve", self.sieve, g, self.pw["gated"], "refused")
        self.expect("P6", "old_password_refused_eas", self.eas, g, self.pw["gated"], "refused")
        shutil.rmtree(tmp, ignore_errors=True)

    # ---- P7 ------------------------------------------------------------
    def backup_import(self):
        tmp = Path(tempfile.mkdtemp(prefix="lab-backup-"))
        storage = tmp / "user-data"
        (storage / "mail" / "mailboxes" / DOMAIN).mkdir(parents=True)  # Maildir(create=True) makes only the leaf
        md = mailbox.Maildir(str(storage / "mail" / "mailboxes" / DOMAIN / "import"), create=True)
        # Lab-only scale probe: unchanged verifier, larger synthetic fixture.
        benchmark_count = 250
        for n in range(1, benchmark_count + 1):
            msg = mailbox.MaildirMessage(
                f"From: s{n}@synth.invalid\r\nTo: import@{DOMAIN}\r\nSubject: lab {n}\r\n"
                f"Message-ID: <lab{n}@synth.invalid>\r\n"
                + ("Message-ID: <duplicate@synth.invalid>\t(comment)\r\n" if n == 1 else "")
                + f"Date: {email.utils.formatdate(0)}\r\n\r\nbody {n}\r\n")
            if n % 2:
                msg.set_flags("S")
                msg.set_subdir("cur")
            md.add(msg)
        (storage / "backup").mkdir()
        key = tmp / "secret_key.txt"
        key.write_text(secrets.token_urlsafe(48) + "\n")
        os.chmod(key, 0o600)
        r = duplicity_lab.backup(storage, tmp / "target", key.read_text().strip(), True, tmp / "cache")
        self.check("P7", "miab_style_encrypted_backup", r.returncode == 0)
        import duplicity_chain
        point = duplicity_chain.analyze([p.name for p in (tmp / "target").iterdir()])["latest_restore_point"]
        res = restore_stage.restore(f"file://{tmp / 'target'}", key, point, "mail/mailboxes", tmp / "staging",
                                    duplicity_lab.command(), execute=True, timeout=900)
        self.check("P7", "restore_stage", res.get("result") == "ok")
        restored = tmp / "staging" / "mailboxes" / DOMAIN / "import"
        self.compose("cp", str(restored), "dovecot-mailcow:/tmp/lab-import")
        self.dovecot("chown", "-R", "vmail:vmail", "/tmp/lab-import")
        user = f"import@{DOMAIN}"
        r = self.dovecot("doveadm", "backup", "-R", "-u", user, "maildir:/tmp/lab-import", check=False)
        self.check("P7", "doveadm_backup_into_never_used_mailbox", r.returncode == 0, stderr_lines=len(r.stderr.splitlines()))
        # Capture through the same binary subprocess interface as production's
        # candidate, never text-mode stdout. Container ID is obtained from the
        # disposable Compose project, not supplied by the operator.
        container = self.compose("ps", "-q", "dovecot-mailcow").stdout.strip()
        if not re.fullmatch(r"[0-9a-f]{12,64}", container):
            raise LabCommandError("invalid isolated Dovecot container ID")
        def checked(prefix, args):
            result = subprocess.run(prefix + args, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=300, check=False)
            if result.returncode or result.stderr:
                raise LabCommandError("benchmark metadata read refused or failed")
            return result.stdout

        def measure(label, prefix):
            previous = None
            for _ in range(2):
                calls = 0
                def run(args):
                    nonlocal calls
                    calls += 1
                    return checked(prefix, args)
                start = time.monotonic()
                data = message_verify.capture_scoped(run, user)
                elapsed = time.monotonic() - start
                valid = data["count"] == benchmark_count and (previous is None or previous == data)
                self.check("P7", label + "_capture", valid, messages=data["count"],
                           duration_seconds=round(elapsed, 3), commands=calls,
                           messages_per_second=round(data["count"] / elapsed, 3))
                print("CAPTURE_BENCHMARK " + json.dumps({"environment": label, "messages": data["count"],
                      "elapsed_seconds": round(elapsed, 3), "commands": calls}), flush=True)
                previous = data
            return previous

        from lab.dovecot_lab import DovecotLab
        with tempfile.TemporaryDirectory(prefix="lab-capture-benchmark-") as local:
            os.chmod(local, 0o755)
            local_lab = DovecotLab(Path(local) / "dovecot")
            local_maildir = local_lab.add_user(user)
            shutil.copytree(restored, local_maildir, dirs_exist_ok=True)
            subprocess.run(["chown", "-R", f"{local_lab.vmail.pw_uid}:{local_lab.vmail.pw_gid}",
                            str(local_maildir)], check=True)
            try:
                local_lab.start()
                measure("bare_dovecot", ["doveadm", "-c", str(local_lab.conf)])
            finally:
                local_lab.stop()

        prefix = ["docker", "exec", container, "doveadm"]
        src = measure("restored_plaintext_container", prefix + ["-o", "mail_location=maildir:/tmp/lab-import"])
        dst = measure("encrypted_mailcow_container", prefix)
        cmp_dir = tmp / "cmp"
        (cmp_dir / "s").mkdir(parents=True)
        (cmp_dir / "t").mkdir()
        (cmp_dir / "s" / f"{user}.json").write_text(json.dumps(src))
        (cmp_dir / "t" / f"{user}.json").write_text(json.dumps(dst))
        summary = message_verify.compare_dirs(cmp_dir / "s", cmp_dir / "t")[0]
        self.check("P7", "message_level_match", summary["verdict"] == "consistent_messages"
                   and summary["messages_compared"] == benchmark_count, verdict=summary["verdict"],
                   messages=summary["messages_compared"])
        files = self.dovecot("sh", "-c", f"find /var/vmail/{DOMAIN}/import -type f -path '*/cur/*' -o "
                                         f"-type f -path '*/new/*'", check=False).stdout.split()
        head = self.dovecot("sh", "-c", f"head -c 8 '{files[0]}' | od -An -c", check=False).stdout.strip() \
            if files else ""
        magic = "".join(head.split())[:7]
        self.check("P7", "stored_mail_is_mail_crypt_encrypted", magic.startswith("CRYPTED"), files=len(files),
                   first_bytes=magic)
        self.dovecot("rm", "-rf", "/tmp/lab-import", check=False)
        shutil.rmtree(tmp, ignore_errors=True)


class _NoFlush(hash_import.ComposeTarget):
    """Rollback without the cache flush and kick, to measure what the flush prevents."""
    def flush(self):
        raise hash_import.ImportRefused("synthetic cache flush failure")


class _StopBeforeSecond(hash_import.ComposeTarget):
    """Interrupts a real run (as Ctrl-C would) before the second write."""
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.swaps = 0

    def swap(self, *a, **k):
        self.swaps += 1
        if self.swaps == 2:
            raise KeyboardInterrupt
        return super().swap(*a, **k)


def _p8(lab):
    """P8 rollback, cache invalidation, hash conversion, pre-hashed API, interruption recovery."""
    t = hash_import.ComposeTarget(lab.mc)
    g, o, i = (f"{x}@{DOMAIN}" for x in ("gated", "open", "import"))

    def prefix(address):
        rows = t.sql(f"SELECT SUBSTRING_INDEX(password,'}}',1) FROM mailbox WHERE username='{address}';\n")
        return (rows[0] + "}") if rows else None

    def stored_equals(address, value):
        return t.sql(f"SELECT password='{hash_import.check_hash(value)}' FROM mailbox "
                     f"WHERE username='{address}';\n") == ["1"]

    conf = (lab.mc / "mailcow.conf").read_text()
    found = re.search(r"^MAILCOW_PASS_SCHEME=(.+)$", conf, re.M)
    scheme = found.group(1).strip() if found else "BLF-CRYPT"
    lab.check("P8", "ui_change_rewrites_hash_with_pass_scheme", prefix(g) == "{" + scheme + "}",
              scheme=scheme, stored_prefix=prefix(g))
    lab.check("P8", "preserved_hash_not_rehashed_after_logins", stored_equals(o, lab.src_hash["open"]))

    # Pre-hashed API password (a separate selectable method): hash_password() passes prefixed values through.
    value = lab.miab_hash(lab.pw["api_hash"])
    r = lab.post("/api/v1/edit/mailbox", {"items": [i], "attr": {"password": value, "password2": value}})
    ok = isinstance(r, list) and all(isinstance(e, dict) and e.get("type") == "success" for e in r)
    t.flush()
    lab.check("P8", "api_prehashed_password_stored_verbatim", ok and stored_equals(i, value))
    lab.expect("P8", "api_prehashed_password_logs_in", lab.imap, i, lab.pw["api_hash"], "ok")

    # Rollback after the user changed the password and was released (end of P6).
    work = lab.work / "hash-import"
    plan_g = lab.private_json(work / "plan-rollback-gated.json", {"actions": [
        {"op": "create_mailbox", "object": g, "status": "proposed",
         "params": dict(lab.gated_params, credential="preserve_source_hash")}]})
    receipts = work / "receipts-rollback"

    def run(plan_file, target, execute=True):
        plan = hash_import.load_plan(plan_file)
        return hash_import.run(target, plan, hash_import.load_source_hashes(lab.hash_db, set(plan)),
                               receipts, execute, mode="rollback")
    lab.expect("P8", "before_rollback_new_password_works", lab.imap, g, lab.pw["new"], "ok")  # warms the cache
    held = imaplib.IMAP4("127.0.0.1", 143, timeout=20)
    held.starttls(ssl_context=lab._loose())
    held.login(g, lab.pw["new"])
    r = run(plan_g, _NoFlush(lab.mc))
    lab.check("P8", "rollback_blocked_until_cache_flush", r["stopped_early"] and not r["cache_flushed"],
              counts=r["result_counts"])
    lab.expect("P8", "auth_cache_masks_rollback_without_flush", lab.imap, g, lab.pw["new"], "ok")
    recovered = run(plan_g, t)
    lab.check("P8", "recovery_flush_and_kick_accepted", recovered["recovery_flush"]
              and recovered["kicked"] == 1 and not recovered["stopped_early"] and not recovered["refused"])
    time.sleep(3)
    try:
        held.noop()
        alive = True
    except (imaplib.IMAP4.abort, imaplib.IMAP4.error, OSError):
        alive = False
    lab.check("P8", "open_session_ended_by_kick", not alive)
    for proto, fn in (("imap", lab.imap), ("pop3", lab.pop3), ("smtp", lab.smtp), ("dav", lab.dav),
                      ("sieve", lab.sieve), ("eas", lab.eas)):
        lab.expect("P8", f"after_flush_new_password_refused_{proto}", fn, g, lab.pw["new"], "refused")
    page, _, login = lab.web()
    landed = login(g, lab.pw["gated"])
    lab.check("P8", "after_rollback_ui_login_not_sent_to_sogo", not landed.startswith("/SOGo/"),
              path=landed.split("/", 4)[:4])
    lab.expect("P8", "rollback_forced_change_blocks_sogo_web", lab.sogo_session, g, lab.pw["gated"], "refused")
    lab.expect("P8", "source_password_gated_again_imap", lab.imap, g, lab.pw["gated"], "refused")
    state, _ = lab.api().mailbox(g)
    lab.check("P8", "forced_change_and_gate_restored", state["force_pw_update"] == "1"
              and all(state[p] == "0" for p in GATED_PROTOCOLS))
    rolled_at = t.sql("SELECT NOW();\n")[0]
    cap = lab.work / "cap-after-rollback"
    capture_target.capture(f"https://{HOST}", lab.api_key, cap,
                           opener=lambda req, timeout: urllib.request.urlopen(req, timeout=timeout,
                                                                              context=lab.tls()))
    summary, _ = credential_gate.evaluate(
        {"actions": [{"op": "create_mailbox", "object": g, "params": dict(
            {p: 0 for p in GATED_PROTOCOLS}, protocol_gate="enable_after_confirmed_password_change")}]},
        json.loads((cap / "mailbox_all.json").read_text()), changed_after=rolled_at)
    lab.check("P8", "gate_status_pending_after_rollback", summary["state_counts"] == {"pending_change": 1})
    r = run(plan_g, t)
    lab.check("P8", "rollback_rerun_idempotent", r["result_counts"] == {"already_rolled_back": 1})

    # Interruption recovery: both accounts changed again, rollback interrupted before the second write.
    for address, key in ((g, "later_g"), (o, "later_o")):
        lab.post("/api/v1/edit/mailbox", {"items": [address],
                                          "attr": {"password": lab.pw[key], "password2": lab.pw[key]}})
    plan_both = lab.private_json(work / "plan-rollback-both.json", {"actions": [
        {"op": "create_mailbox", "object": g, "status": "proposed",
         "params": dict(lab.gated_params, credential="preserve_source_hash")},
        {"op": "create_mailbox", "object": o, "status": "proposed",
         "params": {"force_pw_update": 0, "credential": "preserve_source_hash"}}]})
    t.flush()
    lab.expect("P8", "later_password_works_before_interrupted_run", lab.imap, o, lab.pw["later_o"], "ok")
    before_receipts = set(receipts.glob("hash-rollback-*.json"))
    try:
        run(plan_both, _StopBeforeSecond(lab.mc))
        interrupted = False
    except KeyboardInterrupt:
        interrupted = True
    last, = set(receipts.glob("hash-rollback-*.json")) - before_receipts
    rec = json.loads(last.read_text())
    lab.check("P8", "interrupted_run_recorded_and_flushed", interrupted and rec["interrupted"]
              and rec["cache_flushed"] and (receipts / hash_import.MARKER).exists(), counts=rec["result_counts"])
    lab.expect("P8", "interrupted_written_account_refuses_later_password", lab.imap, g, lab.pw["later_g"],
               "refused")
    lab.expect("P8", "interrupted_unwritten_account_unchanged", lab.imap, o, lab.pw["later_o"], "ok")
    r = run(plan_both, t)
    lab.check("P8", "resume_after_interruption", r["previous_run_interrupted"] and r["recovery_flush"]
              and r["result_counts"] == {"already_rolled_back": 1, "rolled_back_verified": 1}
              and not (receipts / hash_import.MARKER).exists(), counts=r["result_counts"])
    lab.expect("P8", "resumed_account_source_password_works", lab.imap, o, lab.pw["open"], "ok")
    lab.expect("P8", "resumed_account_later_password_refused", lab.imap, o, lab.pw["later_o"], "refused")
    leaked = any(v in f.read_text() for f in receipts.glob("hash-rollback-*.json")
                 for v in (*lab.src_hash.values(), *lab.pw.values()))
    lab.check("P8", "rollback_receipts_without_secrets", not leaked)


def _p9(lab):
    """P9 native dsync over SSH between a synthetic MIAB-style source Dovecot and mailcow (push and pull)."""
    import datetime
    from lab.dovecot_lab import DovecotLab
    root = Path("/var/lib/miab-lab-ssh")  # root-owned: sshd StrictModes checks every parent directory
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(mode=0o755)
    keys = root / "keys"
    keys.mkdir(mode=0o700)
    src = DovecotLab(root / "src")
    push_u, pull_u, other_u = (f"{x}@{DOMAIN}" for x in ("push", "pull", "open"))
    for u in (push_u, pull_u, other_u):
        src.add_user(u)
    src.start()

    def msg(tag):
        return (f"From: s@synth.invalid\r\nTo: x@{DOMAIN}\r\nSubject: {tag}\r\n"
                f"Message-ID: <{tag}@synth.invalid>\r\nDate: {email.utils.formatdate(0)}\r\n\r\nbody {tag}\r\n").encode()
    for u in (push_u, pull_u):
        for n in (1, 2, 3):
            src.deliver(u, msg(f"{u.split('@')[0]}-{n}"))
        src.deliver(u, msg(f"{u.split('@')[0]}-sent"), folder="Sent")
        src.doveadm("flags", "add", "-u", u, "\\Seen \\Flagged", "mailbox", "INBOX", "uid", "1")
    src.deliver(other_u, msg("other-1"))
    for local in ("push", "pull"):
        r = lab.post("/api/v1/add/mailbox", {"local_part": local, "domain": DOMAIN, "name": f"Lab {local}",
                                             "quota": "512", "password": lab.pw["temp"],
                                             "password2": lab.pw["temp"], "active": "1"})
        lab.check("P9", f"add_mailbox_{local}", isinstance(r, list) and r and r[0].get("type") == "success")

    for name in ("push", "pull"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"lab-{name}", "-f", str(keys / name)],
                       check=True)
    hostkey = root / "ssh_host_ed25519_key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(hostkey)], check=True)
    net = json.loads(lab.sh(*hash_import.DOCKER, "network", "inspect",
                            f"{lab.project}_mailcow-network").stdout)[0]
    ipam = [c for c in net["IPAM"]["Config"] if ":" not in c.get("Subnet", "")][0]
    subnet = ipam["Subnet"]
    # mailcow's compose file sets only the subnet; Docker then uses the first host address as gateway
    # (run 48863598987: no "Gateway" key in the IPAM config).
    import ipaddress
    gw = ipam.get("Gateway") or str(next(ipaddress.ip_network(subnet).hosts()))
    wrapper = Path("/usr/local/sbin/miab-lab-dsync-forced-command")
    shutil.copy(ROOT / "contrib" / "dsync_forced_command.py", wrapper)
    os.chmod(wrapper, 0o755)
    expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)).isoformat()

    def allowlist(path, accounts, when=expires):
        path.write_text(json.dumps({"expires": when, "accounts": accounts}))
        os.chmod(path, 0o600)
        return path
    allow_push = allowlist(root / "allow-push.json", [push_u])
    allow_pull = allowlist(root / "allow-pull.json", [pull_u])
    py = sys.executable
    (root / "authorized_keys").write_text(
        f'restrict,from="127.0.0.1",command="{py} {wrapper} --allowlist {allow_push} --mailcow-dir {lab.mc} '
        f'--docker {shutil.which("docker")}" {(keys / "push.pub").read_text().strip()}\n'
        f'restrict,from="{subnet}",command="{py} {wrapper} --allowlist {allow_pull} --doveadm /usr/bin/doveadm '
        f'--doveadm-config {src.conf}" {(keys / "pull.pub").read_text().strip()}\n')
    os.chmod(root / "authorized_keys", 0o600)
    (root / "sshd_config").write_text(f"""Port 2222
ListenAddress 127.0.0.1
ListenAddress {gw}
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
LogLevel VERBOSE
""")
    Path("/run/sshd").mkdir(exist_ok=True)
    lab.check("P9", "sshd_config_valid", lab.sh("/usr/sbin/sshd", "-t", "-f", str(root / "sshd_config"),
                                                 check=False).returncode == 0)
    lab.sh("/usr/sbin/sshd", "-f", str(root / "sshd_config"))
    time.sleep(1)
    host_pub = (root / "ssh_host_ed25519_key.pub").read_text().split()[:2]
    known = root / "known_hosts"
    known.write_text("".join(f"[{h}]:2222 {' '.join(host_pub)}\n" for h in ("127.0.0.1", gw)))
    empty_known = root / "known_hosts_empty"
    empty_known.write_text("")

    def ssh_opts(key, kh=known):
        return ["-p", "2222", "-i", str(key), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={kh}"]

    def push(mode, account, kh=known):
        args = ["backup"] if mode == "backup" else ["sync", "-1"]
        return src.doveadm(*args, "-u", account, "ssh", *ssh_opts(keys / "push", kh), "root@127.0.0.1",
                           "doveadm", "dsync-server", "-u", account, check=False)

    def target_tsv(account):
        return lab.dovecot("doveadm", "-f", "tab", "fetch", "-u", account, FETCH_FIELDS, "all", check=False).stdout

    def compare(source_tsv, dest_tsv):
        d = Path(tempfile.mkdtemp(prefix="lab-p9-"))
        (d / "s").mkdir()
        (d / "t").mkdir()
        (d / "s" / "a.tsv").write_text(source_tsv)
        (d / "t" / "a.tsv").write_text(dest_tsv)
        summary = message_verify.compare_dirs(d / "s", d / "t")[0]
        shutil.rmtree(d, ignore_errors=True)
        return summary

    try:
        # PUSH (no change to mailcow): initial backup into the never-used mailbox, then one-way sync.
        r = push("backup", push_u)
        lab.check("P9", "push_backup_into_never_used_mailbox", r.returncode == 0, rc=r.returncode,
                  stderr_tail=lab.redact(r.stderr.decode("utf-8", "replace"))[-300:])
        sm = compare(src.export(push_u), target_tsv(push_u))
        lab.check("P9", "push_backup_message_level_match", sm["verdict"] == "consistent_messages"
                  and sm["messages_compared"] == 4, verdict=sm["verdict"], messages=sm["messages_compared"])
        # Incremental after mailcow has received mail of its own in INBOX: new source mail in INBOX
        # (its UID is taken on the target) and in Sent (no conflict), plus a flag change.
        lab.dovecot("doveadm", "save", "-u", push_u, input_text=msg("target-only").decode())
        src.deliver(push_u, msg("push-4"))
        src.deliver(push_u, msg("push-sent-2"), folder="Sent")
        src.doveadm("flags", "add", "-u", push_u, "\\Answered", "mailbox", "INBOX", "uid", "2")
        before = src.export(push_u)
        r = push("sync", push_u)
        lab.check("P9", "push_incremental_one_way_sync", r.returncode == 0, rc=r.returncode)
        lab.check("P9", "push_source_not_modified", src.export(push_u) == before)
        dest = target_tsv(push_u)
        kept = "target-only@synth.invalid" in dest
        dest_wo = "".join(line + "\n" for line in dest.splitlines() if "target-only@synth.invalid" not in line)
        sm = compare(before, dest_wo)
        hard = {k: sm.get(k, 0) for k in ("missing_on_target", "size_mismatch", "flag_mismatch",
                                          "message_id_mismatch", "uid_changed")}
        lab.check("P9", "push_incremental_no_loss_or_content_change", kept and sm["messages_compared"] == 6
                  and not any(v for k, v in hard.items() if k != "uid_changed"), target_only_kept=kept,
                  messages=sm["messages_compared"], **hard)

        def uid_of(tsv, mid):
            for line in tsv.splitlines():
                cols = line.split("\t")
                if len(cols) >= 6 and mid in cols[5]:
                    return cols[0], cols[1]
            return None
        s_sent, t_sent = uid_of(before, "push-sent-2@"), uid_of(dest, "push-sent-2@")
        lab.check("P9", "push_incremental_uid_kept_where_no_target_mail", s_sent is not None and s_sent == t_sent)
        s_in, t_in = uid_of(before, "push-4@"), uid_of(dest, "push-4@")
        lab.check("P9", "push_incremental_uid_changes_where_target_received_mail",
                  hard["uid_changed"] == 1 and s_in is not None and t_in is not None and s_in != t_in,
                  uid_changed=hard["uid_changed"])

        # Refusals over real SSH.
        other_before = target_tsv(other_u)
        r = push("sync", other_u)
        lab.check("P9", "unlisted_account_refused_nothing_copied", r.returncode != 0
                  and target_tsv(other_u) == other_before, rc=r.returncode)
        for name, cmd in (("arbitrary_command_refused", ["id"]), ("no_command_refused", [])):
            r = subprocess.run(["ssh", *ssh_opts(keys / "push"), "root@127.0.0.1", *cmd], capture_output=True,
                               text=True, timeout=60, stdin=subprocess.DEVNULL)
            lab.check("P9", name, r.returncode == 1 and "dsync access denied" in r.stderr, rc=r.returncode)
        r = subprocess.run(["ssh", *ssh_opts(keys / "pull"), "root@127.0.0.1", "doveadm", "dsync-server", "-u",
                            pull_u], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        lab.check("P9", "key_used_from_wrong_address_refused", r.returncode == 255, rc=r.returncode)
        r = push("sync", push_u, kh=empty_known)
        lab.check("P9", "unknown_host_key_refused", r.returncode != 0
                  and b"Host key verification failed" in r.stderr, rc=r.returncode)
        allowlist(allow_push, [push_u], when="2020-01-01T00:00:00+00:00")
        r = push("sync", push_u)
        lab.check("P9", "expired_allowlist_refused", r.returncode != 0, rc=r.returncode)
        allowlist(allow_push, [push_u])

        # PULL from inside dovecot-mailcow (needs an SSH client the stock image does not ship).
        has_ssh = lab.dovecot("sh", "-c", "command -v ssh", check=False).returncode == 0
        lab.check("P9", "stock_dovecot_image_has_no_ssh_client", not has_ssh)
        r = lab.dovecot("apk", "add", "--no-cache", "-q", "openssh-client", check=False)
        lab.check("P9", "lab_only_ssh_client_added_to_container", r.returncode == 0)
        lab.compose("cp", str(keys / "pull"), "dovecot-mailcow:/tmp/lab-pull-key")
        lab.compose("cp", str(known), "dovecot-mailcow:/tmp/lab-known-hosts")
        lab.dovecot("chmod", "600", "/tmp/lab-pull-key")
        lab.dovecot("chown", "root:root", "/tmp/lab-pull-key", "/tmp/lab-known-hosts")
        r = lab.dovecot("doveadm", "sync", "-1", "-R", "-u", pull_u, "ssh", "-p", "2222", "-i", "/tmp/lab-pull-key",
                        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                        "-o", "UserKnownHostsFile=/tmp/lab-known-hosts", f"root@{gw}",
                        "doveadm", "dsync-server", "-u", pull_u, check=False)
        lab.check("P9", "pull_one_way_sync_from_container", r.returncode == 0, rc=r.returncode,
                  stderr_tail=lab.redact(r.stderr)[-300:])
        sm = compare(src.export(pull_u), target_tsv(pull_u))
        lab.check("P9", "pull_message_level_match", sm["verdict"] == "consistent_messages"
                  and sm["messages_compared"] == 4, verdict=sm["verdict"], messages=sm["messages_compared"])
    finally:
        lab.dovecot("rm", "-f", "/tmp/lab-pull-key", "/tmp/lab-known-hosts", check=False)
        pid = root / "sshd.pid"
        if pid.exists():
            subprocess.run(["kill", pid.read_text().strip()], check=False)
        src.stop()
        wrapper.unlink(missing_ok=True)
        shutil.rmtree(keys, ignore_errors=True)


def _apply_alias_actions(lab, plan):
    """Lab harness: apply the plan's domain and alias actions through the mailcow API.

    Not a toolkit apply step. edit/mailbox `sender_acl` replaces the mailbox's whole explicit list
    (functions.mailbox.inc.php @ 4721f2e: DELETE ... WHERE logged_in_as, then INSERT), so the plan's
    `add_sender_acl` is applied as read, union, write.
    """
    applied = {}
    for a in plan["actions"]:
        if a["status"] not in ("proposed", "needs_verification"):
            continue
        prm = a["params"]
        if a["op"] == "create_domain":
            r = lab.post("/api/v1/add/domain", {k: str(v) for k, v in prm.items()})
            lab.wait_sogo()
        elif a["op"] == "create_alias_domain":
            r = lab.post("/api/v1/add/alias-domain", {k: str(v) for k, v in prm.items()})
        elif a["op"] == "create_alias":
            r = lab.post("/api/v1/add/alias", {k: str(v) for k, v in prm.items()})
        elif a["op"] in ("edit_mailbox_sender_acl", "remove_mailbox_sender_acl"):
            current = lab.api()._call("GET", f"/api/v1/get/mailbox/{urllib.parse.quote(prm['mailbox'])}")
            have = set(current.get("sender_acl") or [])
            acl = sorted(have | {prm["add_sender_acl"]} if a["op"] == "edit_mailbox_sender_acl"
                         else have - {prm["remove_sender_acl"]})
            # Empty and ["default"] both clear the explicit list (functions.mailbox.inc.php @ 4721f2e);
            # ["default"] is the documented reset value.
            r = lab.post("/api/v1/edit/mailbox", {"items": [prm["mailbox"]],
                                                  "attr": {"sender_acl": acl or ["default"]}})
        else:
            continue
        entries = r if isinstance(r, list) else [r]
        applied[(a["op"], a["object"])] = all(isinstance(e, dict) and e.get("type") == "success" for e in entries)
    return applied


def _p10(lab):
    """P10 alias and domain-alias migration: MIAB-style aliases -> planner -> mailcow API -> SMTP behaviour."""
    import plan as planner
    import sqlite3
    d2, ad = "lab2.test", "aliasdom.test"
    ann, ben = f"ann@{DOMAIN}", f"ben@{DOMAIN}"
    for local in ("ann", "ben"):
        r = lab.post("/api/v1/add/mailbox", {"local_part": local, "domain": DOMAIN, "name": f"Lab {local}",
                                             "quota": "512", "password": lab.pw["temp"],
                                             "password2": lab.pw["temp"], "active": "1", "force_pw_update": "0"})
        lab.check("P10", f"add_mailbox_{local}", isinstance(r, list) and r and r[0].get("type") == "success")
    work = lab.work / "p10"
    work.mkdir(mode=0o700, exist_ok=True)
    db = work / "users.sqlite"
    db.unlink(missing_ok=True)
    with sqlite3.connect(db) as c:
        c.executescript("""
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE,
  password TEXT NOT NULL, extra, privileges TEXT NOT NULL DEFAULT '', quota TEXT NOT NULL DEFAULT '0');
CREATE TABLE aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL UNIQUE,
  destination TEXT NOT NULL, permitted_senders TEXT);
CREATE TABLE auto_aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL UNIQUE,
  destination TEXT NOT NULL, permitted_senders TEXT);""")  # upstream MIAB schema (setup/mail-users.sh)
        c.executemany("INSERT INTO users(email,password,quota) VALUES (?,?,?)",
                      [(u, lab.miab_hash(lab.pw["temp"]), "512M") for u in (ann, ben)])
        c.executemany("INSERT INTO aliases(source,destination,permitted_senders) VALUES (?,?,?)", [
            (f"sales@{DOMAIN}", f"{ann},{ben}", None),          # multi-destination; destinations may send as it
            (f"team@{DOMAIN}", ben, ann),                       # permitted_senders: only ann may send as it
            (f"@{d2}", ann, None),                              # catch-all on a domain the plan creates
            (f"@{ad}", f"@{DOMAIN}", None),                     # domain alias
        ])
    c.close()
    os.chmod(db, 0o600)
    inputs = {"domains": {d2: {"maxquota_mib": 1024, "defquota_mib": 512, "quota_mib": 4096,
                               "mailboxes": 10, "aliases": 10}}}

    def capture(name):
        cap = work / name
        shutil.rmtree(cap, ignore_errors=True)
        capture_target.capture(f"https://{HOST}", lab.api_key, cap,
                               opener=lambda req, timeout: urllib.request.urlopen(req, timeout=timeout,
                                                                                  context=lab.tls()))
        return cap

    plan = planner.build_plan(db, capture("cap-before"), inputs=inputs)
    st = {(a["op"], a["object"]): a["status"] for a in plan["actions"]}
    want = {("create_domain", DOMAIN): "exists_skip", ("create_domain", d2): "proposed",
            ("create_alias_domain", ad): "proposed", ("create_alias", f"sales@{DOMAIN}"): "proposed",
            ("create_alias", f"team@{DOMAIN}"): "proposed", ("create_alias", f"@{d2}"): "proposed",
            ("edit_mailbox_sender_acl", f"{ann}|team@{DOMAIN}"): "proposed",  # target ACL known and empty
            ("create_mailbox", ann): "exists_skip", ("create_mailbox", ben): "exists_skip"}
    lab.check("P10", "plan_statuses_as_expected", all(st.get(k) == v for k, v in want.items())
              # The lab target also holds earlier phases' mailboxes, which the source does not list.
              and plan["plan_blockers"] == ["destination_only_mailboxes"], blockers=plan["plan_blockers"], unexpected=sorted(f"{k[0]}:{st.get(k)}" for k, v in want.items()
                                                                if st.get(k) != v))
    sales = next(a for a in plan["actions"] if a["object"] == f"sales@{DOMAIN}")["params"]
    team = next(a for a in plan["actions"] if a["object"] == f"team@{DOMAIN}")["params"]
    lab.check("P10", "plan_maps_permitted_senders_to_sender_allowed", sales.get("sender_allowed") == 1
              and team.get("sender_allowed") == 0)
    applied = _apply_alias_actions(lab, plan)
    lab.check("P10", "plan_actions_applied", len(applied) == 6 and all(applied.values()),
              applied=sum(applied.values()), attempted=len(applied))
    lab.post("/api/v1/edit/mailbox", {"items": [ann, ben], "attr": {"password": lab.pw["alias"],
                                                                    "password2": lab.pw["alias"]}})
    lab.flush_auth_cache()

    def submit(user, sender, rcpts, tag):
        mid = f"<p10-{tag}-{secrets.token_hex(4)}@synth.invalid>"
        body = (f"From: {sender}\r\nTo: {', '.join(rcpts)}\r\nSubject: {tag}\r\nMessage-ID: {mid}\r\n"
                f"Date: {email.utils.formatdate()}\r\n\r\nbody {tag}\r\n")
        try:
            with smtplib.SMTP("127.0.0.1", 587, timeout=30) as c:
                c.starttls(context=lab._loose())
                c.login(user, lab.pw["alias"])
                refused = c.sendmail(sender, rcpts, body)
            return ("partial" if refused else "ok"), mid, sorted(refused)
        except smtplib.SMTPRecipientsRefused as e:
            return "refused", mid, sorted(e.recipients)
        except smtplib.SMTPSenderRefused as e:
            return "refused", mid, [str(e.smtp_code)]
        except (smtplib.SMTPException, OSError) as e:
            return "error", mid, [type(e).__name__]

    def delivered(user, mid, timeout=90):
        end = time.time() + timeout
        while time.time() < end:
            out = lab.dovecot("doveadm", "-f", "tab", "fetch", "-u", user, "hdr.message-id", "all",
                              check=False).stdout
            if mid in out:
                return True
            time.sleep(3)
        return False

    # Delivery through the migrated aliases (authenticated submission as ann, envelope from ann).
    r, mid, _ = submit(ann, ann, [f"sales@{DOMAIN}"], "sales")
    lab.check("P10", "multi_destination_alias_delivers_to_every_destination", r == "ok"
              and delivered(ann, mid) and delivered(ben, mid), result=r)
    r, mid, _ = submit(ann, ann, [f"team@{DOMAIN}"], "team")
    lab.check("P10", "alias_delivers_to_destination", r == "ok" and delivered(ben, mid), result=r)
    r, mid, _ = submit(ann, ann, [f"anything-{secrets.token_hex(3)}@{d2}"], "catchall")
    lab.check("P10", "catch_all_delivers", r == "ok" and delivered(ann, mid), result=r)
    r, mid, _ = submit(ann, ann, [f"ben@{ad}"], "aliasdom")
    lab.check("P10", "domain_alias_delivers_to_same_local_part", r == "ok" and delivered(ben, mid), result=r)
    r, _, _ = submit(ann, ann, [f"nobody-{secrets.token_hex(3)}@{DOMAIN}"], "unknown")
    lab.check("P10", "unknown_address_on_primary_domain_refused", r == "refused", result=r)

    # Sending as an alias (MIAB permitted_senders semantics).
    cases = (("destination_may_send_as_alias_without_permitted_senders", ben, f"sales@{DOMAIN}", "ok"),
             ("permitted_sender_may_send_as_alias", ann, f"team@{DOMAIN}", "ok"),
             ("destination_not_permitted_when_permitted_senders_set", ben, f"team@{DOMAIN}", "refused"),
             ("mailbox_may_not_send_as_other_mailbox", ben, ann, "refused"))
    for name, user, sender, expected in cases:
        r, _, _ = submit(user, sender, [ann], name)
        lab.check("P10", name, r == expected, result=r)
    r, _, _ = submit(ben, f"ben@{ad}", [ann], "send-as-alias-domain")
    lab.report.setdefault("notes", []).append(f"P10 observed: a mailbox sending as its alias-domain address "
                                              f"(local@alias-domain) -> {r} (recorded, not asserted)")

    # Read-back and idempotent re-plan.
    acl = lab.api()._call("GET", f"/api/v1/get/mailbox/{urllib.parse.quote(ann)}").get("sender_acl") or []
    lab.check("P10", "sender_acl_read_back", acl == [f"team@{DOMAIN}"], entries=len(acl))
    again = planner.build_plan(db, capture("cap-after"), inputs=inputs)
    rest = {(a["op"], a["object"]): a["status"] for a in again["actions"]
            if a["op"] in ("create_domain", "create_alias_domain", "create_alias", "edit_mailbox_sender_acl")}
    lab.check("P10", "replan_after_apply_is_all_exists_skip", rest and all(v == "exists_skip" for v in rest.values())
              and ("edit_mailbox_sender_acl", f"{ann}|team@{DOMAIN}") in rest,
              statuses=sorted(set(rest.values())))
    lab.check("P10", "replan_sees_no_send_as_drift", not again["sender_acl_review"],
              findings=len(again["sender_acl_review"]))
    # Seed an unrelated, valid entry (mailcow drops addresses that are not existing aliases or mailboxes;
    # run 48869746661). A whole mailcow domain is accepted for an admin. This write replaces ann's list.
    lab.post("/api/v1/edit/mailbox", {"items": [ann], "attr": {"sender_acl": [f"@{d2}"]}})
    seeded = lab.api()._call("GET", f"/api/v1/get/mailbox/{urllib.parse.quote(ann)}").get("sender_acl") or []
    lab.check("P10", "unrelated_sender_acl_seeded", seeded == [f"@{d2}"], entries=len(seeded))
    drift = planner.build_plan(db, capture("cap-drift"), inputs=inputs)
    st = {(a["op"], a["object"]): a["status"] for a in drift["actions"]}
    review = {(r["mailbox"], r.get("entry"), r["finding"], r.get("decision")) for r in drift["sender_acl_review"]}
    lab.check("P10", "drift_missing_permission_replanned", st.get(("edit_mailbox_sender_acl",
                                                                   f"{ann}|team@{DOMAIN}")) == "proposed")
    lab.check("P10", "drift_target_only_permission_preserved",
              review == {(ann, f"@{d2}", "target_only_permission", "preserve")}
              and not any(a["op"] == "remove_mailbox_sender_acl" for a in drift["actions"]), findings=len(review))
    acts = {"actions": [a for a in drift["actions"] if a["op"] == "edit_mailbox_sender_acl"]}
    applied, applied2 = _apply_alias_actions(lab, acts), _apply_alias_actions(lab, acts)
    acl = lab.api()._call("GET", f"/api/v1/get/mailbox/{urllib.parse.quote(ann)}").get("sender_acl") or []
    lab.check("P10", "sender_acl_apply_keeps_existing_entries_and_is_idempotent",
              all(applied.values()) and all(applied2.values())
              and sorted(acl) == sorted([f"@{d2}", f"team@{DOMAIN}"]), entries=len(acl))
    approved = dict(inputs, sender_acl_remove=[{"mailbox": ann, "entry": f"@{d2}"}])
    removal = planner.build_plan(db, capture("cap-remove"), inputs=approved)
    rm = [a for a in removal["actions"] if a["op"] == "remove_mailbox_sender_acl"]
    lab.check("P10", "approved_removal_planned", len(rm) == 1 and rm[0]["status"] == "proposed")
    applied = _apply_alias_actions(lab, {"actions": rm})
    acl = lab.api()._call("GET", f"/api/v1/get/mailbox/{urllib.parse.quote(ann)}").get("sender_acl") or []
    lab.check("P10", "approved_removal_applied_rest_kept", all(applied.values()) and acl == [f"team@{DOMAIN}"],
              entries=len(acl))
    r, _, _ = submit(ann, f"team@{DOMAIN}", [ben], "after-removal")
    lab.check("P10", "kept_permission_still_works_after_removal", r == "ok", result=r)


def _p11(lab):
    """P11 webmail staging lock (policy webmail_during_staging, default "locked")."""
    import policy
    u = f"web@{DOMAIN}"
    params, _, _ = policy.credential_plan(policy.load_policy(), u, "SHA512-CRYPT", {"SHA512-CRYPT"}, set())
    lab.check("P11", "default_policy_locks_webmail", params.get("sogo_access") == 0
              and params.get("webmail_gate") == "enable_at_release" and params.get("protocol_gate"))
    flags = {k: str(v) for k, v in params.items() if k in ("force_pw_update",) + policy.RELEASE_FLAGS}
    # Run 48875092431: eight 512 MiB mailboxes had used the lab domain's whole 4096 MiB quota.
    r = lab.post("/api/v1/edit/domain", {"items": [DOMAIN], "attr": {"quota": "16384", "maxquota": "1024",
                                                                     "mailboxes": "40", "aliases": "40"}})
    lab.check("P11", "lab_domain_limits_raised", isinstance(r, list) and r and r[0].get("type") == "success",
              msg=str((r[0] if isinstance(r, list) and r else r).get("msg"))[:200] if r else None)
    r = lab.post("/api/v1/add/mailbox", dict({"local_part": "web", "domain": DOMAIN, "name": "Lab web", "quota": "512",
                                              "password": lab.pw["temp"], "password2": lab.pw["temp"],
                                              "active": "1"}, **flags))
    if not lab.check("P11", "add_mailbox_with_policy_flags", isinstance(r, list) and r and r[0].get("type") == "success",
                     msg=str(r)[:300]):
        return
    state, _ = lab.api().mailbox(u)
    lab.check("P11", "flags_read_back", all(state[k] == v for k, v in flags.items()))
    before_change = hash_import.ComposeTarget(lab.mc).sql("SELECT NOW();\n")[0]
    page, token, login = lab.web()
    login(u, lab.pw["temp"])
    _, html = page("/user")
    attr = json.dumps({"user_old_pass": lab.pw["temp"], "user_new_pass": lab.pw["later_o"],
                       "user_new_pass2": lab.pw["later_o"]})
    try:
        _, out = page("/api/v1/edit/self", {"attr": attr, "csrf_token": token(html)})
        changed = '"success"' in out
    except urllib.error.HTTPError:
        changed = False
    lab.check("P11", "forced_change_done", changed)
    page2, _, login2 = lab.web()
    landed = login2(u, lab.pw["later_o"])
    lab.check("P11", "locked_no_webmail_redirect_after_change", not landed.startswith("/SOGo/"),
              path=landed.split("/", 4)[:4])
    # Source-read @ 4721f2e: sogo_access only steers the post-login redirect (triggers.user.inc.php L86);
    # sogo-auth.php ?login= checks pending_pw_update and tenancy, not sogo_access. Measured, not assumed.
    sso, detail = lab.sogo_web(page2, u)
    # Runs 48876146711 and 48876151924 observed "ok": the lock is redirect-only. Asserted as a known
    # limitation so a mailcow change in either direction is noticed.
    lab.check("P11", "known_limitation_sso_url_still_opens_webmail_when_locked", sso == "ok", result=sso,
              detail=detail)
    tmp = Path(tempfile.mkdtemp(prefix="lab-web-"))
    cap = tmp / "cap"
    capture_target.capture(f"https://{HOST}", lab.api_key, cap,
                           opener=lambda req, timeout: urllib.request.urlopen(req, timeout=timeout,
                                                                              context=lab.tls()))
    plan = {"actions": [{"op": "create_mailbox", "object": u, "params": params}]}
    summary, details = credential_gate.evaluate(plan, json.loads((cap / "mailbox_all.json").read_text()),
                                                changed_after=before_change)
    prop = [d for d in details if "proposed_action" in d]
    lab.check("P11", "gate_status_releases_webmail_with_protocols", summary["state_counts"] == {"release_candidate": 1}
              and prop and prop[0]["proposed_action"]["params"].get("sogo_access") == 1)
    result = access_restore.run(lab.api(), [(d["object"], list(d["proposed_action"]["params"])) for d in prop],
                                tmp / "receipts", execute=True)
    lab.check("P11", "access_restore_releases_webmail_verified", result["result_counts"] == {"enabled_verified": 1})
    lab.flush_auth_cache()
    page3, _, login3 = lab.web()
    landed = login3(u, lab.pw["later_o"])
    lab.check("P11", "after_release_webmail_redirect", landed.startswith(f"/SOGo/so/{u}"),
              path=landed.split("/", 4)[:4])
    lab.expect("P11", "after_release_imap", lab.imap, u, lab.pw["later_o"], "ok")
    shutil.rmtree(tmp, ignore_errors=True)


def _p12(lab):
    """P12 mailcow access-control semantics that account-suspension tooling depends on (synthetic)."""
    u, pw = f"acl@{DOMAIN}", lab.pw["later_g"]
    allp = {p: "1" for p in GATED_PROTOCOLS}
    r = lab.post("/api/v1/add/mailbox", dict({"local_part": "acl", "domain": DOMAIN, "name": "Lab acl", "quota": "512",
                                              "password": pw, "password2": pw, "active": "1",
                                              "force_pw_update": "0", "sogo_access": "1"}, **allp))
    lab.check("P12", "add_mailbox_all_flags_on", isinstance(r, list) and r and r[0].get("type") == "success")
    api = lab.api()

    def flags():
        st, _ = api.mailbox(u)
        return st

    def edit(attr):
        r = lab.post("/api/v1/edit/mailbox", {"items": [u], "attr": attr})
        entries = r if isinstance(r, list) else [r]
        return all(isinstance(e, dict) and e.get("type") == "success" for e in entries)
    lab.expect("P12", "baseline_dav_ok", lab.dav, u, pw, "ok")
    lab.expect("P12", "baseline_eas_ok", lab.eas, u, pw, "ok")

    # (a) protocol_access is a complete list: protocols missing from it are switched off.
    ok = edit({"protocol_access": ["imap", "pop3", "smtp", "sieve"]})
    st = flags()
    lab.check("P12", "protocol_access_list_turns_off_unlisted_eas_dav", ok and st["eas_access"] == "0"
              and st["dav_access"] == "0" and all(st[f"{p}_access"] == "1" for p in ("imap", "pop3", "smtp", "sieve"))
              and st["sogo_access"] == "1", **{k: st[k] for k in ("eas_access", "dav_access")})
    lab.expect("P12", "after_protocol_access_list_dav_refused", lab.dav, u, pw, "refused")
    lab.expect("P12", "after_protocol_access_list_eas_refused", lab.eas, u, pw, "refused")
    ok = edit({"eas_access": "1", "dav_access": "1"})
    st = flags()
    lab.check("P12", "explicit_single_fields_change_only_named_flags", ok and all(st[p] == "1" for p in GATED_PROTOCOLS)
              and st["sogo_access"] == "1")
    lab.expect("P12", "after_single_fields_dav_ok", lab.dav, u, pw, "ok")

    # (b) active is tri-state; omitted, it is kept; sent as 1, it activates a login-disabled mailbox.
    ok = edit({"active": "2"})
    lab.check("P12", "active_2_set", ok and flags()["active"] == "2")
    lab.flush_auth_cache()
    lab.expect("P12", "active_2_imap_login_refused", lab.imap, u, pw, "refused")
    mid = f"<p12-{secrets.token_hex(4)}@synth.invalid>"
    try:
        with smtplib.SMTP("127.0.0.1", 587, timeout=30) as c:
            c.starttls(context=lab._loose())
            c.login(f"ann@{DOMAIN}", lab.pw["alias"])
            c.sendmail(f"ann@{DOMAIN}", [u], f"From: ann@{DOMAIN}\r\nTo: {u}\r\nSubject: p12\r\n"
                       f"Message-ID: {mid}\r\nDate: {email.utils.formatdate()}\r\n\r\nbody\r\n")
        sent = True
    except (smtplib.SMTPException, OSError):
        sent = False
    end, got = time.time() + 90, False
    while sent and time.time() < end and not got:
        got = mid in lab.dovecot("doveadm", "-f", "tab", "fetch", "-u", u, "hdr.message-id", "all", check=False).stdout
        time.sleep(0 if got else 3)
    lab.check("P12", "active_2_mail_still_accepted", sent and got)
    ok = edit({"imap_access": "1"})
    lab.check("P12", "edit_without_active_keeps_2", ok and flags()["active"] == "2")
    ok = edit({"active": "1"})
    lab.check("P12", "sending_active_1_activates_login_disabled_mailbox", ok and flags()["active"] == "1")
    lab.flush_auth_cache()
    lab.expect("P12", "after_active_1_imap_ok", lab.imap, u, pw, "ok")

    # (c) a cached successful login outlives a suspension until the auth cache is flushed.
    lab.expect("P12", "cache_warm_imap_ok", lab.imap, u, pw, "ok")
    ok = edit({p: "0" for p in GATED_PROTOCOLS})
    lab.dovecot("doveadm", "kick", u, check=False)
    lab.check("P12", "suspended_flags_read_back", ok and all(flags()[p] == "0" for p in GATED_PROTOCOLS))
    lab.expect("P12", "suspended_without_flush_cached_imap_still_ok", lab.imap, u, pw, "ok")
    lab.expect("P12", "suspended_without_flush_uncached_service_pop3_refused", lab.pop3, u, pw, "refused")
    lab.dovecot("doveadm", "auth", "cache", "flush", u, check=False)
    lab.expect("P12", "suspended_after_flush_imap_refused", lab.imap, u, pw, "refused")
    lab.expect("P12", "suspended_dav_refused_no_dovecot_cache", lab.dav, u, pw, "refused")
    lab.expect("P12", "suspended_eas_refused_no_dovecot_cache", lab.eas, u, pw, "refused")


def _p13(lab):
    from lab import rehearsal
    rehearsal.run(lab, FETCH_FIELDS, HOST, DOMAIN)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workdir", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--phases", default="123456789ABCD")
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("Run as root on a disposable runner or VM.", file=sys.stderr)
        return 2
    report = {"schema_version": 1, "scope": "mailcow-integration-lab", "mailcow_commit": MAILCOW_COMMIT}
    lab = Lab(args.workdir, report)
    steps = {"1": lab.up, "2": lab.provision, "3": lab.preserve_hashes, "4": lab.login_matrix,
             "5": lab.forced_change, "6": lab.release, "7": lab.backup_import,
             "8": lambda: _p8(lab), "9": lambda: _p9(lab), "A": lambda: _p10(lab), "B": lambda: _p11(lab), "C": lambda: _p12(lab), "D": lambda: _p13(lab)}
    try:
        for p in args.phases:
            if steps[p]() is False and p == "1":
                break
    except Exception as exc:  # noqa: BLE001 - recorded, run fails
        lab.check("ERR", f"phase_exception_{type(exc).__name__}", False, message=lab.redact(str(exc))[:1500])
    checks = report.get("checks", [])
    report["passed"] = sum(c["pass"] for c in checks)
    report["failed"] = sum(not c["pass"] for c in checks)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True))
    print(json.dumps({k: report[k] for k in ("passed", "failed")}))
    return 0 if checks and not report["failed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
