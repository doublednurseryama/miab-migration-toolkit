"""External inbound SMTP delivery test (LAB ONLY, operator-run).

`miabmig inbound-smtp-test` acts like a remote mail server delivering to the
target's MX port (25, no authentication) and reports what the target did:

- `--recipient`: each gets its own small synthetic probe message (one SMTP
  transaction per recipient, unique Message-ID); it must be accepted at RCPT
  and DATA. Delivery into the mailbox is checked separately (the probe
  Message-IDs are in the private `--out` file).
- `--expect-reject`: addresses that must be refused at RCPT (unknown users).
- `--relay-probe`: addresses in domains the target does not serve; RCPT must
  be refused, 4xx or 5xx (no open relay; mailcow uses
  defer_unauth_destination, a 4xx). DATA is never sent to them: an accepted relay
  RCPT is reset at once and reported as `open_relay`.
- `--mail-from` must be in a domain with DNS, or one the target serves:
  mailcow applies reject_unknown_sender_domain (Postfix answers 450 to every
  RCPT otherwise).
- STARTTLS: `--starttls required` (default), `optional` or `off`. The
  certificate is verified only with `--ca-file`; otherwise TLS is
  opportunistic, as between real mail servers, and reported unverified.
- 4xx answers are recorded as deferred (greylisting, rate limits), never as
  accepted. `--retry-deferred N` retries them with the identical message
  after `--retry-wait` seconds, as a sending MTA would (default: no retry). Stdout carries counts only; per-address results go to a new 0600
  `--out` file. Nothing secret is sent or stored.
Hosts must be lab names (.test, .invalid, .example, .localhost or loopback):
probing production MX hosts is not authorized here.
"""
import argparse
import email.utils
import json
import os
from pathlib import Path
import re
import secrets
import smtplib
import socket
import ssl
import sys
import time

from hash_import import ImportRefused, check_lab_hostname
from plan import PlanRefused, _inside_git_worktree

ADDRESS = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}")


class ProbeRefused(Exception):
    pass


def _addr(value):
    value = value.strip()
    if not ADDRESS.fullmatch(value):
        raise ProbeRefused("invalid address")
    return value


def probe_message(sender, rcpt, helo):
    token = secrets.token_hex(8)
    mid = f"<inbound-probe-{token}@{helo}>"
    text = (f"From: {sender}\r\nTo: {rcpt}\r\nSubject: inbound delivery probe {token}\r\nMessage-ID: {mid}\r\n"
            f"Date: {email.utils.formatdate()}\r\nX-Inbound-Probe: {token}\r\n\r\n"
            "Synthetic inbound delivery probe from the migration toolkit.\r\n")
    return mid, text


class Session:
    def __init__(self, host, port, helo, starttls, ca_file, timeout, smtp_class=smtplib.SMTP):
        self.host, self.port, self.helo, self.starttls = host, port, helo, starttls
        self.ca_file, self.timeout, self.smtp_class = ca_file, timeout, smtp_class
        self.tls = None

    def open(self):
        c = self.smtp_class(self.host, self.port, local_hostname=self.helo, timeout=self.timeout)
        c.ehlo()
        if self.starttls != "off" and c.has_extn("starttls"):
            ctx = ssl.create_default_context(cafile=str(self.ca_file)) if self.ca_file else (
                ssl._create_unverified_context())  # opportunistic, as MTA-to-MTA delivery
            c.starttls(context=ctx)
            c.ehlo()
            self.tls = "verified" if self.ca_file else "unverified"
        elif self.starttls == "required":
            c.close()
            raise ProbeRefused("target did not offer STARTTLS")
        else:
            self.tls = "none"
        return c


def _reply(msg):
    text = msg.decode("utf-8", "replace") if isinstance(msg, bytes) else str(msg)
    return " ".join(text.split())[:160]


def _cls(code):
    return "accepted" if 200 <= code < 300 else "deferred" if 400 <= code < 500 else "rejected"


def deliver(session, sender, rcpt, message=None):
    mid, text = message or probe_message(sender, rcpt, session.helo)
    c = session.open()
    try:
        code, msg = c.mail(sender)
        if _cls(code) != "accepted":
            return {"result": f"mail_from_{_cls(code)}", "code": code, "reply": _reply(msg)}
        code, msg = c.rcpt(rcpt)
        if _cls(code) != "accepted":
            return {"result": f"rcpt_{_cls(code)}", "code": code, "reply": _reply(msg)}
        code, msg = c.data(text.encode())
        return {"result": "delivered_accepted" if _cls(code) == "accepted" else f"data_{_cls(code)}",
                "code": code, "message_id": mid, "reply": _reply(msg)}
    finally:
        try:
            c.quit()
        except (smtplib.SMTPException, OSError):
            pass


def rcpt_only(session, sender, rcpt):
    """RCPT without DATA (reset afterwards): for unknown users and relay probes."""
    c = session.open()
    try:
        code, msg = c.mail(sender)
        if _cls(code) != "accepted":
            return {"result": f"mail_from_{_cls(code)}", "code": code, "reply": _reply(msg)}
        code, msg = c.rcpt(rcpt)
        c.rset()
        return {"result": f"rcpt_{_cls(code)}", "code": code, "reply": _reply(msg)}
    finally:
        try:
            c.quit()
        except (smtplib.SMTPException, OSError):
            pass


def run(session, sender, recipients, expect_reject, relay_probes, retries=0, wait=330, sleep=time.sleep):
    details, counts = [], {"recipients_accepted": 0, "recipients_failed": 0, "unknown_rejected": 0,
                           "unknown_not_rejected": 0, "relay_refused": 0, "open_relay": 0, "deferred": 0}
    messages = {rcpt: probe_message(sender, rcpt, session.helo) for rcpt in recipients}
    results = {rcpt: dict(deliver(session, sender, rcpt, messages[rcpt]), attempts=1) for rcpt in recipients}
    for _ in range(retries):  # as an MTA retries the same message after greylisting or another 4xx
        pending = [r for r in recipients if "deferred" in results[r]["result"]]
        if not pending:
            break
        sleep(wait)
        for rcpt in pending:
            results[rcpt] = dict(deliver(session, sender, rcpt, messages[rcpt]),
                                 attempts=results[rcpt]["attempts"] + 1, first_deferral=results[rcpt].get("reply"))
    for rcpt in recipients:
        r = dict(results[rcpt], kind="recipient", address=rcpt)
        r.setdefault("message_id", messages[rcpt][0])
        counts["recipients_accepted" if r["result"] == "delivered_accepted" else "recipients_failed"] += 1
        details.append(r)
    for rcpt in expect_reject:
        r = dict(rcpt_only(session, sender, rcpt), kind="expect_reject", address=rcpt)
        counts["unknown_rejected" if r["result"] == "rcpt_rejected" else "unknown_not_rejected"] += 1
        details.append(r)
    for rcpt in relay_probes:
        r = dict(rcpt_only(session, sender, rcpt), kind="relay_probe", address=rcpt)
        if r["result"] == "rcpt_accepted":
            r["result"] = "open_relay"
        counts["open_relay" if r["result"] == "open_relay" else "relay_refused"] += 1
        details.append(r)
    counts["deferred"] = sum(1 for d in details if "deferred" in d["result"])
    counts["retried"] = sum(1 for d in details if d.get("attempts", 1) > 1)
    ok = (counts["recipients_failed"] == 0 and counts["unknown_not_rejected"] == 0 and counts["open_relay"] == 0
          and counts["recipients_accepted"] == len(recipients))
    summary = {"schema_version": 1, "scope": "inbound-smtp-test", "tls": session.tls, **counts,
               "verdict": "inbound_as_expected" if ok else "inbound_unexpected",
               "delivery_into_mailbox": "not_checked_here (use the message IDs in --out)", "migration_ready": False}
    return summary, details


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", required=True, help="Lab MX host name")
    parser.add_argument("--port", type=int, default=25)
    parser.add_argument("--helo", default="inbound-probe.invalid", help="Name announced in EHLO")
    parser.add_argument("--mail-from", default="probe@inbound-probe.invalid", help="Envelope sender")
    parser.add_argument("--recipient", action="append", default=[], help="Must be accepted (repeatable)")
    parser.add_argument("--expect-reject", action="append", default=[], help="Must be refused (repeatable)")
    parser.add_argument("--relay-probe", action="append", default=[],
                        help="Address in a domain the target does not serve; must be refused (repeatable)")
    parser.add_argument("--starttls", choices=("required", "optional", "off"), default="required")
    parser.add_argument("--ca-file", type=Path, help="Verify the target certificate with this CA")
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--retry-deferred", type=int, default=0, choices=range(0, 4),
                        help="Retry 4xx-deferred probes with the same message this many times (default 0)")
    parser.add_argument("--retry-wait", type=int, default=330, help="Seconds before each retry (greylisting: >300)")
    parser.add_argument("--out", type=Path, help="New private 0600 file for per-address results")
    args = parser.parse_args(argv)
    try:
        host = check_lab_hostname(args.host)
        sender = _addr(args.mail_from)
        groups = [[_addr(a) for a in g] for g in (args.recipient, args.expect_reject, args.relay_probe)]
        if not any(groups):
            raise ProbeRefused("nothing to test: give --recipient, --expect-reject or --relay-probe")
        if args.out and _inside_git_worktree(args.out.absolute()):
            raise ProbeRefused("refusing to write results inside a Git worktree")
        session = Session(host, args.port, args.helo, args.starttls, args.ca_file, args.timeout)
        summary, details = run(session, sender, *groups, retries=args.retry_deferred, wait=args.retry_wait)
        if args.out:
            fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"summary": summary, "details": details}, f, indent=2, sort_keys=True)
    except (ProbeRefused, ImportRefused, PlanRefused) as exc:
        print(f"Inbound SMTP test refused: {exc}.", file=sys.stderr)
        return 3
    except (smtplib.SMTPException, socket.error, ssl.SSLError) as exc:
        print(f"Inbound SMTP test failed: {type(exc).__name__}.", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["verdict"] == "inbound_as_expected" else 1


if __name__ == "__main__":
    raise SystemExit(main())
