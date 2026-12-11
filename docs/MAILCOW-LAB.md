# Isolated mailcow integration lab

`lab/mailcow_stack.py`, run by `.github/workflows/mailcow-lab.yml` on a throwaway GitHub Actions runner (Ubuntu 24.04). mailcow 2026-11b at commit 4721f2e, lab host `mail.lab.test`, domain `lab.test`. Every password and API key is random for each run, nothing leaves the runner, and the uploaded report contains no secrets. Synthetic data only.

## Result

Run 48846462031 (commit 897a731): **37 of 37 checks passed**, with no failed, skipped or retried checks.

| Phase | Proven |
|---|---|
| P1 | The stack starts; the API answers; IMAP and SMTP submission send their greetings. |
| P2 | The domain is added through the API with `restart_sogo=1`, and SOGo comes back. Mailboxes are created through the API: one gated (`force_pw_update=1`, all six `*_access` flags 0), one open, one import target, and one `shared=1`. The gated flags read back as sent. |
| P3 | A `{SHA512-CRYPT}` hash in exactly the format MIAB stores (`openssl passwd -6`, as `doveadm pw -s SHA512-CRYPT` produces) is written to `mailbox.password`, and the Dovecot auth cache is flushed. |
| P4 | The preserved hash logs in over IMAP, POP3, SMTP submission and CalDAV/CardDAV (PROPFIND 207 on `/SOGo/dav/<user>/`, Calendar and Contacts). A wrong password and the temporary API password are refused. The gated mailbox is refused by the server (not by a broken probe) on IMAP, POP3, SMTP (535) and DAV (401). The shared mailbox has no login. |
| P5 | Forced change through the mailcow UI: the API is held ("pending account setup") until the change. The change succeeds; `force_pw_update` returns to 0 and `passwd_update` is set. The six flags stay 0. |
| P6 | `miabmig gate-status` reports the account as a release candidate. `miabmig access-restore --execute` restores the flags with exact read-back. The old password is refused, and the new one works on IMAP, POP3, SMTP and DAV. |
| P7 | An encrypted backup made with MIAB's exact Duplicity arguments → `miabmig restore-stage` → `doveadm backup -R` inside mailcow's Dovecot into a never-used mailbox → message-for-message match (5 messages) → the stored files carry mail_crypt's `CRYPTED` header. |

## Failed runs (kept as evidence)

| Run | Result | Cause and correction |
|---|---|---|
| 48842826843 | P1 failed | `docker compose up` failed; the error was not captured. Lab: `ENABLE_IPV6=false` (runners have no IPv6), and command errors are recorded. |
| 48843606242 | 25/29 | SMTP and DAV failed with no details, and denial checks could pass on a broken probe. P7 had a directory bug. Lab: probes report ok/refused/error with the server's answer. |
| 48844378464 | P1 failed | The unbound health check failed (intermittent). Lab: `SKIP_UNBOUND_HEALTHCHECK=y`, with one retry recorded as a note. |
| 48844887560 | 31/35 | The first SMTP connection closed before AUTH; DAV answered 403 to valid logins. Lab: wait for the mail service greetings. |
| 48845801751 | 34/35 | DAV still answered 403 to valid logins (401 when gated): nginx's `sogo-auth.php` accepted the login, but SOGo did not know the domain. SOGo builds its per-domain user sources only at container start (`bootstrap-sogo.sh`), and `add/domain` restarts it only with `restart_sogo`. |

**Operational requirement:** create every domain with `restart_sogo=1` (or restart `sogo-mailcow` afterwards). mailcow's API description says "SOGo sees the new domain only after a restart", and the default is 0. Without it, DAV and ActiveSync for that domain fail with 403 even for correct passwords. The planner now sets `restart_sogo: 1` on every `create_domain`.

## Not covered by this lab

- A toolkit command that writes preserved hashes. The lab writes them with one guarded SQL statement; a reviewed import step is not designed yet.
- Rollback to the previous hash, and whether mailcow rewrites the hash with `MAILCOW_PASS_SCHEME` after a change.
- ManageSieve, ActiveSync (EAS) and SOGo web login with a preserved hash.
- The dsync wrapper over SSH, alias-domain equivalence, and app passwords.
- Real MIAB data, real backups, remote backends, production sizes and timing.
