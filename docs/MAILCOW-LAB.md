# Isolated mailcow integration lab

`lab/mailcow_stack.py`, run by `.github/workflows/mailcow-lab.yml` on a throwaway GitHub Actions runner (Ubuntu 24.04). mailcow 2026-11b at commit 4721f2e, lab host `mail.lab.test`, domain `lab.test`. Every password and API key is random for each run, nothing leaves the runner, and the uploaded report contains no secrets. Synthetic data only.

## Historical results

Run 48846462031 (commit 897a731): **37 of 37 checks passed**, with no failed, skipped or retried checks.

| Phase | Proven |
|---|---|
| P1 | The stack starts; the API answers; IMAP and SMTP submission send their greetings. |
| P2 | The domain is added through the API with `restart_sogo=1`, and SOGo comes back. Mailboxes are created through the API: one gated (`force_pw_update=1`, all six `*_access` flags 0), one open, one import target, and one `shared=1`. The gated flags read back as sent. |
| P3 | A `{SHA512-CRYPT}` hash in exactly the format MIAB stores (`openssl passwd -6`, as `doveadm pw -s SHA512-CRYPT` produces) is written to `mailbox.password`, and the Dovecot auth cache is flushed. |
| P4 | The preserved hash logs in over IMAP, POP3, SMTP submission and CalDAV/CardDAV (PROPFIND 207 on `/SOGo/dav/<user>/`, Calendar and Contacts). A wrong password and the temporary API password are refused. The gated mailbox is refused by the server (not by a broken probe) on IMAP, POP3, SMTP (535) and DAV (401). The shared mailbox has no login. |
| P5 | Forced change through the mailcow UI: the API is held ("pending account setup") until the change. The change succeeds; `force_pw_update` returns to 0 and `passwd_update` is set. The six flags stay 0. |
| P6 | `miabmig gate-status` reports the account as a release candidate. `miabmig access-restore --execute` restores the flags with exact read-back. The old password is refused, and the new one works on IMAP, POP3, SMTP and DAV. |
| P3 (hash import) | `miabmig hash-import` (run 48854544016, 45/45): a plan whose gate state differs from the target is refused as a whole and writes nothing; preflight only by default; import with compare-and-swap, read-back and cache flush; re-run reports `already_imported`; `passwd_update` untouched; a password changed between preflight and write is not overwritten; receipts 0600 without hashes. |
| P7 | An encrypted backup made with MIAB's exact Duplicity arguments → `miabmig restore-stage` → `doveadm backup -R` inside mailcow's Dovecot into a never-used mailbox → message-for-message match (5 messages) → the stored files carry mail_crypt's `CRYPTED` header. |
| P8 | Credential lifecycle (run 48857004856, 70/70): a UI change stores `{BLF-CRYPT}` (`MAILCOW_PASS_SCHEME`), while a preserved `{SHA512-CRYPT}` hash is unchanged after many logins. A pre-hashed API password (`edit/mailbox`) is stored verbatim and logs in. `hash-import --rollback` restores the source hash and gate; **without a cache flush the rolled-back password still logged in** (measured), after flush and `doveadm kick` it is refused on IMAP, POP3, SMTP and DAV and an open IMAP session ends; the source password is refused because the gate is back; `gate-status --changed-after <rollback>` reports `pending_change`; re-run idempotent. A rollback interrupted before its second write recorded `interrupted`, flushed the first write and left its marker; the next run flushed first, reported `previous_run_interrupted` and finished (`already_rolled_back` 1, `rolled_back_verified` 1). Receipts without secrets. |

## Failed runs (kept as evidence)

| Run | Result | Cause and correction |
|---|---|---|
| 48842826843 | P1 failed | `docker compose up` failed; the error was not captured. Lab: `ENABLE_IPV6=false` (runners have no IPv6), and command errors are recorded. |
| 48843606242 | 25/29 | SMTP and DAV failed with no details, and denial checks could pass on a broken probe. P7 had a directory bug. Lab: probes report ok/refused/error with the server's answer. |
| 48844378464 | P1 failed | The unbound health check failed (intermittent). Lab: `SKIP_UNBOUND_HEALTHCHECK=y`, with one retry recorded as a note. |
| 48844887560 | 31/35 | The first SMTP connection closed before AUTH; DAV answered 403 to valid logins. Lab: wait for the mail service greetings. |
| 48856351186 | 16/17 | Stopped in P3: the lab's concurrency helper overrode `swap()` without the new `regate` argument (lab defect; fixed in 1936dcb). |
| 48845801751 | 34/35 | DAV still answered 403 to valid logins (401 when gated): nginx's `sogo-auth.php` accepted the login, but SOGo did not know the domain. SOGo builds its per-domain user sources only at container start (`bootstrap-sogo.sh`), and `add/domain` restarts it only with `restart_sogo`. |
| 48876309304 | 69/70 | The new recovery check treated Dovecot's explicit empty session result as a kick failure. The correction accepts only the documented empty result with a clean diagnostic stream and retains recovery on other kick failures. |
| 48879505254 | 70/77 | The SOGo probe incorrectly required a CSRF token on the pinned mailcow public login form. The retry recognizes the form fields and carries a token when one is present. |

**Operational requirement:** create every domain with `restart_sogo=1` (or restart `sogo-mailcow` afterwards). mailcow's API description says "SOGo sees the new domain only after a restart", and the default is 0. Without it, DAV and ActiveSync for that domain fail with 403 even for correct passwords. The planner now sets `restart_sogo: 1` on every `create_domain`.

## Review correction coverage

The credential review branch binds SQL and Dovecot operations to the local Docker engine, explicit Compose configuration and exact containers provisioned by this harness. P8 now checks that a simulated flush failure leaves rollback incomplete and that a subsequent recovery flushes and revokes sessions. Earlier run totals above apply to their original commits.

Run 48877328970 at `8e19703` passed 70/70 on the hardened code, including interrupted rollback recovery and the empty-session kick outcome.

- Run 48878482507 at `10bd9b9` passed 77/77, adding ManageSieve STARTTLS authentication across the credential lifecycle.
- Run 48878730048 at `170b009` passed 77/77, adding authenticated ActiveSync OPTIONS negotiation and explicit password denials. ActiveSync synchronization remains outside these checks.
- Run 48880680518 at `9dc3e81` passed 77/77. It verified preserved and changed credentials reaching the correct SOGo web module and verified refusal after rollback and while a forced change was pending.
- Run 48879745013 at `2d14038` passed 73/73 on its second attempt. The exact synthetic Message-ID reached the same local part through an active alias domain. The first attempt stopped before provisioning when the runner could not bind HTTPS port 443.
- A separate hosted run, 48880579823 at `fd305a4`, passed 13/13 isolated Dovecot, Duplicity and OpenSSH tests. It exercised SSH transport into the restricted wrapper with four matching messages and checked denial cases.

## Not covered by this lab

- ActiveSync synchronization and app passwords.
- SSH from the mailcow Dovecot container to a MIAB host. The separate loopback OpenSSH test exercised the forced-command wrapper.
- Full alias-domain equivalence across arbitrary routing rules. The active same-local-part case passed.
- Real MIAB data, real backups, remote backends, production sizes and timing.
