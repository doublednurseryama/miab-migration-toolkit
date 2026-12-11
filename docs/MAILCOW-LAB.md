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

| Task 3: Sieve, EAS, SOGo | (run 48861126409, 91/91) The preserved hash works for ManageSieve (4190, STARTTLS + AUTHENTICATE PLAIN) and ActiveSync (`OPTIONS` 200 with `MS-ASProtocolVersions` 2.5–14.1). Wrong passwords are refused (Sieve `NO`, EAS 401). The UI login with the preserved hash lands in SOGo, and SSO works. SOGo's own login form answers 403 (mailcow sets random SOGo passwords). The gated mailbox is refused on Sieve and EAS. Before the forced change, the UI login is not sent to SOGo and SSO is blocked. **After the change, webmail opens before the protocols are released**, while Sieve and EAS stay gated. After release, Sieve and EAS work with the new password and refuse the old one. After rollback, both refuse it and the UI login is not sent to SOGo. |
| P9 (task 4) | Native dsync over SSH (run 48866190809, 90/90): push full copy and incremental one-way sync with message-level match, source unchanged, target-only mail kept; UID kept for new source mail in a folder without target mail, and exactly one `uid_changed` where mailcow had already received mail; refusals over real SSH (unlisted account, arbitrary or missing command, wrong source address, unknown host key, expired allowlist); stock `dovecot-mailcow` has no SSH client; pull works after adding one to the lab container. |
| P10 (task 5) | Alias and domain-alias migration (run 48870724968, 110/110): a MIAB-schema source is planned by the real planner against a fresh capture and applied through the API (lab harness). Delivery works through a multi-destination alias, an alias with `permitted_senders`, a catch-all on a plan-created domain, and a domain alias; an unknown address is refused. Send-as follows MIAB: destinations may without `permitted_senders`; with them only the listed mailbox may; never as another mailbox. `sender_acl` applied as union (existing entry kept, idempotent); re-plan all `exists_skip`; gap: no sender-ACL drift detection for existing aliases. |
| P10 additions (send-as drift) | (run 48876146711) A re-plan after apply finds no drift. After an unrelated permission is set on the target, the missing permission is re-planned and the target-only one is reported as `preserve` with no removal action. A removal approved in operator inputs is planned and applied, the remaining entries are kept, and the kept permission still sends. |
| P11 (webmail lock) | (run 48876146711, 146/146) A mailbox created with the default policy's flags (`sogo_access=0`) is not redirected to webmail after its forced change. gate-status proposes `sogo_access` with the protocols, access-restore releases it with exact read-back, and webmail and IMAP then work. **Known limitation, asserted:** the SSO URL `/sogo-auth.php?login=` still opens webmail while locked (redirect-only lock). |
| P12 (task 6) | Access-control semantics behind account suspension (run 48876151924, 167/167). A `protocol_access` list `[imap,pop3,smtp,sieve]` switches `eas_access` and `dav_access` to 0, and DAV/EAS then answer 401; explicit single `*_access` fields change only the named flags. `active` is tri-state: at 2, IMAP login is refused and mail is still accepted; an edit without `active` keeps 2, while `active=1` activates the mailbox. After suspension (flags 0, then kick), a **cached IMAP login with the current password still succeeds** until `doveadm auth cache flush`; an unused service (POP3) and DAV/EAS are refused at once. |
| P13 (task 7) | Complete automated rehearsal and recovery (`lab/rehearsal.py`, run 48880644471, 196/196, 0 skipped). A MIAB-layout source is planned with `plan` and `sync_plan` using the same policy and inputs (default transport `ssh-dsync-push`), and applied by a lab harness: staged `active=2` mailboxes, gated, webmail locked, preserved hashes sent pre-hashed; re-plan all `exists_skip`. The rendered push templates run over real SSH, with message-level checks after every sync. **Interruption:** the initial copy was killed after 64 of 1500 messages; the incremental template then completed it with 0 missing, 0 extra and 0 UID changes. **Transport down:** the sync fails (rc 75), the target is unchanged, and it succeeds once SSH is back. **Cutover:** activation changes only `active`; mail arrives on mailcow; the final sync copies the late source mail and keeps the new mail (1 `uid_changed`, as expected). Gated preserved password, forced change, gate-status, access-restore (protocols and webmail); aliases deliver; a destination may not send as an alias with `permitted_senders`. |

## Failed runs (kept as evidence)

| Run | Result | Cause and correction |
|---|---|---|
| 48842826843 | P1 failed | `docker compose up` failed; the error was not captured. Lab: `ENABLE_IPV6=false` (runners have no IPv6), and command errors are recorded. |
| 48843606242 | 25/29 | SMTP and DAV failed with no details, and denial checks could pass on a broken probe. P7 had a directory bug. Lab: probes report ok/refused/error with the server's answer. |
| 48844378464 | P1 failed | The unbound health check failed (intermittent). Lab: `SKIP_UNBOUND_HEALTHCHECK=y`, with one retry recorded as a note. |
| 48844887560 | 31/35 | The first SMTP connection closed before AUTH; DAV answered 403 to valid logins. Lab: wait for the mail service greetings. |
| 48878893116 | 194/196, 1 skipped | Rehearsal: `sync_plan` ignored policy and inputs, so every account on a new domain was blocked (toolkit defect, fixed); export header counted as a message (lab defect); copy finished before it could be interrupted (skipped). |
| 48875092431 | 137/139 | P11: eight earlier 512 MiB mailboxes had used the lab domain's 4096 MiB quota; add/mailbox failed (lab defect; P11 raises the limits). |
| 48868849235 | 105/108 | P10 check expectations: a lab-expected `destination_only_mailboxes` blocker, wrong action count, re-plan emits no sender-ACL action (planner gap, now asserted). |
| 48869746661 | 108/109 | P10 seeded sender-ACL entry was not a valid object, so mailcow dropped it (lab defect). |
| 48863598987 | 72/73 | P9 setup: Docker's IPAM config has no `Gateway` for mailcow's network (lab defect; gateway derived from the subnet). |
| 48864422876 | 82/88 | Every sync refused by the forced command: Dovecot 2.3 appends `dsync-server` over SSH (toolkit defect; fixed in 4782e58). |
| 48865291001 | 87/88 | Incremental check counted one `uid_changed` after mailcow had received its own mail (expected dsync behaviour; check made precise). |
| 48856351186 | 16/17 | Stopped in P3: the lab's concurrency helper overrode `swap()` without the new `regate` argument (lab defect; fixed in 1936dcb). |
| 48845801751 | 34/35 | DAV still answered 403 to valid logins (401 when gated): nginx's `sogo-auth.php` accepted the login, but SOGo did not know the domain. SOGo builds its per-domain user sources only at container start (`bootstrap-sogo.sh`), and `add/domain` restarts it only with `restart_sogo`. |
| 48876309304 | 69/70 | The new recovery check treated Dovecot's explicit empty session result as a kick failure. The correction accepts only the documented empty result with a clean diagnostic stream and retains recovery on other kick failures. |

**Operational requirement:** create every domain with `restart_sogo=1` (or restart `sogo-mailcow` afterwards). mailcow's API description says "SOGo sees the new domain only after a restart", and the default is 0. Without it, DAV and ActiveSync for that domain fail with 403 even for correct passwords. The planner now sets `restart_sogo: 1` on every `create_domain`.

## Review correction coverage

The credential review branch binds SQL and Dovecot operations to the local Docker engine, explicit Compose configuration and exact containers provisioned by this harness. P8 now checks that a simulated flush failure leaves rollback incomplete and that a subsequent recovery flushes and revokes sessions. Earlier run totals above apply to their original commits.

Run 48877328970 at `8e19703` passed 70/70 on the hardened code, including interrupted rollback recovery and the empty-session kick outcome.

## Consolidated acceptance

Run [48887537595](https://github.com/doublednurseryama/miab-migration-toolkit/actions/runs/48887537595) at `915d8fa` passed 198/198 with zero failures or skips. It combined P1–P13 with durable credential recovery, verified ManageSieve STARTTLS, stricter ActiveSync capability checks and the SOGo web assertions. P13 interrupted the initial copy at 74 of 1,500 synthetic messages and verified recovery, including transport downtime and restart. The separately hosted Dovecot/Duplicity/OpenSSH job passed 13/13 on the same revision.

## Not covered by this lab

- ActiveSync device synchronization and app-password migration.
- Real MIAB data, production mailcow, real backups, remote backends, production sizes and timing.
