# Credentials — research note and lab test design

Status: research only. Nothing in this repository reads, moves or writes password hashes. Any write to a target database needs explicit owner approval, an isolated lab and the test below.

## Findings

- **Source.** MIAB stores Dovecot-style hashes in `users.password`, normally `{SHA512-CRYPT}` produced by `doveadm pw` (mail-in-a-box `management/mailconfig.py`). `inventory.py` counts schemes by prefix only, inside SQLite; a prefix is not proof that a hash is valid.
- **mailcow API.** `add/mailbox` and `edit/mailbox` accept only plaintext and always hash it themselves (data/web/inc/functions.mailbox.inc.php in mailcow-dockerized @ 4721f2e: `hash_password($password)`, or a random password for shared mailboxes). There is no API field for importing a hash.
- **mailcow verification.** According to the mailcow documentation (models/model-passwd), mailcow can verify a user against an existing hash of a read-only scheme stored in its database, and SHA512-CRYPT is on that list and marked SOGo-compatible. New passwords are always hashed with `MAILCOW_PASS_SCHEME` (default BLF-CRYPT). After hashes are changed in the `mailbox` table, the SOGo container must be restarted so that its view is refreshed.
- **mailcow login paths (source-read, mailcow-dockerized 2026-11b @ 4721f2e).** Every mailbox login is checked by `verify_hash()` in data/web/inc/functions.inc.php: Dovecot (IMAP, POP3, Sieve and SMTP AUTH, which Postfix asks Dovecot about) through the Lua passdb and `mailcowauth.php` → `user_login(..., is_internal)`; DAV and ActiveSync through nginx `auth_request` → `sogo-auth.php` → `check_login` with service `DAV`/`EAS`; the UI directly. `verify_hash()` accepts `{SHA512-CRYPT}` (and the other crypt schemes) through PHP `password_verify()`. SOGo's own login form cannot be used: its view holds a random hash, so SOGo is reached only by SSO from the UI. Accounts with two-factor authentication are refused direct protocol logins with the account password (they must use app passwords).
- **Lab evidence (Dovecot lab, synthetic; CI run 48834406927):** mailcow's own `verify_hash()`, fetched at the pinned commit and run with php-cli, accepts `doveadm pw -s SHA512-CRYPT` hashes exactly as MIAB stores them (default rounds and `rounds=10000`) and rejects a wrong password (`tests/test_lab_dovecot.py::test_6`, `lab/mailcow_verify.py`). This covers the verifier only, not the write into `mailbox.password` or the SOGo refresh.
- **Consequence.** Keeping existing passwords would mean writing the source hash into the target `mailbox.password` column directly, outside the supported API, and then restarting SOGo. This is a database write on the target and is not implemented.

`compat.py` reports the scheme counts against those documented lists (`doc_verify_and_sogo`, `doc_verify_not_sogo`, `not_documented_or_unknown`). These counts are documentation claims, not lab evidence. `lab_verified` stays 0 until the test below passes.

## Options (owner decision)

1. **Hash carry-over** (direct DB write in a controlled step): users keep their passwords and nothing is collected. Risks: an unsupported path; schema or version changes; SOGo cache; the transfer of sensitive material must be encrypted, root-only and never logged or put in Git.
2. **Reset at cutover:** generate per-user one-time credentials or use the existing recovery process. Simple and supported; it disrupts users.
3. **Central identity first:** users enrol a password with an identity provider before mailcow uses it. This is a separate project and must avoid circular dependencies.

Options can be mixed: unrecognized or unsupported schemes always fall back to option 2 or an approved exception.

## Lab test design (synthetic only)

1. Run an isolated mailcow at the version that is planned for production, using synthetic `.test` domains and no real data.
2. Create disposable accounts with known synthetic passwords; generate their hashes in the lab with `doveadm pw -s SHA512-CRYPT` (and once each for every other scheme in the inventory).
3. Write each hash through a reviewed, parameterised statement, from a file readable only by root and never through command-line arguments; restart SOGo.
4. Test IMAP, SMTP submission, SOGo web login, ManageSieve and the DAV clients that are in use, both with the correct password and with a wrong one. With `force_pw_update=1` and the six `*_access` flags at 0: every protocol is denied, the UI accepts the preserved password and forces the change; after the change and restoring the flags, the old password fails everywhere and the new one works.
5. Confirm that a user password change in mailcow rewrites the hash with `MAILCOW_PASS_SCHEME`.
6. Test rollback: restore the previous hash and confirm that the old password fails and the new one works as expected.
7. Record versions, results and residual risks. Only then add a scheme to `VERIFIED_IMPORT_SCHEMES` in `compat.py`, citing the lab record.

## Guarded hash import (`miabmig hash-import`, lab only)

mailcow's API accepts plaintext only, so preserved hashes are written to `mailbox.password` by `hash_import.py`, which reads the private provisioning plan and a read-only `users.sqlite` snapshot and runs on the mailcow host:

- Only mailboxes the plan marks `credential: preserve_source_hash` with status `proposed`. Plan and source database must be files without group/other access.
- The hash scheme must be lab-verified (`compat.VERIFIED_IMPORT_SCHEMES`) and match a strict pattern (SHA512-CRYPT: `$6$`, optional `rounds=`, salt up to 16, 86-character digest). That pattern is also what makes the SQL literal safe.
- Preflight for all accounts before any write: the mailbox exists with `authsource=mailcow`, and `force_pw_update` and every gated `*_access` flag the plan sets still have the planned value. One failure refuses the whole run.
- Default is preflight only. `--execute` writes with one compare-and-swap `UPDATE` per mailbox that applies only while the password fingerprint read in preflight and the gate attributes are unchanged; exactly one row must change, then the stored value is read back. A password changed in between is never overwritten (`changed_concurrently`, run stops).
- Auth cache flushed after any write. `passwd_update` is not touched, so `gate-status` keeps waiting for the user's own change. Re-runs report `already_imported`.
- SQL goes on stdin to `docker compose exec -T mysql-mailcow`, where the client reads the database password from the container's own environment; no hash or password is on a command line, in output or in the 0600 receipt. Exclusive lock; receipts are never overwritten.
- `MAILCOW_HOSTNAME` in `mailcow.conf` must be a lab name (`.test`, `.invalid`, `.example`, `.localhost`, loopback). Production use is not authorized.

### Rollback (`hash-import --rollback`) and interruption recovery

- `--rollback` restores the source hash and, in the same compare-and-swap statement, sets `force_pw_update` and the gated `*_access` flags back to the planned values. It has no gate precondition (the user may already have changed the password and been released), but it never overwrites a password that changes between preflight and write. The read-back checks the hash and the new gate. Afterwards the auth cache is flushed and the user's open IMAP/POP3 sessions are ended (`doveadm kick`). The user then goes through the forced change again.
- Run `gate-status --changed-after <rollback time>` before releasing again. `--changed-after` is now required for every `gate-status` run: mailcow also sets `passwd_update` when it creates a mailbox (epoch seconds) and on every API password edit, so a recorded time only counts if it is later than the import or rollback.
- Interruption: Ctrl-C or SIGTERM still flush the cache when anything was written, and still write the receipt (`interrupted: true`). A process killed outright leaves `.in-progress` in the receipt directory; the next executing run flushes the cache first (`recovery_flush`) and reports `previous_run_interrupted`. Progress lives in the database, so a re-run resumes with `already_imported` / `already_rolled_back` for finished accounts.

### Webmail during the gate (lab-verified, run 48861126409)

The six `*_access` flags do not gate SOGo webmail. mailcow sends a UI login to SOGo only when `sogo_access=1` and `force_pw_update` is not 1, and SOGo's own IMAP connection skips the protocol check (mailcowauth.php L86–89). So:

- before the forced change, webmail is blocked (`pending_pw_update`);
- after the change, **webmail works immediately**, while IMAP, POP3, SMTP, Sieve, DAV and EAS stay gated until `access-restore`.

The user has already replaced the preserved password at that point, so this is not a credential exposure. SOGo's own login form is not available (403): every web login goes through the mailcow UI.

### Webmail staging lock (`webmail_during_staging`, selectable)

The owner decided on 2026-12-11 that webmail is **locked during migration by default**. The policy setting `webmail_during_staging` (per class, overridable per account) takes these values:

- **`locked`** (default for every class): the mailbox is created with `sogo_access=0` and `webmail_gate: enable_at_release`. `gate-status` proposes `sogo_access: 1` together with the protocol flags once the change is confirmed. `access-restore` releases it with the same exact read-back. Accounts locked only for webmail (no forced change, such as service accounts) stay `webmail_locked_until_cutover` until the operator runs `gate-status --release-webmail-only` at cutover. `hash-import` treats `sogo_access` as part of the gate state for compare-and-swap and rollback.
- **`open`**: `sogo_access=1`. Webmail then follows mailcow's own gate (no SSO before the forced change, available right after it).

Shared no-login mailboxes carry no webmail flag.

**Strength of the lock: redirect-only (lab-verified, runs 48876146711 and 48876151924).** With `sogo_access=0`, a UI login after the forced change lands on `/user`, not in webmail. But opening `/sogo-auth.php?login=<own address>` from that signed-in session **still opens SOGo webmail**. The source agrees (@ 4721f2e): `sogo_access` steers only the post-login redirect (triggers.user.inc.php L86), the SSO endpoint checks `pending_pw_update` and tenancy but not `sogo_access`, and SOGo's user source does not filter on it. P11 asserts this as a known limitation, so a mailcow change in either direction is noticed.

So "locked" keeps webmail out of the normal path but does not stop a user who opens the SSO URL directly. The user has already replaced the preserved password at that point, so this is not a credential exposure. A strict lock needs a mailcow-side change (owner decision), for example a site-specific nginx rule for `/sogo-auth.php` or an upstream fix so the SSO endpoint checks `sogo_access`. Neither is implemented.

### Selectable credential methods

All methods remain available; the plan records one per account and the owner chooses per class:

| Method | How | Status |
|---|---|---|
| `preserve_source_hash` via guarded SQL import | `hash-import` (compare-and-swap, gate precondition, read-back) | lab-verified (SHA512-CRYPT) |
| `preserve_source_hash` via pre-hashed API password | `edit/mailbox` with `password`/`password2` set to the `{SHA512-CRYPT}` value; mailcow's `hash_password()` stores prefixed values unchanged | lab-verified (P8, run 48857004856); no concurrency check, and it sets `passwd_update` |
| `unique_temporary_credential` | random temporary password delivered out of band, forced change | planned |
| `coordinated_rotation` | service accounts, rotated with their consumers | planned |
| `mailcow_shared_no_login` | `shared=1` mailbox without login | lab-verified |

Lab result (CI run 48846462031, docs/MAILCOW-LAB.md): steps 3–4 and 7 passed for SHA512-CRYPT over IMAP, POP3, SMTP and DAV, together with the forced change and flag release; `VERIFIED_IMPORT_SCHEMES` is now {SHA512-CRYPT}. Still open: SOGo web login, ManageSieve and EAS in step 4, and steps 5–6. When domains are created, SOGo must be restarted (`restart_sogo=1`), or DAV answers 403.

## Forced change on first login (owner requirement)

The planner sets `force_pw_update` per account class (policy.py). In the mailcow source it only marks the web session (`pending_pw_update`): the UI, the API, SOGo SSO, mobileconfig and app-password creation are blocked until the change, but `user_login()` still returns success for IMAP, POP3, SMTP, Sieve, DAV and EAS. `user_login()` does check the per-service flags (`imap_access`, `pop3_access`, `smtp_access`, `sieve_access`, `dav_access`, `eas_access`) and answers "denied" (not "failed", so no fail2ban count) when one is 0. So human accounts start with all six at 0. The change in the UI sets `force_pw_update` to 0 and records `passwd_update`; `miabmig gate-status` reads a saved `get/mailbox/all` capture and lists which accounts can have their flags restored (proposals only, applied by an operator after review). `miabmig access-restore` applies reviewed proposals to a **lab** mailcow only (host must be `.test`, `.invalid`, `.example`, `.localhost` or loopback): it re-reads each mailbox, sends only explicit `<proto>_access: 1` fields, and requires an exact read-back of `active`, `sogo_access`, `force_pw_update` and all six flags, stopping at the first mismatch (lock + private receipt). It never sends `protocol_access`, which mailcow treats as the complete list (any protocol not named is switched off), and never `active` (that would turn a login-disabled `active=2` mailbox into a normal one). **Auth cache:** mailcow's Dovecot caches authentication by service, user and password for 300 s (failures 60 s), and a cached success skips the `*_access` check. After any gate, release, hash write or credential rollback, run `doveadm auth cache flush` in the Dovecot container; otherwise an old password can keep working for up to five minutes. `access-restore` records this follow-up in its receipt.

Service accounts get no interactive change (coordinated rotation). Shared mailboxes can either rotate like service accounts or, with `"mailcow_shared": true`, become mailcow shared mailboxes (`shared=1`): no login of their own, opened by group members, whose mapping must be recorded privately. The lab test must cover: login with the preserved password, the forced change, rejection of the old password, acceptance of the new one, SOGo cache refresh, client reconfiguration, and any effect on identity integrations.

## Out of scope

App passwords and MFA secrets are never carried over; plan re-enrolment. Never crack hashes or collect plaintext passwords.
