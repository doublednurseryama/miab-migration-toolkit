# Credentials — research note and lab test design

Status: research only. Nothing in this repository reads, moves or writes password hashes. Any write to a target database needs explicit owner approval, an isolated lab and the test below.

## Findings

- **Source.** MIAB stores Dovecot-style hashes in `users.password`, normally `{SHA512-CRYPT}` produced by `doveadm pw` (mail-in-a-box `management/mailconfig.py`). `inventory.py` counts schemes by prefix only, inside SQLite; a prefix is not proof that a hash is valid.
- **mailcow API.** `add/mailbox` and `edit/mailbox` accept only plaintext and always hash it themselves (data/web/inc/functions.mailbox.inc.php in mailcow-dockerized @ 4721f2e: `hash_password($password)`, or a random password for shared mailboxes). There is no API field for importing a hash.
- **mailcow verification.** According to the mailcow documentation (models/model-passwd), mailcow can verify a user against an existing hash of a read-only scheme stored in its database, and SHA512-CRYPT is on that list and marked SOGo-compatible. New passwords are always hashed with `MAILCOW_PASS_SCHEME` (default BLF-CRYPT). After hashes are changed in the `mailbox` table, the SOGo container must be restarted so that its view is refreshed.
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
4. Test IMAP, SMTP submission, SOGo web login, ManageSieve and the DAV clients that are in use, both with the correct password and with a wrong one.
5. Confirm that a user password change in mailcow rewrites the hash with `MAILCOW_PASS_SCHEME`.
6. Test rollback: restore the previous hash and confirm that the old password fails and the new one works as expected.
7. Record versions, results and residual risks. Only then add a scheme to `VERIFIED_IMPORT_SCHEMES` in `compat.py`, citing the lab record.

## Forced change on first login (owner requirement)

The planner sets `force_pw_update` per account class (policy.py). The mailcow documentation describes enforcement at the next mailcow UI login, which blocks normal UI and API use, SOGo and app-password creation until the password is changed. Nothing says IMAP, SMTP or other protocols enforce it, so human accounts start with direct protocol access disabled until the change is confirmed. The lab test must cover: login with the preserved password, the forced change, rejection of the old password, acceptance of the new one, SOGo cache refresh, client reconfiguration, and any effect on identity integrations.

## Out of scope

App passwords and MFA secrets are never carried over; plan re-enrolment. Never crack hashes or collect plaintext passwords.
