# Backup-only and hybrid migration from MIAB Duplicity backups — design

Status: design plus tooling: `duplicity_chain.py` (chain checks from file names only), `restore_stage.py` (`miabmig restore-stage`, a guarded test restore that only prints its plan unless `--execute` is given), and the `backup-restore` and `hybrid` sync-plan profiles. Tested only on synthetic backups (see Lab evidence). Real backups, keys and production servers are out of scope until the owner approves each step.

## What MIAB backups are (mail-in-a-box `management/backup.py`)

- Duplicity backs up `STORAGE_ROOT` (mail, `mail/users.sqlite`, `mail/sieve`, Nextcloud data …) except `backup/` itself, to a local or remote target, in 250 MB volumes, with periodic full backups and incrementals between them.
- Postfix and Dovecot are **stopped** during each backup run, so every restore point is a consistent snapshot of mail, account database and Sieve scripts.
- Encryption is symmetric. The passphrase is the first line of `backup/secret_key.txt`, which must be recovered separately; without it the backups are unusable. It is never handled by this toolkit, never logged and never committed.

## Profiles

| Profile | Initial copy | Catch-up and final | When |
|---|---|---|---|
| `ssh-dsync-push` (default) | source pushes over SSH into `dovecot-mailcow` | same | normal case; no change to mailcow (lab P9) |
| `ssh-dsync` | target pulls over SSH from inside `dovecot-mailcow` | same | needs an SSH client added to the mailcow Dovecot image |
| `hybrid-push` | restored backup (staging) | source pushes over SSH | large mailboxes or a slow or limited link: preseed offline, small final delta |
| `hybrid` | restored backup (staging) | target pulls over SSH | as `hybrid-push`, with pull |
| `backup-restore` | restored backup | a later restore point, the last taken after the source freeze | no SSH path to the source is allowed |
| `staged-maildir` | consistent Maildir copy | same | fallback |

The lab (`tests/test_lab_dovecot.py`, Dovecot 2.3.21, synthetic) shows that the hybrid sequence works. `backup -R` from a restored point-in-time copy into never-used storage, followed by `sync -1 -R` from the live source after new mail, a flag change and an expunge, gives a message-for-message match with no duplicates and unchanged UIDs. That holds because the restored Maildir carries the source's own `dovecot-uidlist` UIDs and GUIDs.

## Procedure (each step needs separate approval)

1. **Chain check (offline).** Save a listing of the backup target's file names privately and run `miabmig backup-chain --listing <file>`. It needs an unbroken full and incremental chain, a manifest per set, contiguous volumes and signatures. It lists the candidate restore points. Names prove nothing about decryptability.
2. **Key recovery test.** Confirm that the passphrase from `secret_key.txt` is available and correct: `miabmig restore-stage --key-test --target-url … --key-file <private 0600 copy> --restore-point <point> --staging <new dir> --execute` restores only `mailinabox.version` and reports `key_test: pass`. Backend credentials are passed by name with `--pass-env`; the URL, key and paths are never printed.
3. **Test restore.** `miabmig restore-stage --path mail/mailboxes …` (or `mail/users.sqlite`, `mail/sieve`). Restore the `mail/` subtree of the chosen point into restricted staging (root-owned, mode 0700, readable only by the importing Dovecot user, encrypted disk where possible). Staging stays **outside the mailcow volumes**; never restore over the target's encrypted storage.
4. **Logical verification of the restore.** Export per-account message lists from the staging copy with a lab Dovecot and compare counts with the source's live export at a known time (`miabmig verify-messages`), allowing for mail delivered after the restore point.
5. **Account metadata.** `users.sqlite` from the same restore point can feed `miabmig run` (the snapshot is consistent). Reconcile it with the current live database before provisioning: accounts and aliases may have changed since the restore point. Password hashes go only to the approved credential step (docs/CREDENTIALS.md), never to reports or Git.
6. **Preseed** into planned, never-used target mailboxes (`backup -R` allowed only there; otherwise `sync -1 -R`), while MIAB keeps serving production.
7. **Catch-up:** `hybrid` uses one-way dsync over SSH; `backup-restore` uses later restore points with one-way sync. Repeat until the delta is small; verify each round (G6, G7).
8. **Cutover window** (below), the final one-way sync, verification, then wipe the staging copy.

## Lab evidence (synthetic; `tests/test_lab_duplicity.py`)

Backups made with MIAB's exact arguments (full and `incr`, `--volsize 250`, `--gpg-options '--cipher-algo=AES256'`, `PASSPHRASE` in the environment, `backup/` excluded) on a synthetic STORAGE_ROOT, with Duplicity 3.2.2 (Ubuntu 24.04's packaged Duplicity in CI once the prepared workflow change lands):

- the names-only chain check reads the real chain correctly (1 full, 1 incremental, 2 restore points, all `.gpg`), and the key file is not inside the backup;
- the key recovery test passes with the right key; with a wrong key Duplicity fails (GnuPG "Bad session key") and `restore-stage` leaves no staging behind;
- point-in-time restores return exactly the mail of that point, with Maildir flag suffixes intact, and a restored `users.sqlite` gives the same inventory as the original;
- restore → `doveadm backup -R` into never-used storage gives a message-for-message match with the source export at the backup point (UIDs unchanged); a later one-way sync after new mail and an expunge matches again (CI run 48842826743, Dovecot 2.3).
- the same import inside mailcow's Dovecot container: message-for-message match, stored encrypted by mail_crypt (CI run 48846462031, docs/MAILCOW-LAB.md).

Not proven: real MIAB backups, remote backends (S3, B2, rsync), very large chains, the time a full restore takes.

## Cutover window and mail flow

- **Freeze the source mailboxes:** stop IMAP, POP3, submission and webmail writes, and local deliveries, for the final delta only.
- **Reconcile the source queue:** let MIAB deliver or hand over the mail it has already accepted before the final sync; nothing accepted may be left in its queue.
- **Defer, never bounce:** while the final delta runs, inbound SMTP on the old (and, if needed, new) entry points answers with a temporary 4xx code. Sending servers retry (RFC 5321) with no loss. A permanent 5xx would bounce mail. Keep the window short and do not rely on sender retries for long. As an alternative, a durable SMTP hold queue with verified replay can be used, but only if configured and tested in the lab first.
- **DNS caches** may still route mail to the old host after the MX change. Keep the old entry point able to defer, or to forward under control, for the cache lifetime. Reconcile late mail with a further one-way sync, and keep rollback possible.
- **Final consistent backup (`backup-restore` only):** MIAB's own backup run stops Postfix and Dovecot, so a backup started after the freeze is the final restore point. Confirm its time is after the freeze before restoring.

## Never

- Start a cutover before staging restore, key recovery, target accounts and rollback are proven in the lab.
- Restore into, or copy files into, mailcow's vmail volume (mailcow encrypts mail at rest; only its Dovecot may write).
- Keep staging copies, `secret_key.txt` copies or restored databases after the migration, or put them in reports, tickets or Git.
