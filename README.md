# MIAB Migration Toolkit

**Status: Experimental development — offline inventory and compatibility reporting, with credential writes restricted to synthetic labs.**

Start with [current status](docs/STATUS.md) and [agent onboarding](AGENTS.md).

A separate [initial staging candidate](docs/PRODUCTION-STAGING.md) is under review; no production release or authorization.

> **Required: create every mailcow domain with `restart_sogo=1`.** SOGo learns which domains exist only when its container starts, and `add/domain` restarts it only when `restart_sogo=1` is sent (the default is 0). Without the restart, CalDAV/CardDAV and ActiveSync answer **403 even for correct passwords** while IMAP, POP3 and SMTP work. If a domain was created without it, restart SOGo (`docker compose restart sogo-mailcow`) before testing DAV or EAS. The provisioning plan sets `restart_sogo: 1` on every `create_domain`. Evidence: [docs/MAILCOW-LAB.md](docs/MAILCOW-LAB.md).

```sh
python3 -m unittest discover -s tests -v
python3 miabmig.py guide        # interactive, read-only
python3 miabmig.py capture --base-url https://<mailcow host> --api-key-file /private/ro.key --out /private/snap-1   # five read-only GETs
python3 miabmig.py nextcloud --db /path/to/owncloud.db [--miab-db /path/to/users.sqlite]   # optional module
python3 miabmig.py gate /private/runs/run-B [--decisions /private/decisions.json] [--verify-details /private/verify.json]   # advisory go/no-go
python3 miabmig.py capture-messages --account alpha@example.invalid --out /private/exports/src/alpha@example.invalid.json # local metadata only; see docs
python3 miabmig.py verify-messages --source-dir /private/exports/src --target-dir /private/exports/tgt [--out /private/messages.json]
python3 miabmig.py backup-chain --listing /private/backup-file-names.txt   # Duplicity chain from names only
sudo python3 miabmig.py hash-import --plan /private/plan.json --source-db /private/users.sqlite --mailcow-dir /private/disposable-lab/mailcow --receipt-dir /private/receipts [--execute]   # LAB ONLY
python3 miabmig.py diff /private/runs/run-A /private/runs/run-B   # aggregate drift between rehearsals
python3 miabmig.py run --db /path/to/users.sqlite --api-dir /path/to/private/mailcow-snapshot --run-root /private/runs [--mailboxes-root ... [--sieve-root ...]]
python3 inventory.py --db /path/to/users.sqlite [--mailboxes-root /path/to/mail/mailboxes]
python3 target_inventory.py --api-dir /path/to/private/mailcow-snapshot
python3 compat.py --db /path/to/users.sqlite --api-dir /path/to/private/mailcow-snapshot [--mailboxes-root ... [--sieve-root ...]]
python3 storage_inventory.py --mailboxes-root /path/to/mail/mailboxes [--sieve-root /path/to/mail/sieve]
python3 plan.py --db /path/to/users.sqlite --api-dir /path/to/private/mailcow-snapshot --out /private/path/plan.json
python3 verify_sync.py --source-root /path/to/source/mailboxes-copy --target-root /path/to/target/vmail-copy [--out /private/path/verify.json]
python3 sync_plan.py --db /path/to/users.sqlite --api-dir /path/to/private/mailcow-snapshot --mailboxes-root /path/to/mail/mailboxes --out /private/path/sync.json
```

Use only an authorized, consistent administrator-prepared database snapshot. Reports contain aggregate counts and status labels, not account identifiers, domains or credential values. Inventory runs offline. The credential write commands are scoped to synthetic lab workflows.

The target snapshot is a private directory of saved mailcow GET responses taken with a **read-only** API key: `version.json` (`/api/v1/get/status/version`), `domain_all.json` (`/api/v1/get/domain/all`), `mailbox_all.json` (`/api/v1/get/mailbox/all`), `alias_all.json` (`/api/v1/get/alias/all`) and `alias_domain_all.json` (`/api/v1/get/alias-domain/all`). These files contain real identities: keep them outside Git (`reports/` is ignored), restrict permissions and delete them after use. A missing file makes the dependent checks `unknown`.

`miabmig.py` is the single entry point: it forwards `inventory`, `target`, `storage`, `compat`, `plan`, `sync-plan`, `verify`, `diff`, `nextcloud`, `capture-messages`, `verify-messages` and `gate` to the tools below, and `run`/`guide` write every applicable report into a new private run directory (0700, files 0600, never inside a Git worktree) with a `manifest.json` of input fingerprints, step results and output checksums. `diff` verifies both runs against their manifests and reports aggregate drift (exit 0 none, 1 drift, 4 integrity failure). `pip install .` provides a `miabmig` command; there are no runtime dependencies.

`nextcloud_inventory.py` (optional module, [docs/NEXTCLOUD.md](docs/NEXTCLOUD.md)) measures how much of a MIAB Nextcloud SQLite snapshot depends on mail-server logins, and maps its users to mail accounts in memory. It reports counts only.

`storage_inventory.py` reads only file metadata from mailboxes (never message contents) and, for Sieve, lists required extensions and whether `redirect` is used, without emitting script text, names or paths. Symlinks are not followed.

`plan.py` writes a dry-run provisioning plan (identity-bearing, mode 0600, never inside a Git worktree) and prints only an aggregate summary; see [docs/PROVISIONING-PLAN.md](docs/PROVISIONING-PLAN.md). There is no apply step.

`sync_plan.py` writes a dry-run per-account sync plan (initial `doveadm backup` only into empty mailboxes, otherwise one-way `doveadm sync -1`) with guards and unverified placeholder templates; see [docs/SYNC-PLAN.md](docs/SYNC-PLAN.md). It runs nothing.

[Message verification](docs/MESSAGE-VERIFICATION.md) defines the scoped Dovecot metadata format, strict exact and explicit incremental comparisons, and the limits of legacy TSV evidence. Capture is separately operator-invoked; no transfer or production execution is implied.

`verify_sync.py` compares source and target Maildir metadata after a sync (per-folder counts, flags, UIDVALIDITY, subscriptions; never byte sizes, because mailcow encrypts mail at rest). It exits 0 only for `consistent_metadata`, which still does not prove message content integrity.

`gates.py` (`miabmig gate`) evaluates a run directory against the go/no-go gates in [docs/RUNBOOK.md](docs/RUNBOOK.md), a generic rehearsal and cutover template. A full pass only means `go_pending_human_approval`.

Snapshot consistency (`snapshot.py`) is part of every compatibility report: SQLite `quick_check`, hot journal or non-empty WAL beside the copy, the target capture window (from `capture.json` written by `miabmig capture`, otherwise file times) and source/target skew. `miabmig run --manifest-key` signs the run manifest with HMAC-SHA256 (key file at least 32 bytes, mode 0600); `diff` and `gate` with `--manifest-key` refuse unsigned or altered manifests, and always refuse run directories with missing or extra files.

Integration tests against a real, isolated Dovecot 2.3 (no network protocols, synthetic accounts) run with `sudo MIAB_LAB_DOVECOT=1 python3 -m unittest tests.test_lab_dovecot -v` on a machine with `dovecot-core` and a `vmail` user, and in CI (`lab-dovecot` job). They are skipped otherwise.

Backup-only and hybrid migration from MIAB's encrypted Duplicity backups is designed in [docs/BACKUP-MIGRATION.md](docs/BACKUP-MIGRATION.md) (`sync_plan.py --transport backup-restore|hybrid`); the toolkit never opens, decrypts or restores a backup.

Credential handling is research only: see [docs/CREDENTIALS.md](docs/CREDENTIALS.md).

Each compatibility check reports one of `ok`, `info`, `action_required`, `decision_required`, `unknown` or `blocker`. `migration_ready` is always `false`; a recognized password-hash prefix is never treated as import readiness.

An open-source toolkit for administrators migrating from Mail-in-a-Box (MIAB) to mailcow, with optional Nextcloud migration support. License: MIT for original code; third-party software retains its own licenses.

## Objectives

- Discover source and target versions, schemas, domains, accounts, aliases, quotas and data sizes.
- Provision accounts and preserve compatible password hashes without collecting plaintext passwords.
- Preserve forwarding, catch-all addresses and authorized senders; flag incompatible settings.
- Copy mailboxes incrementally using Dovecot dsync or imapsync, including folders, flags and message metadata.
- Optionally migrate Nextcloud files, database, contacts, calendars, shares and permissions; preserve user identities and evaluate authentication transitions separately.
- Inventory and migrate compatible Sieve filters; flag unsupported settings, credentials and MFA for review.
- Provide a Python CLI and guided terminal interface, selective migration, dry runs, resumable jobs, verification and redacted reports.

## Safety and privacy

Read-only discovery by default. Require explicit administrator approval for writes and cutover. Never delete source data or automatically change DNS. Use synthetic fixtures and placeholder domains only; no production records, secrets, hashes, logs, backups or infrastructure details in Git. Transfer sensitive material only through authenticated encrypted channels, with restricted local storage and cleanup. Exclude secrets and generated artifacts from version control; add secret scanning before implementation. Verify target conflicts before writes. Dsync backup can delete destination-only mail: restrict it to approved staging operations; use a tested non-destructive final catch-up strategy.

## Planned phases

1. Read-only inventory and compatibility report.
2. Domain/account/alias provisioning and password compatibility tests.
3. Incremental mailbox transfer and integrity verification.
4. Optional Nextcloud, DAV and filter migration.
5. Cutover rehearsal, rollback and recovery documentation.
6. Versioned public release after integration tests.

Test in isolated environments with synthetic accounts, including interrupted transfers, collisions, unsupported schemas, permissions and rollback. Validate message counts, UIDs where supported, flags, subscriptions, attachment checksums, actual test logins, aliases, file ownership, shares and calendar/contact counts. Keep the old server and verified backups until acceptance. DNS, TLS, reverse DNS, SPF, DKIM, DMARC and queued mail require separate cutover checks.

## Reference documentation

- https://docs.mailcow.email/models/model-passwd/
- https://docs.mailcow.email/post_installation/firststeps-sync_jobs_migration/
- https://doc.dovecot.org/latest/core/admin/migration.html
- https://docs.nextcloud.com/server/stable/admin_manual/maintenance/migrating.html
- https://github.com/nextcloud/user_external

Compatibility is a research finding, not an implementation guarantee. Validate against the actual installed versions.
