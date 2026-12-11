# Current status — 2026-12-10 (session 3)

Development authorized; production migration not authorized. No actual MIAB or mailcow instance tested. No release or deployment.

## Implemented (synthetic evidence only)

- `inventory.py` — aggregate source inventory (schema v2). Adds quota classes (unlimited / megabytes / gigabytes / bare bytes / invalid), alias classes (address, catch-all, domain alias, multi-target domain alias, multi-destination, empty destination, permitted senders), auto_aliases counts, alias sources shadowing users, admin count, allowlisted MFA type counts, distinct domain counts and optional archived-mailbox count from a mailboxes directory. v1 keys retained.
- `target_inventory.py` — offline aggregate mailcow inventory from saved read-only API responses (version, domains, mailboxes, aliases, alias domains). Handles `{}` as empty, absent files, malformed JSON, malformed/duplicate records and missing fields.
- `plan.py` — offline dry-run provisioning plan (design: docs/PROVISIONING-PLAN.md): ordered, dependency-linked mailcow actions with proposed/exists_skip/conflict/needs_decision/needs_verification/blocked statuses; domain/account selection; snapshot fingerprints; private 0600 output refused inside Git worktrees; aggregate stdout. No apply step.
- `miabmig.py` — single entry point: forwards to each tool; `run` writes all applicable read-only reports into a new private run directory (0700, files 0600, refused inside Git worktrees) with manifest.json (input fingerprints, step results, output SHA-256, headline counts); `guide` asks for inputs interactively and confirms before running.
- Assessment follow-up 1: provisioning safety. `policy.py` per-account classes (human forced change with protocol gating; service/shared coordinated rotation), per-account scheme labels classified inside SQLite, credential choice (preserve verified hash / needs_verification / unique temporary), operator inputs for domain limits, equivalence checks against existing target mailboxes and aliases (quota, destinations, sender_allowed), `validate_plan()` readiness (cycles, dangling/forward dependencies, placeholders, snapshot completeness, unresolved statuses) used by gate G3.
- Assessment follow-up 2: snapshot consistency and manifests. `snapshot.py` checks (source quick_check/journal/WAL, target capture window, source/target skew) added to compat; `capture_target.py` (`miabmig capture`) read-only GET capture with API key from a 0600 file, HTTPS only, private 0700/0600 output with capture.json; run manifests verified for completeness (missing/extra files) and optionally HMAC-signed (`--manifest-key`) and verified by diff/gate.
- Assessment follow-up 3: native dsync over SSH and message-level integrity. `sync_plan --transport ssh-dsync` (default; staged-maildir fallback); source-side `contrib/dsync_forced_command.py` (exact `doveadm dsync-server -u <account>`, expiring owner-controlled allowlist, no shell); `message_verify.py` (`miabmig verify-messages`) compares per-message doveadm exports (mailbox/UID/GUID, virtual size, flags, hashed Message-ID); gate G7. Isolated real-Dovecot lab harness (`lab/dovecot_lab.py`, `tests/test_lab_dovecot.py`, CI job `lab-dovecot`). Lab findings changed the backup rule: backup only into never-materialized storage (fails on any existing INBOX).
- Assessment follow-up 4: backup-only and hybrid migration. docs/BACKUP-MIGRATION.md (MIAB backups stop Postfix/Dovecot, so restore points are consistent; symmetric key in backup/secret_key.txt; restore into staging outside target volumes; 4xx deferral, never 5xx, during the final delta; DNS-cache late mail). `duplicity_chain.py` (`miabmig backup-chain`) checks chains from file names only. Sync-plan profiles `backup-restore` and `hybrid`; lab test proves restore preseed followed by SSH catch-up (new mail, flag change, expunge) matches message-for-message.
- `gates.py` (`miabmig gate`) + docs/RUNBOOK.md — advisory go/no-go gates G1–G6 over an integrity-checked run directory, an owner decisions file and verify_sync details; overall `no_go` or `go_pending_human_approval`, never migration_ready. Generic phased runbook template (no deployment details).
- Credentials research (docs/CREDENTIALS.md): mailcow API cannot import hashes (verified in mailcow source); documented verify-only support for SHA512-CRYPT (SOGo compatible) implies a direct DB write path that is unsupported and not implemented; lab test design included. compat.py password check adds documentation-based scheme classes (not lab evidence).
- `nextcloud_inventory.py` (`miabmig nextcloud`, `run --nextcloud-db`) — optional module, design in docs/NEXTCLOUD.md: read-only aggregate inventory of the MIAB Nextcloud SQLite snapshot (local vs user_external users, backend classes, apps of interest, DAV counts, share types, app passwords, 2FA providers, home bytes) and in-memory identity mapping to MIAB accounts; never selects password/token/DAV data columns. Schema checked against nextcloud/server b0651a8 and user_external 3257cb4.
- `diff_runs.py` (`miabmig diff`) — verifies two run directories against their manifest checksums, then reports aggregate drift: changed input snapshots, check status/count changes, plan blockers added/resolved, provisioning and sync count deltas. Exit 0/1/2/4.
- Packaging: pyproject.toml (no runtime dependencies) with `miabmig` console script; CI installs it and runs `miabmig version`.
- Sync plan Sieve proposals (`--sieve-root`): per-account personal-script import via `doveadm sieve put -a` template (unverified), never mailcow admin pre/post filters (`add/filter` semantics verified in mailcow openapi.yaml); warnings for broken active links, unrecognized extensions, redirects.
- `verify_sync.py` — offline post-sync Maildir metadata comparison (per-folder message counts, IMAP flags from file names, UIDVALIDITY from dovecot-uidlist, subscriptions); verdict consistent_metadata / mismatch / incomplete / nothing_compared; private 0600 detail file optional; exit 0 only when consistent. No byte comparison (mailcow mail_crypt).
- `sync_plan.py` — offline dry-run per-account sync plan (design: docs/SYNC-PLAN.md): initial dsync backup only into new/empty target mailboxes with an emptiness guard, otherwise and for incremental/final phases one-way `doveadm sync -1`; quota fit vs planned/existing quota; snapshot warnings; archived Maildirs listed, never planned; placeholder-only unverified templates; private 0600 output. Runs nothing.
- `storage_inventory.py` — read-only aggregate Maildir++ metadata (accounts, messages, bytes, folders, size buckets, tmp files, missing uidlist/subscriptions/maildirsize, anomalies) and Sieve usage (active scripts, personal/global scripts, allowlisted required extensions, redirect use, broken links). Never opens messages or follows symlinks; never emits names, paths or script text. compat.py adds mail_storage, in_flight_deliveries, storage_anomalies, sieve_filters and global_sieve_scripts checks when given the roots.
- `compat.py` — offline compatibility report: domains missing on target, mailbox and alias collisions, destination-only mailboxes (blocker: dsync risk), catch-alls, domain-alias matches/conflicts, IDNA auto domain aliases, permitted senders, quota semantics and target domain limits, password-scheme classification (never "ready"), MFA, admin privileges, archived mailboxes, target data quality. Identities are compared in memory only; output is counts and status labels.

Schema basis, read from upstream source: mail-in-a-box @ b71c2e1 (setup/mail-users.sh, setup/migrate.py, management/mailconfig.py); mailcow-dockerized @ 4721f2e (data/web/api/openapi.yaml). Upstream MIAB has no domain_aliases table; domain aliases are `@a -> @b` rows. MIAB quota strings go to Dovecot as bytes; mailcow quotas are bytes with 0 = unlimited.

## Evidence

- 94 tests. 88 unit tests pass on Python 3.10.20, 3.11.18, 3.12.3 and 3.13.18 (synthetic). 6 integration tests pass against a real, isolated Dovecot 2.3.21 (`sudo MIAB_LAB_DOVECOT=1 python3 -m unittest tests.test_lab_dovecot -v`).
- GitHub Actions: unit tests on 3.10/3.12/3.13, a packaging smoke test, and the `lab-dovecot` job on Ubuntu 24.04 (Dovecot 2.3).
- No live MIAB, mailcow or Nextcloud evidence. No production access and no real data.

## Known gaps

- No apply step, no sync execution, and no live API client beyond read-only `capture`. No Sieve import execution and no Nextcloud migration.
- Not yet lab-tested on mailcow: MySQL passdb hash verification, SOGo, `force_pw_update` and protocol gating, `add/mailbox` field behaviour, alias-domain equivalence with MIAB `@a -> @b`, and the dsync container wrapper. `VERIFIED_IMPORT_SCHEMES` stays empty until then.
- Real MIAB and mailcow versions and environment are not yet discovered.
- Status thresholds (capture window 300 s, skew 900 s, near-quota 90 %) are proposals for review.

## Next authorized task

1. Owner review of consolidated PR #13 (supersedes #2–#12); merge only with explicit approval.
2. Owner decisions (recorded for gate G5): sync profile (`ssh-dsync` / `hybrid` / `backup-restore` / `staged-maildir`), credential strategy, Nextcloud authentication path, rollback plan, and backup restore verification.
3. With approval: an isolated mailcow lab at the planned version, synthetic accounts only. Verify the credential lab test (docs/CREDENTIALS.md), `force_pw_update` and protocol gating, the dsync container wrapper and SSH forced command, the API field semantics, and a test restore from a synthetic Duplicity chain. Record the results, then update `VERIFIED_IMPORT_SCHEMES` with a citation.
4. Version and environment discovery on the real servers only with explicit approval (read-only).

No write operations against real systems before the lab results are reviewed.

Reproduce: `python3 -m unittest discover -s tests -v`

Provenance: AI-assisted implementation under human direction. Sessions 2026-12-10 (second and third): Claude Opus 5.5 (claude-opus-5-5); reasoning effort not exposed in the environment.
