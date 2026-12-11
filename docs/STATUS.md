# Current status — 2026-12-10

Development authorized; production migration not authorized. No actual MIAB or mailcow instance tested. No release or deployment.

## Implemented (synthetic evidence only)

- `inventory.py` — aggregate source inventory (schema v2). Adds quota classes (unlimited / megabytes / gigabytes / bare bytes / invalid), alias classes (address, catch-all, domain alias, multi-target domain alias, multi-destination, empty destination, permitted senders), auto_aliases counts, alias sources shadowing users, admin count, allowlisted MFA type counts, distinct domain counts and optional archived-mailbox count from a mailboxes directory. v1 keys retained.
- `target_inventory.py` — offline aggregate mailcow inventory from saved read-only API responses (version, domains, mailboxes, aliases, alias domains). Handles `{}` as empty, absent files, malformed JSON, malformed/duplicate records and missing fields.
- `plan.py` — offline dry-run provisioning plan (design: docs/PROVISIONING-PLAN.md): ordered, dependency-linked mailcow actions with proposed/exists_skip/conflict/needs_decision/needs_verification/blocked statuses; domain/account selection; snapshot fingerprints; private 0600 output refused inside Git worktrees; aggregate stdout. No apply step.
- `miabmig.py` — single entry point: forwards to each tool; `run` writes all applicable read-only reports into a new private run directory (0700, files 0600, refused inside Git worktrees) with manifest.json (input fingerprints, step results, output SHA-256, headline counts); `guide` asks for inputs interactively and confirms before running.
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

`python3 -m unittest discover -s tests -v`: 69/69 pass on Python 3.10.20, 3.11.18, 3.12.3 and 3.13.18 (local, synthetic). GitHub Actions "Synthetic tests" (3.10/3.12/3.13) passed for this change (run 48675204638) and for main @ 82fa590 (run 48663571744). No live compatibility evidence.

## Known gaps

No apply step, sync execution or live API client (saved snapshots only), source-version discovery, Sieve import, app passwords, Nextcloud migration, SSO, password import, provisioning or mailbox sync.  Domain-alias handling of mailcow's alias-domain semantics (same local part) vs MIAB `@a -> @b` is assumed equivalent but unverified. Status thresholds are conservative proposals for review.

## Next authorized task

Owner review of compatibility statuses and the dry-run plan design. Owner decision needed on sync transport (docs/SYNC-PLAN.md). Owner decisions: sync transport; Nextcloud authentication path after mail move (docs/NEXTCLOUD.md). Owner decision: credential strategy (docs/CREDENTIALS.md). End-to-end synthetic rehearsal test chains every tool: a clean scenario passes all gates except G2, which stays `unknown` on password_hash_import until lab evidence exists. Next work needs owner input (decisions above) or an isolated lab; offline candidate: per-domain DNS record expectations report (private, operator-supplied target host names). Lab verification of plan mappings in an isolated mailcow instance before any apply step. No write operations before review of the actual target API/schema and isolated test design.

Reproduce: `python3 -m unittest discover -s tests -v`

Provenance: AI-assisted implementation under human direction. Session 2026-12-10 (second): Claude Opus 5.5 (claude-opus-5-5); reasoning effort not exposed in the environment.
