# Review candidate — production-export message verification repair

Base: `c7ee3ec15359571a07d70a1916b520610357f181`.
Branch: `fix/message-verification-production-exports`. Independent repair only.
See [MESSAGE-VERIFICATION.md](MESSAGE-VERIFICATION.md) for redacted failure
evidence, verified upstream Dovecot source links, framing design, limitations,
verdict policy and operator instructions. Original private exports and reports
remain untouched; no production evidence was retrieved by this session.

Local regression: 252 tests, 238 passed, 14 optional lab skips, zero failures.
Command: `env -u DOCKER_HTTP_PROXY -u DOCKER_HTTPS_PROXY python3 -m unittest discover -s tests -v`.
Syntax and diff checks passed. Added synthetic framing, ambiguous-GUID,
destination-only, strict envelope, capture refusal, and gate regressions;
added an opt-in real-Dovecot repeated-header regression and changed the
encrypted-mailcow lab to exercise scoped capture. Neither real lab ran
locally (Dovecot and the disposable lab are unavailable). Hosted synthetic workflow [53037155815](https://github.com/doublednurseryama/miab-migration-toolkit/actions/runs/53037155815)
passed at executable revision `1fa3fad45ef8670baafa049474862016c89f6e98`: all four
Python matrix jobs (3.10/3.12/3.13/3.14) and packaging smoke tests passed.
The isolated Dovecot/Duplicity/OpenSSH job passed 14/14 with no skips,
including `test_scoped_capture_real_dovecot` (observed in job log).
Full isolated Mailcow lab [53037763122](https://github.com/doublednurseryama/miab-migration-toolkit/actions/runs/53037763122)
passed 244/244, zero failures, on validation branch
`feat/mailcow-message-verification-lab` at `83323793acad99106f13707de23cc4a2e6715764`.
GitHub comparison verified only the lab harness differs from this repair candidate.
Synthetic workflow [53037763202](https://github.com/doublednurseryama/miab-migration-toolkit/actions/runs/53037763202)
also passed. Job 164229477119 logged P7 exact match and encryption PASS.
Two captures of 250 synthetic messages each (254 commands per capture):

| Environment | Run 1 (s) | Run 2 (s) |
|---|---:|---:|
| Bare Dovecot | 1.897 | 1.781 |
| Restored plaintext container | 15.708 | 15.691 |
| Encrypted Mailcow container | 16.388 | 15.981 |

All six captures passed, repeated results were stable within each environment,
and restored source and encrypted target matched exactly. Report artifact
18360985710, SHA-256
`68299324422e34ed77146f64e1792fd36a11678d58764ceae3f7ac606e5957ba`
(as reported by GitHub). Timings are synthetic runner observations, not a
production service guarantee; message sizes, folder counts, index state,
and disk contention may differ. No approval implied for production capture.
This receipt changes documentation only; the tested executable tree is unchanged.
No production execution, merge, private message access or retransmission.

LH fallback: canonical private journal and CLI unavailable; this is a
provisional Git checkpoint for later reconciliation. Session: ChatGPT GPT-6.2,
configured reasoning effort unavailable. Next action requires owner approval: a small, sequential, private metadata-only
pilot on the existing source and staged target, pinned to the validated executable
revision. Monitor service health and I/O, preserve old exports and failure reports,
then review pilot results before authorizing a full recapture. No merge, deployment,
mail retransmission, firewall changes, login release or DNS cutover authorized.

---

# Review candidate — already-provisioned finite quotas in sync planning

Follow-up to `e52ae6e0d3ace5cc0c39ecdbe4f837fe97d9588b`.
Offline sync planner now recognizes explicit existing quota conversions
only for selected unlimited source accounts with an exact matching
existing target finite quota. The source snapshot and its fingerprint
are preserved; the one-way sync method and missing-Maildir decisions
remain unchanged. No provisioning execution guard changed. New synthetic
regression covers approval, mismatch, unselected account, original
fingerprint and continued provisioning refusal. Local regression:
242 tests, 229 passed, 13 optional skips, zero failures. Test subprocess
unsets inherited DOCKER_HTTP_PROXY and DOCKER_HTTPS_PROXY. Hosted checks
pending. No transfer or production authorization implied. Session:
ChatGPT GPT-6.2, reasoning effort not exposed; private journal unavailable.

---

# Review candidate — empty-domain staging recovery

Separate follow-up to the initial staging candidate at
`5085694290c13feeadc4768b73b9f5371c456f5d`. New explicit single-domain
recovery mode verifies an approved empty target domain and never writes
that domain. Fresh capture, exact plan regeneration, TLS, live drift,
short-lived distinct authorization scope, finite quotas and disabled
mailbox access remain required. Hostname-based forwarding is deliberately
outside this stage. The initial mode rejects the recovery input and
creation of the HTTPS origin hostname. See [PRODUCTION-STAGING.md](PRODUCTION-STAGING.md).
Synthetic regression: 241 tests, 228 passed, 13 optional skips, zero failures
(test subprocess unsets inherited DOCKER_HTTP_PROXY and DOCKER_HTTPS_PROXY).
Five additional synthetic tests cover recovery and refusal paths. No real
production recovery test or hosted validation of this candidate yet.
No activation, sync, routing or DNS changes authorized by the candidate.
Session attribution: ChatGPT GPT-6.2, reasoning effort not exposed.
Private continuity journal not available here; provisional Git checkpoint.

---

# Review candidate — finite quotas and guarded initial staging

Base: validated branch revision `bdfd7574e382efff1ab0cbd4a18ee578f70ff79b`.
Separate candidate only; main and all production hosts unchanged. Explicit
snapshot-bound unlimited-to-finite quota approvals preserve the original
source fingerprint; no password reset or credential-policy relaxation.
A separate initial-staging command adds exact plan regeneration, private
short-lived owner authorization, local TLS with normal certificate checks,
full live target drift preflight, scoped creation operations, lock and receipts.
Existing lab-only commands unchanged. See [PRODUCTION-STAGING.md](PRODUCTION-STAGING.md).

Eight new synthetic tests pass. Local full regression: 236 tests, 223 passed,
13 opt-in skips, zero failures (test subprocess only unsets inherited
DOCKER_HTTP_PROXY and DOCKER_HTTPS_PROXY; no guard relaxed). Hosted lab
evidence remains pending; new real lab finite quota probe uses the existing
lab-only command. No production release, connectivity, execution or cutover
approval. Backup and isolation receipt references are attestations, not proof.
Production sync, activation and Sieve restoration remain separately gated.
Next: exact hosted CI and independent review, then separately verify backup,
isolation and authorize a read-only operator preflight. No automatic promotion.
Session attribution: ChatGPT GPT-6.2; reasoning effort not exposed. LH CLI not
available; provisional Git checkpoint, reconcile into private journal later.

---

# Review candidate — explicit quota and alias-route approvals

Base: verified GitHub main `44c95e69c1794d8a050b391f7668667fd4d06666`.
Scope: synthetic development only; main and production remain unchanged.
The planner now accepts explicit, private unlimited-quota approval per domain
and snapshot-bound configured/automatic alias route approvals. Alias chains
are ordered, cycles and ambiguous routes fail closed, and the previous
conservative defaults are preserved. No execution guard has been relaxed.
The no-forced-password-change policy is exercised without enabling staged
login or webmail. See [PROVISIONING-PLAN.md](PROVISIONING-PLAN.md).

A new isolated P13 follow-up probe exercises positive domain limits with an
unlimited mailbox, a corrected alias and cross-domain automatic route,
idempotency, staged login refusal and original-password IMAP/SMTP/webmail
after explicit activation/release. Hosted mailcow evidence is **pending**.
Local Python regression: 228 tests, 215 passed, 13 opt-in skips, zero failures.
Local baseline initially hit an inherited Docker proxy environment guard;
the regression command unsets only those two environment variables for the
test subprocess, not the guard. The actual lab needs Docker and is not
available in this execution environment. Reconcile provisional Git
checkpoint with the canonical private journal later; LH CLI not available.
Session attribution: ChatGPT GPT-6.2, configured reasoning effort unavailable.

Next authorized action: verify hosted synthetic and mailcow checks for the
exact review commit, then review evidence before proposing any production
plan regeneration or promotion.

---

# Current status — consolidated acceptance candidate

Integration base is GitHub main at `46c620d678278e86f4e8968c015eb7451d9f4a48`, including PRs #16–#23 and their original implementation commits. Main's exact synthetic CI run 48886754851 succeeded. The prior hosted P13 rehearsal ran 196/196 at `fb01f8372268ec84d84266899b033f4844a2a751`. Historical synthetic mailcow runs covered guarded hash import (45/45) and rollback, cache behavior, hash rewrite and interruption (70/70). See [MAILCOW-LAB.md](MAILCOW-LAB.md).

The credential hardening branch addresses MIAB-001 through MIAB-008. It adds durable, binding-scoped write recovery, synthetic Docker identity checks, gate validation before idempotent success, rollback CAS protection for gate attributes, session revocation tracking, UTC timestamp comparison, owner-only receipt storage, and corrected lab coverage statements. This candidate combines the credential protections with the current main rehearsal, webmail redirect policy, protocol lifecycle, alias routing, send-as drift and SSH push/pull coverage. The independent offline alias and message export corrections and isolated OpenSSH tests are included.

Acceptance ran on executable revision `915d8fab94b82d7f6b09e5c637b376dbf5b24581`.

- Local Python 3.13.5 on Linux x86_64, `TMPDIR=/dev/shm python3 -m unittest discover -s tests -v`, exit 0. Main baseline passed 163 with 12 opt-in skips. The candidate passed 183 with 13 opt-in skips.
- [Hosted synthetic CI](https://github.com/doublednurseryama/miab-migration-toolkit/actions/runs/48887537636) passed on Python 3.10, 3.12, 3.13 and 3.14, including packaging smoke checks. The isolated Dovecot, Duplicity and OpenSSH job passed 13/13 with zero skips.
- [Hosted mailcow CI](https://github.com/doublednurseryama/miab-migration-toolkit/actions/runs/48887537595) passed 198/198 across P1–P13 with zero skips. The P13 initial copy was interrupted at 74 of 1,500 messages and resumed. The transport-down check preserved the target and synchronization succeeded after transport recovery. The report ZIP SHA-256 matched GitHub's `e292c16c5cb876a9c50b9aed06f9436c45ecd86de73641388628fa3198de7652`.
- Original credential hardening evidence remains tied to executable revision `8e19703`, with [70/70 hosted mailcow checks](https://github.com/doublednurseryama/miab-migration-toolkit/actions/runs/48877328970). The follow-up code is re-tested in the consolidated run above.

| Review finding | Consolidated acceptance check |
| --- | --- |
| MIAB-001 | Lost acknowledgement, code interruption and post-write drift retain durable recovery. P8 verifies resumed rollback and cache cleanup. |
| MIAB-002 | SQL and Dovecot operations bind to the local engine, resolved Compose configuration and running container IDs. The lab's dynamic project also supplies the SSH network identity. |
| MIAB-003 | Bytewise hash equality and planned protocol/webmail gates are checked before idempotent import success. |
| MIAB-004 | Rollback CAS protects observed protocol flags and the webmail flag, including concurrent changes. |
| MIAB-005 | A failed cache flush or session revocation retains pending obligations. The verified Dovecot no-session result is accepted distinctly from warnings and errors. |
| MIAB-006 | Gate timestamps normalize to UTC with offset, malformed-input and boundary coverage. |
| MIAB-007 | Owner-only directories and files, link checks and durable marker replacement protect private receipts and recovery. |
| MIAB-008 | Current coverage and historical evidence are reconciled in this status and the lab and credential documentation. |

### Branch inventory

- Already integrated in main: `ci/duplicity-lab`, `feat/assessment-hardening`, `feat/credential-research`, `feat/dry-run-plan`, `feat/e2e-hardening`, `feat/gates-runbook`, `feat/mailcow-access-semantics`, `feat/mailcow-aliases`, `feat/mailcow-capabilities`, `feat/mailcow-credential-lab`, `feat/mailcow-hash-import`, `feat/mailcow-rehearsal`, `feat/mailcow-rollback`, `feat/mailcow-sieve-eas-sogo`, `feat/mailcow-ssh-sync`, `feat/nextcloud-inventory`, `feat/run-diff`, `feat/sieve-plan`, `feat/storage-inventory`, `feat/sync-plan`, `feat/target-inventory-compat`, `feat/unified-cli` and `feat/verify-sync`. Main's recent protocol, transport, alias, access and rehearsal work was stacked across PRs #18–#23.
- Merged into the candidate: `feat/mailcow-credential-recovery-hardening` at `f930e6e`; independent `feat/alias-domain-equivalence` at `af20fa1` and `feat/message-export-coverage` at `12cb305`; and the credential-hardening descendants `feat/dovecot-ssh-lab` at `fd305a4`, `feat/mailcow-managesieve-lab` at `10bd9b9`, `feat/mailcow-eas-lab` at `170b009` and `feat/mailcow-sogo-sso-lab` at `6325c7b`. The local `review/mailcow-credential-checkpoint` at `8a31978` is an ancestor via the independent branches.
- Omitted duplicate branches: `feat/mailcow-lab-run` at `e9b81f1` is an older alternative CI setup, superseded by merged workflows. `feat/receipt-test-determinism` at `313441c` is superseded by the integrated filename-based test fixture. `feat/mailcow-alias-routing-lab` at `2d14038` is superseded by broader P10 alias routing and send-as coverage already on main. These refs and their history remain available.
- The local `main` is a historical checkout. The candidate was created from the verified remote main, `46c620d`.

### Owner priorities 1–6 (PRs #24–#26, integrated on a review branch)

The feature line `feat/provision-executor` → `feat/mailcow-reverse-sync` → `feat/mailcow-sieve-import` (head `e8b4163`) was built on `46c620d` in parallel with the consolidated candidate and is merged with main `e6230ac` on a separate review branch. It adds lab-only write commands guarded to lab host names, with synthetic lab evidence only:

- `provision-apply`: guarded provisioning executor (dry run by default; read-first, write and read-back per action; lock; receipts without secrets). P13 now runs only toolkit commands.
- Reverse one-way sync templates (push and pull) and an optional per-account rollback phase.
- `sieve-import`: opt-in per account; never overwrites; keeps the user's own active script.
- `inbound-smtp-test`: STARTTLS required by default; DATA never sent to relay probes; 4xx deferred; opt-in retry.
- `nextcloud-auth-plan`: dry-run plan only (paths `user_external_imap`, `oidc`, `unchanged`); not lab-verified.

Not built: Nextcloud data migration and a central identity provider rollout (separate project). Read-only `miabmig discover` on real servers only with explicit approval.

Development scope is synthetic. The next authorized action is independent review of the consolidated candidate and its hosted report. Main integration requires separate authorization. Production access and migrations remain outside scope. ActiveSync device synchronization, a strict mailcow-side webmail lock and production rehearsal remain open; reverse cutover sync has synthetic lab evidence only (see above).

Living Handoff governance was verified at `a841a9eb2cc6bce688d11ef9ec11fc16c8006978`. Continuity uses provisional Git and local records pending recovery and audit of the canonical journal. Session attribution is OpenAI Codex (GPT-6). Configured reasoning effort was unavailable.

## Historical implementation and evidence

## Implemented (synthetic evidence only)

- Assessment follow-up 7: mailcow credential path (source-read, mailcow 2026-11b @ 4721f2e). Every login is checked by mailcow's `verify_hash()`; `force_pw_update` blocks only the UI/API/SOGo, not IMAP/POP3/SMTP/Sieve/DAV/EAS, so policy now gates all six `*_access` flags until the change. `credential_gate.py` (`miabmig gate-status`) reads a saved mailbox capture and the private plan and reports pending / release-candidate / released / needs-review accounts, with non-executable re-enable proposals in a private file. Shared accounts can become mailcow shared mailboxes (`shared=1`, no login). `access_restore.py` (`miabmig access-restore`, lab hosts only, plan unless `--execute`) re-enables gated flags with explicit fields, exact read-back, stop on drift, lock and private receipt; `gate-status` treats any non-0/1 value as needs-review. Lab (CI run 48834406927, Ubuntu 24.04 php-cli, Dovecot 2.3): mailcow's own `verify_hash()` (fetched at the pinned commit) accepts MIAB-format `doveadm` SHA512-CRYPT hashes (default rounds and `rounds=10000`) and rejects a wrong password. This verifier run preceded the mailcow stack lab described above.

- Assessment follow-up 6: backup restore tooling and lab. `restore_stage.py` (`miabmig restore-stage`): guarded Duplicity test restore — plan only unless `--execute`; explicit restore point; allowlisted paths (`mailinabox.version` key test, `mail`, `mail/mailboxes`, `mail/sieve`, `mail/users.sqlite`); staging new/empty, 0700, refused in Git worktrees and under Docker/mailcow/vmail storage; key file without group/other access, ≥43 characters, passed only in Duplicity's environment with a private temporary GnuPG home; minimal environment (`--pass-env` for backend credentials); URL, key and paths never printed; partial staging removed on failure. `lab/duplicity_lab.py` + `tests/test_lab_duplicity.py` (opt-in `MIAB_LAB_DUPLICITY=1`): real encrypted MIAB-style backups → chain check, key test, wrong-key refusal, point-in-time restores, restored users.sqlite inventory, and (later exercised in hosted CI) restore → import → message-level match → one-way catch-up.

- Assessment follow-up 5: environment discovery. `discover.py` (`miabmig discover --role source|target`, read-only, run on the host as root or against a mounted copy with `--root`) reads fixed files and runs allowlisted version commands (no shell, timeout): OS id/version, Dovecot, `doveadm pw -l` schemes, Postfix, Duplicity, MIAB version tag (`git describe`) and migration id, presence of users.sqlite/Nextcloud DB, backup target *type* and `min_age_in_days`, `secret_key.txt` presence/mode/owner (never opened), local Duplicity chain from names; target: mailcow presence/tag, Docker/Compose. Never emits host names, addresses, STORAGE_ROOT, backup URLs or credentials; untrusted version text becomes `unrecognized`. `assess()` gives compat-style checks; `run --source-discovery/--target-discovery` adds `environment_report.json`; new gate **G0 environment known** (both roles present, no blocker/unknown/action_required/decision_required — e.g. Dovecot outside the lab-tested 2.3 series, or a key file readable by others).

- `inventory.py` — aggregate source inventory (schema v2). Adds quota classes (unlimited / megabytes / gigabytes / bare bytes / invalid), alias classes (address, catch-all, domain alias, multi-target domain alias, multi-destination, empty destination, permitted senders), auto_aliases counts, alias sources shadowing users, admin count, allowlisted MFA type counts, distinct domain counts and optional archived-mailbox count from a mailboxes directory. v1 keys retained.
- `target_inventory.py` — offline aggregate mailcow inventory from saved read-only API responses (version, domains, mailboxes, aliases, alias domains). Handles `{}` as empty, absent files, malformed JSON, malformed/duplicate records and missing fields.
- `plan.py` — offline dry-run provisioning plan (design: docs/PROVISIONING-PLAN.md): ordered, dependency-linked mailcow actions with proposed/exists_skip/conflict/needs_decision/needs_verification/blocked statuses; domain/account selection; snapshot fingerprints; private 0600 output refused inside Git worktrees; aggregate stdout. No apply step.
- `miabmig.py` — single entry point: forwards to each tool; `run` writes all applicable read-only reports into a new private run directory (0700, files 0600, refused inside Git worktrees) with manifest.json (input fingerprints, step results, output SHA-256, headline counts); `guide` asks for inputs interactively and confirms before running.
- Assessment follow-up 1: provisioning safety. `policy.py` per-account classes (human forced change with protocol gating; service/shared coordinated rotation), per-account scheme labels classified inside SQLite, credential choice (preserve verified hash / needs_verification / unique temporary), operator inputs for domain limits, equivalence checks against existing target mailboxes and aliases (quota, destinations, sender_allowed), `validate_plan()` readiness (cycles, dangling/forward dependencies, placeholders, snapshot completeness, unresolved statuses) used by gate G3.
- Assessment follow-up 2: snapshot consistency and manifests. `snapshot.py` checks (source quick_check/journal/WAL, target capture window, source/target skew) added to compat; `capture_target.py` (`miabmig capture`) read-only GET capture with API key from a 0600 file, HTTPS only, private 0700/0600 output with capture.json; run manifests verified for completeness (missing/extra files) and optionally HMAC-signed (`--manifest-key`) and verified by diff/gate.
- Assessment follow-up 3: native dsync over SSH and message-level integrity. `sync_plan --transport ssh-dsync` (default; staged-maildir fallback); source-side `contrib/dsync_forced_command.py` (exact `doveadm dsync-server -u <account>`, expiring owner-controlled allowlist, no shell); `message_verify.py` (`miabmig verify-messages`) compares per-message doveadm exports (mailbox/UID/GUID, virtual size, flags, hashed Message-ID); gate G7. Isolated real-Dovecot lab harness (`lab/dovecot_lab.py`, `tests/test_lab_dovecot.py`, CI job `lab-dovecot`). Lab findings changed the backup rule: backup only into never-materialized storage (fails on any existing INBOX).
- Assessment follow-up 4: backup-only and hybrid migration. docs/BACKUP-MIGRATION.md (MIAB backups stop Postfix/Dovecot, so restore points are consistent; symmetric key in backup/secret_key.txt; restore into staging outside target volumes; 4xx deferral, never 5xx, during the final delta; DNS-cache late mail). `duplicity_chain.py` (`miabmig backup-chain`) checks chains from file names only. Sync-plan profiles `backup-restore` and `hybrid`; lab test proves restore preseed followed by SSH catch-up (new mail, flag change, expunge) matches message-for-message.
- `gates.py` (`miabmig gate`) + docs/RUNBOOK.md — advisory go/no-go gates G1–G6 over an integrity-checked run directory, an owner decisions file and verify_sync details; overall `no_go` or `go_pending_human_approval`, never migration_ready. Generic phased runbook template (no deployment details).
- Credentials research (docs/CREDENTIALS.md): mailcow API cannot import hashes (verified in mailcow source); documented verify-only support for SHA512-CRYPT (SOGo compatible) implies a direct DB write path that is unsupported by mailcow and is implemented only for the toolkit's disposable lab. compat.py password check adds documentation-based scheme classes (not lab evidence).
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

- 116 tests. 105 unit tests pass on Python 3.10, 3.11, 3.12, 3.13 and 3.14 (synthetic; session 4 first re-ran the session 3 suite independently: 94/94 with 6 lab tests skipped). 6 Dovecot lab tests pass against a real, isolated Dovecot 2.3.21; 5 Duplicity lab tests (4 pass locally with Duplicity 3.2.2 without root; the restore → Dovecot import test needs root + Dovecot and has not run yet). Lab command: `sudo MIAB_LAB_DOVECOT=1 MIAB_LAB_DUPLICITY=1 python3 -m unittest discover -s tests -p 'test_lab_*.py' -v`.
- GitHub Actions: unit tests on 3.10/3.12/3.13/3.14, a packaging smoke test, and the lab job on Ubuntu 24.04 (Dovecot 2.3 and Duplicity), which fails if any lab test is skipped; it passed 12/12 including restore → Dovecot import → message-level match → catch-up (run 48842826743). The mailcow lab workflow passed 37/37 (run 48846462031).
- No live MIAB, mailcow or Nextcloud evidence. No production access and no real data.

- Guarded hash import (`hash_import.py`, `miabmig hash-import`, lab only; docs/CREDENTIALS.md): plan-selected, strict pattern, all-or-nothing preflight, compare-and-swap write with read-back, auth-cache flush, no secrets on command lines or in receipts. The mailcow lab's P3 now uses it.
- Planner: every `create_domain` carries `restart_sogo: 1` (required for DAV/EAS; README).
- Rollback and interruption recovery (`hash-import --rollback`; docs/CREDENTIALS.md): source hash and planned gate restored in one compare-and-swap, read-back, cache flush and session kick; interrupted runs flush and record, killed runs leave durable intent for guarded reconciliation and required cleanup. `gate-status` now requires `--changed-after` (mailcow sets `passwd_update` at creation). Lab P8 covers hash conversion, the pre-hashed API method, measured cache masking, rollback and interruption.

Provenance: AI-assisted implementation under human direction. Sessions 2026-12-10 (second and third): Claude Opus 5.5 (claude-opus-5-5); reasoning effort not exposed in the environment.
