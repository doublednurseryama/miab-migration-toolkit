# MIAB Migration Toolkit

**Status: Experimental development — read-only inventory prototype; not ready for production migration.**

Start with [current status](docs/STATUS.md) and [agent onboarding](AGENTS.md).

```sh
python3 -m unittest discover -s tests -v
python3 inventory.py --db /path/to/users.sqlite
```

Use only an authorized, consistent administrator-prepared database snapshot. The report contains aggregate counts, not account identifiers or credential values. No target writes or network calls are implemented.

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
