# Nextcloud module — inventory and identity

Status: read-only inventory of a Nextcloud SQLite snapshot (`nextcloud_inventory.py`, `miabmig nextcloud`, `miabmig run --nextcloud-db`). There is no migration step.

## Why it matters for the mail move

Mail-in-a-Box installs Nextcloud with SQLite (`owncloud/owncloud.db`) and the `user_external` IMAP backend pointed at the local mail server, so Nextcloud user IDs are mail logins and every login is checked against MIAB's Dovecot. Moving mail without a plan for this breaks Nextcloud logins. Changing the authentication backend (to mailcow IMAP or an OIDC identity provider) does not keep user IDs automatically.

## What is measured (counts and allowlisted labels only)

- Local versus `user_external` users, backend classes (`loopback_imap`, `other`), admins.
- Versions and enabled state of the apps that matter for migration (user_external, calendar, contacts, sharing, two-factor, OIDC, encryption …).
- Calendars, calendar objects and subscriptions, address books, cards, DAV principals.
- Shares by type (user, group, link, email, federated …), app passwords (permanent tokens), two-factor providers in use, and home storage bytes.
- With `--miab-db`, an in-memory identity map: Nextcloud users with a matching mail account, users that exist only in Nextcloud, mail-only accounts, and DAV principals without a mail account.

Password, token, share-token, calendar and card data columns are never selected.

## Checks

`nextcloud_mail_dependent_login` (decision_required when user_external has users), `nextcloud_app_passwords`, `nextcloud_twofactor`, `nextcloud_public_shares` and `nextcloud_identity_mapping`.

## Open design questions (owner decisions)

1. The authentication path after mail moves: repoint user_external to mailcow IMAP (keeps user IDs), or move to an OIDC identity provider (needs a mapping from user IDs to identities, and a test that files, shares and DAV stay attached).
2. Whether Nextcloud stays on SQLite or moves to MariaDB/PostgreSQL during its own migration (`occ db:convert-type`), tested on a copy.
3. Host name and URL continuity for public shares and DAV clients.

## Schema basis

nextcloud/server core and dav migrations (users, group_user, appconfig, share, storages, filecache, authtoken, twofactor_providers, calendars, calendarobjects, calendarsubscriptions, addressbooks, cards); nextcloud/user_external `users_external(backend, uid, displayname)`, where the backend identifier is the IMAP host; mail-in-a-box `setup/nextcloud.sh`. Verify against the installed versions.

## Authentication-path plan (`miabmig nextcloud-auth-plan`, dry run)

The operator selects the path with `--path`. There is no default; this is gate G5.
- **`user_external_imap`**: repoint user_external to mailcow IMAP.
- **`oidc`**: a central identity provider through user_oidc, keeping the existing user IDs.
- **`unchanged`**: keep the old mail server for Nextcloud logins.

The command reads the Nextcloud and MIAB snapshots and the private provisioning plan, then reports for each login:
- a mailbox planned or present, or a blocker: no mail account, not in the plan, or a shared no-login mailbox;
- whether the password changes, which also invalidates the app passwords clients stored;
- whether the account is gated while staged. Nextcloud logins through mailcow IMAP fail until `access-restore`, so repoint only after release.

The output also includes ordered step templates:
- for `user_external_imap`: maintenance mode; `user_backends`; an update of `users_external.backend`, because user_external looks users up by (uid, backend) and the backend is the IMAP host string;
- for `oidc`: `--mapping-uid` with `--unique-uid=0`, and linking to existing users.

The templates are documentation-based and not lab-verified: the lab has no Nextcloud. Details go to a private 0600 `--out` file; stdout has counts only.
