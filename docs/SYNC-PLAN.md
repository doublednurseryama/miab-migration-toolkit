# Mailbox sync plan — design

Status: design plus an offline plan generator (`sync_plan.py`). Nothing in this repository runs dsync, imapsync or any network operation.

## Constraints

- The toolkit never collects plaintext passwords, so per-user IMAP logins to the source (imapsync, and mailcow sync jobs, which run imapsync) are not usable without a separate credential decision.
- `doveadm backup` makes the destination match the source and deletes destination-only mail and folders. `doveadm sync -1` is the documented choice when the destination may already hold new mail. Both can be rerun for incremental updates.
- UIDs, UIDVALIDITY, flags and subscriptions must be preserved and verified on test accounts. Lost UIDs make clients download everything again.

## Lab evidence (isolated Dovecot 2.3.21, `tests/test_lab_dovecot.py`, synthetic accounts)

- `doveadm sync -1 -R -u <target> <remote command>` through the forced-command wrapper copies all messages with the same UIDs, GUIDs, virtual sizes, flags and Message-IDs. It keeps mail that exists only on the destination.
- `doveadm backup -R` mirrors the source **only into a destination whose mail storage has never been created**. It fails ("INBOX can't be deleted") when the destination INBOX already exists, even empty and auto-created, and after independent destination writes, where it can leave partial state. So backup is allowed only for planned, never-used mailboxes on an isolated target, and never after any one-way sync.
- The forced-command wrapper refuses an account that is not on its allowlist; no mail is copied.
- Dovecot verifies a preserved `{SHA512-CRYPT}` hash in a passwd-file passdb (right password accepted, wrong refused). This says nothing yet about mailcow's MySQL passdb, SOGo or `force_pw_update`.

## Lab evidence against mailcow (run 48866190809, 90/90; docs/MAILCOW-LAB.md P9)

A synthetic MIAB-style source Dovecot 2.3 and mailcow 2026-11b, over real SSH (dedicated sshd, keys only, `forced-commands-only`, `restrict,from=` per key, strict host keys):

- **Push** (`ssh-dsync-push`): `doveadm backup` from the source into a never-used mailcow mailbox matches message by message (UIDs, GUIDs, sizes, flags, Message-IDs). An incremental `doveadm sync -1` leaves the source unchanged and keeps mail that only exists on mailcow.
- **Pull** (`ssh-dsync`): works and matches, but only after an SSH client is added to `dovecot-mailcow`. **The stock mailcow Dovecot image (Alpine) has no SSH client**, so pull needs an image change on the mailcow host; push needs none.
- **Refusals:** an account not on the allowlist (nothing copied), an arbitrary or missing command, a key used from the wrong address, an unknown host key and an expired allowlist are all refused.
- **Dovecot 2.3 appends `dsync-server`** to the remote command over SSH (`doveadm dsync-server -u <account> dsync-server`); the forced command accepts exactly that one trailing token.
- **UIDs after the target receives mail:** a new source message in a folder where mailcow has already stored mail of its own gets a **new UID on the target** (the source UID is taken). It is still copied intact, matched by GUID and reported as `uid_changed`. New source mail in folders without target mail keeps its UID. So the claim "UIDs preserved" holds only while mailcow has not received mail in that folder. Plan the cutover accordingly: finish the last sync while the source still receives all mail where possible. Expect `uid_changed` only for messages that arrived on both sides around the MX switch; clients re-download only those.

## Native dsync over SSH

**Push (`ssh-dsync-push`, the default; owner decision 2026-12-11; no change to mailcow):** the source runs `doveadm backup -u {ACCOUNT}` / `doveadm sync -1 -u {ACCOUNT} ssh … {TARGET_SSH_USER}@{TARGET_HOST} doveadm dsync-server -u {ACCOUNT}`, and the mailcow host's key entry forces `dsync_forced_command.py --allowlist … --mailcow-dir /opt/mailcow-dockerized`. That wrapper runs only `docker compose exec -T dovecot-mailcow doveadm dsync-server -u <allowlisted account>`. Pull, staged-maildir, backup-restore and the hybrids remain selectable with `--transport`.

**Pull (`ssh-dsync`, selectable) requires an SSH client in `dovecot-mailcow`, which the stock image lacks.** The target Dovecot pulls with `doveadm sync -1 -R -u {ACCOUNT} ssh … {SOURCE_SSH_USER}@{SOURCE_HOST} doveadm dsync-server -u {ACCOUNT}`. On mailcow, run it inside the Dovecot container (`docker compose exec -T dovecot-mailcow …`) with the key and `known_hosts` mounted read-only. SSH runs with `BatchMode`, `IdentitiesOnly` and strict host-key checking.

The SSH follow-up adds a disposable hosted test with a separate loopback-only daemon, ephemeral keys and a forced command. It exercises a successful transfer, denial for a non-allowlisted account and unrelated command, and rejection of a mismatched host key. The fixture requires `MIAB_LAB_SSH=1` in addition to the Dovecot lab opt-in. Hosted validation is tracked on the SSH lab branch.

The first hosted transport test observed Dovecot 2.3 appending one literal `dsync-server` token to the end of the SSH request. The wrapper recognizes that exact protocol form and still executes a fixed argument vector after checking the allowlist.

On the source (only after approval), a dedicated key is restricted in `authorized_keys`:

```
restrict,from="<target address>",command="/usr/local/sbin/dsync-forced-command --allowlist /etc/dsync-migration/allowlist.json" ssh-ed25519 <key> migration-<date>
```

`contrib/dsync_forced_command.py` accepts only `doveadm dsync-server -u <account>` for accounts on an allowlist that is owner-controlled and not group/world-writable, with an expiry time (`{"expires": "<ISO time with zone>", "accounts": [...]}`), and execs doveadm without a shell. Remove the key and the allowlist after the migration. The staged-Maildir copy (`--transport staged-maildir`) remains the fallback.

## Message-level verification

On each side, export per account with that side's Dovecot: `doveadm -f tab fetch -u {ACCOUNT} "mailbox uid guid size.virtual flags hdr.message-id" all`. Then compare with `miabmig verify-messages --source-dir … --target-dir …`. Messages are matched by mailbox and UID, then by GUID. Virtual size (the plaintext size, so mailcow's encryption doesn't affect it), flags and hashed Message-IDs are compared. Gate G7 requires the verdict `consistent_messages`.

## Phases (per account)

| Phase | Method | Guard |
|---|---|---|
| initial | `doveadm backup` **only** for a planned mailbox whose storage has never been created, on an isolated target; otherwise `doveadm sync -1` | Destination storage must not exist; no deliveries or logins until the copy completes; consistent source snapshot |
| incremental (repeatable) | `doveadm sync -1` | Fresh source snapshot; compare counts after each run |
| final | `doveadm sync -1` | After the MX cutover, once the source has stopped receiving mail; verify on test logins |

An existing target mailbox (even empty) never gets `backup`; an unknown target message count adds a warning.

## Account status

- `ready_for_review`: the target mailbox exists or is `proposed` in the provisioning plan, and the source Maildir exists and fits the quota.
- `needs_decision`: no source Maildir, or the source is larger than the planned or existing quota.
- `blocked`: the provisioning plan cannot create the target mailbox yet.

Warnings: `near_quota` (over 90 %), `in_flight_deliveries_in_snapshot`, `no_dovecot_uidlist_uids_may_change`, `target_message_count_unknown`, `quota_unknown`. Archived MIAB Maildirs (no users row) are listed separately and never planned.

## Transport options (operator decision; none implemented)

1. **Staged Maildir copy (templates assume this):** copy a consistent read-only snapshot of each source Maildir to a staging path that the target Dovecot can read (`STAGING_ROOT`), then run dsync with `-R` from that `maildir:` location. Needs no source credentials and no network listener on the source. Needs disk space, careful ownership and permissions on the staging copy, and cleanup afterwards.
2. **dsync over doveadm TCP:** source and target Dovecot share a `doveadm_password` and the source exposes a doveadm listener. This is a production server change on MIAB and needs approval, a firewall scope and TLS.
3. **imapc with a master user:** the target pulls over IMAPS using a Dovecot master user configured on the source. This is also a production change and a credential to protect.
4. **imapsync / mailcow sync jobs:** needs each user's password or OAuth2 and copies over IMAP. Last resort.

## Target storage note

mailcow keeps mail at `/var/vmail/<domain>/<user>` (Maildir, Dovecot `mail_home`/`mail_location`) and enables Dovecot `mail_crypt` global encryption. Never copy Maildir files directly into the target volume: write only through the target Dovecot (dsync), and never compare byte sizes between source and target.

## Sieve filters

MIAB keeps each user's active script as `mail/sieve/<domain>/<user>.sieve`, a symlink into that user's script directory, outside the Maildir. A staged-Maildir dsync therefore does not carry Sieve scripts. With `--sieve-root`, the sync plan adds a per-account proposal: import the personal scripts with `doveadm sieve put -a` inside the target Dovecot after the mailbox exists, and activate only the script that was active on the source. Do not use mailcow's `add/filter` API for this: it creates administrator pre- or post-filters that run around the user's own filters, so the rule would change owner and editing rights. Warnings flag broken active links, unrecognized `require` extensions and scripts that `redirect` mail elsewhere. These need review, because forwarding rules and outbound policy may differ on the target.

## Command templates

Templates use placeholders only (`{ACCOUNT}`, `{DOMAIN}`, `{LOCAL_PART}`, `{STAGING_ROOT}`) and are marked `unverified`. Any future apply step must quote substituted values, check the installed Dovecot version and its option semantics, and run inside the target's Dovecot environment.

## Verification after each phase

Compare per-folder message counts, UIDVALIDITY/UIDs (sampled), flags and keywords, subscriptions and quota usage. Do test IMAP/SMTP/SOGo logins on disposable synthetic accounts first.

## References

- https://doc.dovecot.org/latest/core/admin/migration.html
- https://docs.mailcow.email/post_installation/firststeps-sync_jobs_migration/
- mail-in-a-box `setup/mail-dovecot.sh` (Maildir++ layout, Sieve paths)

## Cutover rollback (reverse one-way sync)

Every account in the sync plan has an optional `rollback` phase (`dsync_reverse_one_way`).

**Commands**
- Push transport: on the source, `doveadm sync -1 -R -u <account> ssh … doveadm dsync-server -u <account>` through the same mailcow-host forced command.
- Pull transport: inside dovecot-mailcow, `doveadm sync -1 -u <account> ssh … <source>`.

Profiles without a live SSH path (`staged-maildir`, `backup-restore`) have no rollback phase.

**Guards**
- Run only after an owner-approved rollback decision.
- Point MX and clients back to the source first.
- The sync is one-way, so mailcow is not modified; source-only changes made since cutover are kept.

**Lab evidence (P13)**
- A message delivered to mailcow after cutover and a flag set there came back to the source.
- mailcow was unchanged.
- Source and mailcow then agreed on all 9 messages (0 missing, size, flag or Message-ID mismatches).

### Previously approved finite quota conversions

When a source mailbox was unlimited but has already been provisioned with
an owner-approved finite quota, pass the existing
`unlimited_to_finite_mib` approvals to the offline sync planner. For an
existing target mailbox, the planner requires the source snapshot to
still report unlimited, the selected account to match, and the current
target quota to equal the explicitly approved MiB value exactly. It records
the confirmed conversions in the private plan and preserves the original
source DB fingerprint. The initial phase remains one-way sync, never
backup. Mismatches refuse planning; missing source Maildirs remain an
explicit decision. The provisioning and recovery guards are unchanged.
