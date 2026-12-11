# Dry-run provisioning plan — design

Status: design plus an offline plan generator (`plan.py`). There is **no apply step**. Nothing in this repository writes to a mail server.

## Purpose

Turn a source snapshot (MIAB `users.sqlite`) and a target snapshot (saved mailcow read-only API responses) into an ordered, reviewable list of the mailcow API calls an operator *would* make, with every conflict or unknown surfaced before anything is executed.

## Inputs and outputs

- Inputs: the same snapshots as `compat.py`. Each plan records SHA-256 fingerprints of every input so that a later apply step can refuse a stale plan.
- Full plan: identity-bearing JSON written only with `--out` to a **new** file (mode 0600, `O_EXCL`). The tool refuses paths inside a Git worktree.
- Standard output: aggregate summary only (selection sizes, plan blockers, action counts by operation and status).

## Selection

`--domain` and `--account` are repeatable; none means everything. An account selection brings in its domain. A domain selection also brings in catch-alls for that domain and alias domains that point to it.

## Ordering and dependencies

1. `create_domain` → `add/domain` (maxquota/defquota/quota in MiB, non-zero; limits are operator input, never guessed).
2. `create_alias_domain` → `add/alias-domain` (needs the target domain).
3. `create_mailbox` → `add/mailbox` (needs its domain).
4. `create_alias` → `add/alias` (needs its domain and any planned destination mailboxes).
5. `edit_mailbox_sender_acl` → follow-up edit of a permitted sender's mailbox (needs the alias and the mailbox).

Every action lists the ids it `requires`; dependencies always come before their dependents.

## Action statuses

| Status | Meaning |
|---|---|
| `proposed` | Could be applied after review. |
| `exists_skip` | Equivalent object already on target; do nothing. |
| `conflict` | Target has a different object with the same name. Never overwritten. |
| `needs_decision` | Source data has no safe automatic mapping (invalid or bare-byte quota, quota over the target limit, empty or multi-target aliases, alias equal to a mailbox, unknown permitted sender). |
| `needs_verification` | Mapping is plausible but unverified on a real target (MIAB permitted senders → mailcow sender ACL). |
| `blocked` | Depends on something that is not `proposed`, `exists_skip` or `needs_verification`. Propagated transitively. |

Plan-level blockers come from the compatibility checks (for example, destination-only mailboxes, because dsync backup can delete them) and from target snapshot files that are absent or malformed.

## Mappings and assumptions (to verify in an isolated lab)

- Quota: MIAB `0` = unlimited → mailcow `0` (needs the `unlimited_quota` ACL; a target domain with a mailbox limit makes this `needs_decision`). `M`/`G` → MiB. Bare digits are bytes in Dovecot → rounded up to 1 MiB and flagged.
- Domain alias `@a → @b` → mailcow alias domain `a → b` (same local part). Multi-target domain aliases have no equivalent.
- Catch-all `@domain → x` → mailcow alias `@domain` with `goto x`.
- Permitted senders: empty → `sender_allowed=1` (destinations may send as the alias, the MIAB default); a list → `sender_allowed=0` plus sender-ACL edits for listed mailboxes.
- Credentials: the mailcow API accepts plaintext passwords only. A planned mailbox would be created with an unusable random secret that is generated at apply time and never stored. Hash import stays a separate step, not yet designed or verified. As a proposal, staged mailboxes use `active=2` (login disabled, mail accepted).
- MFA, app passwords, Sieve filters, admin privileges and archived mailboxes are not planned. They are reported by `compat.py`.

## Before any apply step exists

1. Lab-verify each mapping above against the installed mailcow version.
2. Define idempotent apply semantics: re-read the target, compare fingerprints, apply only `proposed` actions, and stop on the first unexpected response.
3. Design and test rollback for every operation type.
4. Get the owner's explicit approval for write operations.
