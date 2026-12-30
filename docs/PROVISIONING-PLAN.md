# Dry-run provisioning plan — design

Status: design plus an offline plan generator (`plan.py`). There is **no apply step**. Nothing in this repository writes to a mail server.

> **Required: create every mailcow domain with `restart_sogo=1`.** SOGo learns which domains exist only when its container starts, and `add/domain` restarts it only when `restart_sogo=1` is sent (the default is 0). Without the restart, CalDAV/CardDAV and ActiveSync answer **403 even for correct passwords** while IMAP, POP3 and SMTP work. If a domain was created without it, restart SOGo (`docker compose restart sogo-mailcow`) before testing DAV or EAS. The provisioning plan sets `restart_sogo: 1` on every `create_domain`. Evidence: [docs/MAILCOW-LAB.md](MAILCOW-LAB.md).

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
4. `create_alias` → `add/alias` (needs its domain, any planned destination mailboxes and destination aliases, in dependency order). Alias cycles or omitted alias dependencies require a decision.
5. `edit_mailbox_sender_acl` → follow-up edit of a permitted sender's mailbox (needs the alias and the mailbox).
   **Apply as read, union, write.** mailcow's `edit/mailbox` `sender_acl` replaces the mailbox's whole explicit list (source-read @ 4721f2e), so writing only the new alias would delete existing send-as permissions. Lab P10 verifies the union (an unrelated entry is kept; applying twice adds the alias once). mailcow also silently drops entries that are not an existing alias, mailbox or mailcow domain.
   **Send-as inventory and drift review.** `get/mailbox/all` carries each mailbox's explicit `sender_acl` (mailcow @ 4721f2e), and `target_inventory` reads it (`sender_acl_entries` in the summary; `None` when the field is absent). The planner:
   - checks each MIAB permitted sender for aliases that already exist too, not only new ones (closing the gap seen in run 48868849235);
   - skips a permission already granted, including through `*` or the alias's `@domain`;
   - proposes a union add when it is missing;
   - marks it `needs_verification` when the target list is unknown.
   Every target-only permission is reported in the private plan's `sender_acl_review` with `decision: preserve`, and the summary gives counts only. **Existing target permissions are never removed** unless the private operator inputs list the pair under `sender_acl_remove`. That explicit approval produces a `remove_mailbox_sender_acl` action (read, remove, write). An approved pair that is not present is reported as `approved_removal_not_present`. A permission the source still needs is never removed.

**Alias mapping, lab-verified (P10, run 48870724968, 110/110):** MIAB `permitted_senders` empty → `sender_allowed=1` (the destinations may send as the alias). Set → `sender_allowed=0` plus a sender ACL for each listed mailbox; the alias's own destination is then refused as sender, matching MIAB. Multi-destination aliases, catch-alls and domain aliases (`@a` → `@b` becomes an alias domain, delivering `x@a` to `x@b`) deliver as on MIAB. Observed but not asserted: a mailbox may send as `local@<alias domain>` on mailcow.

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

- Quota: MIAB `0` = unlimited → mailcow `0` (needs the `unlimited_quota` ACL; a target domain with a mailbox limit makes this `needs_decision` unless explicitly approved below). `M`/`G` → MiB. Bare digits are bytes in Dovecot → rounded up to 1 MiB and flagged.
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

## Readiness, operator inputs and account policy (assessment follow-up)

- **Readiness.** Every plan carries `readiness` from `validate_plan()`: unique ids, no dangling or forward dependencies, no dependency cycles (Kahn's algorithm), no unresolved `OPERATOR_INPUT` placeholders, complete snapshot fingerprints, no plan blockers, and every action either `proposed` or `exists_skip`. Gate G3 requires `readiness.ready`.
- **Operator inputs** (`--inputs`, private JSON): positive integer `maxquota_mib`, `defquota_mib`, `quota_mib`, `mailboxes` and `aliases` per new domain, with `defquota_mib <= maxquota_mib <= quota_mib`. A new domain without inputs is `needs_decision`; mailbox quotas are checked against the supplied `maxquota_mib`.
- **Equivalence with existing target objects.** An existing mailbox with a different quota is `needs_decision`. An existing alias with a different destination set or `sender_allowed` value is a `conflict`; when the snapshot lacks `sender_allowed`, it is `needs_verification`.
- **Account policy** (`--policy`, private JSON; `policy.py`). Classes `human` (default), `service` and `shared`, selected per account or by pattern:

```json
{"accounts": {"<address>": "service", "<address>": {"class": "shared", "rotation_plan_ref": "<private ref>"}},
 "patterns": [{"match": "noreply@*", "class": "service"}],
 "classes": {"human": {"force_pw_update": true, "gate_protocols_until_changed": true}}}
```

  - Human accounts get `force_pw_update=1`. mailcow enforces it only in its UI/API/SOGo (source-read @ 4721f2e), so IMAP, POP3, SMTP, Sieve, DAV and EAS access start disabled (`protocol_gate`) until the change is confirmed; `miabmig gate-status` reports release candidates. This gating needs a mailcow lab test.
  - Credential choice: keep the source hash when its scheme is lab-verified (`proposed`); when the scheme is only documented as verifiable, keep it but mark `needs_verification`; otherwise use a unique temporary credential generated at apply time and delivered out of band.
  - Service and shared accounts get no interactive change and need a coordinated rotation plan reference; without one they are `needs_decision`. A shared account with `"mailcow_shared": true` becomes a mailcow shared mailbox (`shared=1`, no login); it needs a private `members_ref` (otherwise `needs_decision`).
  - Scheme labels are classified inside SQLite per account. Hash values never enter Python or a plan.

## Guarded executor (`miabmig provision-apply`, lab only)

`provision_apply.py` applies a reviewed plan through the mailcow API.

**Before any write it refuses** a plan that is not 0600, structural plan problems, unresolved operator inputs, plan blockers not accepted by name (`--accept-blocker`), a source database that changed since planning (fingerprint), a non-lab host, and preserved hashes that fail the strict scheme pattern.

**Which actions run:** only `proposed` actions, plus `needs_verification` actions with `--accept-needs-verification`. Every other status is skipped, and so is any action whose requirements did not end applied.

**For each action:**
- Read the target first. A matching object is `already_applied`, so re-runs are idempotent. A differing one is `conflict_on_target`, and the run stops.
- Otherwise write, then read back the planned values (`applied_verified`). Anything else stops the run.

**Credentials:**
- Preserved hashes are sent pre-hashed (lab P8).
- Temporary credentials go only to 0600 files under `--temp-credential-dir` for out-of-band delivery.
- Rotation accounts get an unusable random password that is never stored.
- Shared no-login mailboxes get none.

**Send-as permissions:** written as read, union, write; approved removals as read, remove, write.

**Run safety:** an exclusive lock; private receipts without secrets. The default is a dry run, and `--execute` writes. Lab-verified in P13 (rehearsal).

## Explicit owner approvals for quota and address routes (review candidate)

The existing conservative defaults remain. Extend the **private** operator inputs JSON
with the following optional keys. For example (all names synthetic):

```json
{
  "domains": {
    "example.invalid": {
      "maxquota_mib": 512, "defquota_mib": 256, "quota_mib": 2048,
      "mailboxes": 10, "aliases": 20
    }
  },
  "allow_unlimited_quota": ["example.invalid"],
  "alias_routes": [
    {
      "source_kind": "configured",
      "source": "team@example.invalid",
      "expected_destinations": ["typo@other.invalid"],
      "destinations": ["user@example.invalid"]
    },
    {
      "source_kind": "automatic",
      "source": "postmaster@example.invalid",
      "expected_destinations": ["team@example.invalid"],
      "destinations": ["team@example.invalid"]
    }
  ]
}
```

- mailcow's pinned source (4721f2e, `data/web/inc/functions.mailbox.inc.php`,
  add/mailbox) explicitly rejects quota 0 without the unlimited-quota ACL,
  compares the requested numeric quota against the positive domain mailbox
  maximum and the sum of allocated mailbox quotas against the domain quota.
  An approved domain allows a source zero quota through that *planner* check.
  Positive finite quotas still must fit. The domain allocation limit is not
  a physical disk usage cap for unlimited users. ACL checks and target readback
  are not bypassed by an approval.
- Each alias approval binds to exactly one configured or automatic row in the
  source snapshot, including its expected destination set. Stale, duplicate,
  overlapping or unbound approvals fail closed. Configured corrections are
  applied in memory only, preserving the original permitted-senders setting.
  Automatic aliases are not imported wholesale: approve individual ordinary
  addresses; newly imported automatic routes with no explicit permitted
  senders are delivery-only (`sender_allowed=0`). Unicode domain alias
  handling is unchanged. Route dependencies are ordered and cycles blocked;
  when selecting a subset, include all required alias destinations.
- The private plan records these decisions; summaries remain aggregate-only.
  Keep input files, plans, and snapshots out of public repositories.
- To preserve lab-verified human hashes without mandatory rotation, use a
  private policy with `classes.human.force_pw_update: false`. The mailbox
  remains staged with `active=2` and webmail locked by default. The cutover
  and explicit `gate-status --release-webmail-only` flow are separate from
  provisioning. Unsupported schemes do not become silently resettable.
- This candidate adds offline and mock-API tests and an isolated mailcow
  rehearsal probe. Until that rehearsal passes at this revision, actual
  quota/forwarding/login acceptance remains unverified. Production apply is
  not authorized by these changes.
