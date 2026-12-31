# Rehearsal and cutover runbook (generic template)

This is a template. Copy it to private operations notes and fill it in there; never commit host names, addresses, accounts or dates to a public repository. The toolkit is read-only: every step that changes a server is a manual, separately approved operator action.

## Gates

`miabmig gate RUN_DIR [--decisions FILE] [--verify-details FILE]` evaluates these gates. The result is advisory: a pass means `go_pending_human_approval`, never an automatic go.

| Gate | Passes when |
|---|---|
| G0 environment known | The run includes source and target discovery (`miabmig discover`, read-only), and no environment check is `blocker`, `unknown`, `action_required` or `decision_required` (Dovecot outside the lab-tested 2.3 series, backup key file missing or readable by others, …) |
| G1 inventory complete | Every run step succeeded and every target snapshot endpoint parsed |
| G2 no compatibility blockers | No `blocker` and no `unknown` checks (password import stays `unknown` until lab-verified) |
| G3 provisioning plan clean | No `conflict`, `needs_decision` or `blocked` actions and no plan blockers |
| G4 sync plan ready | Every selected account is `ready_for_review` |
| G5 owner decisions recorded | The decisions file has `choice`, `approved_by` and `date` for each required decision |
| G6 post-sync metadata consistent | `verify_sync.py` verdict is `consistent_metadata` |
| G7 message level consistent | Schema 2 exact scoped capture comparison, all selected messages matched and no discrepancies (see [MESSAGE-VERIFICATION.md](MESSAGE-VERIFICATION.md)) |

Decisions file (private; placeholders only shown):

```json
{
  "sync_transport":          {"choice": "<option>", "approved_by": "<name>", "date": "<YYYY-MM-DD>"},
  "credential_strategy":     {"choice": "<option>", "approved_by": "<name>", "date": "<YYYY-MM-DD>"},
  "nextcloud_auth_path":     {"choice": "<option or not applicable>", "approved_by": "<name>", "date": "<YYYY-MM-DD>"},
  "rollback_plan":           {"choice": "<reference>", "approved_by": "<name>", "date": "<YYYY-MM-DD>"},
  "backup_restore_verified": {"choice": "<evidence reference>", "approved_by": "<name>", "date": "<YYYY-MM-DD>"}
}
```

## Phases

> **Required: create every mailcow domain with `restart_sogo=1`.** SOGo learns which domains exist only when its container starts, and `add/domain` restarts it only when `restart_sogo=1` is sent (the default is 0). Without the restart, CalDAV/CardDAV and ActiveSync answer **403 even for correct passwords** while IMAP, POP3 and SMTP work. If a domain was created without it, restart SOGo (`docker compose restart sogo-mailcow`) before testing DAV or EAS. The provisioning plan sets `restart_sogo: 1` on every `create_domain`. Evidence: [docs/MAILCOW-LAB.md](MAILCOW-LAB.md).


0. **Preconditions.** Written approval for the rehearsal scope. A restore of current backups has been tested. The isolated lab target matches the planned production version. Synthetic test accounts exist.
1. **Discover.** On each host, as root: `miabmig discover --role source` (MIAB) and `--role target` (mailcow), saved privately. They read fixed files and run allowlisted version commands only; the output has no host names, addresses, backup URLs or key material.
1. **Snapshot.** Take consistent, read-only copies of `users.sqlite`, `mail/mailboxes`, `mail/sieve` and, if used, the Nextcloud database; save mailcow GET responses with a read-only API key. Keep everything in a private, access-restricted location.
2. **Run.** `miabmig run ... --run-root <private>` (add `--mailboxes-root`, `--sieve-root`, `--nextcloud-db`, `--source-discovery` and `--target-discovery` as available). Review `compat_report.json`, `provisioning_plan.json` and `sync_plan.json`.
3. **Decide.** Resolve every `blocker`, `decision_required`, `needs_decision` and `conflict`. Record the decisions (G5). Run again and use `miabmig diff` to confirm the expected changes only.
4. **Lab rehearsal.** After every gate, release, hash write or credential rollback, flush the Dovecot auth cache (`doveadm auth cache flush` in mailcow's Dovecot container); cached logins otherwise outlive the change for up to 300 s. Provision in the lab by hand or with a separately reviewed tool. Test credentials (docs/CREDENTIALS.md), the initial sync and incremental syncs (docs/SYNC-PLAN.md), and `verify_sync.py` (G6). Test IMAP, SMTP, SOGo, DAV and Sieve with test logins. Rehearse rollback.
5. **Production staging** (separate approval). Provision target objects. Run the initial sync while MIAB keeps serving mail. Repeat incremental syncs and verification until the deltas are small and stable.
6. **Pre-cutover.** Lower the DNS TTLs well ahead. Freeze account changes on the source. Take a final run and evaluate the gates. Get explicit go/no-go approval.
7. **Cutover** (separate approval). Switch MX and client host names, and check SPF, DKIM, DMARC, PTR and TLS. Watch the MIAB queue and late deliveries. Run final one-way syncs until the source is quiet.
8. **Post-cutover verification.** Run `verify_sync.py` per account, test logins and mail flow in both directions, check queues, compare Nextcloud and DAV access if applicable, and check user-reported issues.
   Inbound mail from outside, with separate approval for any production host:
   - Run `miabmig inbound-smtp-test` from a host outside the target's networks, with a sender domain that has DNS. Unknown users must be refused, relay probes must be refused, and probes must be accepted (`--retry-deferred` for greylisting).
   - On the target, confirm that postfix logs the real client address. If a proxy rewrites it to mailcow's Docker gateway, mailcow trusts that client and relays for it (lab P13 finding).
9. **Rollback window.** Keep MIAB intact (do not delete source data) and backups retained for the agreed period. The rollback criteria and procedure were rehearsed in phase 4.
10. **Decommission** (separate approval). Only after acceptance and the retention period.

## Rollback triggers (fill in privately)

Unrecoverable login failures for more than an agreed share of users, missing mail found by verification, failing outbound authentication (SPF/DKIM/DMARC), or a growing queue that cannot be explained.
