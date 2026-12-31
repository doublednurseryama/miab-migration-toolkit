# Initial production staging candidate (review only)

This separate entry point is development code, **not released for production use**.
The existing lab-only commands and their host checks remain unchanged. Neither
this branch nor a passing test authorizes execution, activation, mail routing,
firewall changes, synchronization, or DNS cutover.

## Finite quota override

Private operator inputs may specify e.g.
`"unlimited_to_finite_mib": {"user@example.invalid": 15360}`.
This is an explicit conversion **only** for an unlimited source account in a
new domain with reviewed limits. It is never a source database change. Invalid,
unbound, unselected or stale approvals are refused; mixed unlimited allocations
in that domain and aggregate allocations above the domain limit are refused.
The original DB fingerprint and approved conversion are recorded in the plan.
The previous quota and alias policies retain their defaults.

## Narrow initial staging capability

`miabmig production-provision` is a separate candidate. By default it reads
only, regenerates the exact full plan from private inputs, checks the snapshot
fingerprints, source consistency, capture window and source/target skew, and
compares the five current target responses to that saved capture. Any drift
refuses before writes. Only HTTPS to the local reverse proxy (loopback TCP,
normal hostname/certificate validation, explicit port, no redirects/proxy) is
permitted. The operator must run on the authorized target host; this does not
open ports or change any existing guard.

The initial supported actions are new domains, new finite-quota mailboxes
preserving verified hashes with active=2, no forced rotation and webmail
locked, and ordinary aliases pointing only to planned local addresses.
No existing object edits, sender ACL edits, catch-alls, external forwards,
activation, source deletion, sync or DNS changes. The proven lab executor
implementation performs exact read-back checks; a separate preflight lock
covers the drift check through execution. Partial application stops; do not
retry blindly: inspect the private receipt and obtain a new recovery plan.
Production dry runs do not require a write key. An explicit later owner
authorization is required for every execute operation: the file binds the
exact HTTPS origin, private plan, source DB, capture record, inputs and policy
by SHA256. It expires within 30 minutes and requires backup and isolation
receipt references plus an owner approval reference. These references are
attestations, not automated validation of the backup or firewall. No secrets
or real account data belong in Git. Strict live comparison may refuse on
unrelated dynamic target metadata; refresh/review rather than relaxing it.
The original lab-only release, Sieve and credential paths are **not** promoted.
They require separate production-safe designs and approvals.

## Validation and promotion

Synthetic tests cover finite quota preservation, owner approval binding,
tampering, stale captures, live drift, dry-run no-write, explicit authorization
and mocked readback. The real isolated Mailcow rehearsal additionally probes
finite quota allocation, staging login denial and the original password after
explicit lab activation through the existing lab-only executor. The new
production TLS/authorization wrapper has not been exercised on a live
deployment. Independently review it and exact hosted test evidence before
any operator release; verify target backup and fencing separately. No
production writes have occurred.

## Empty-domain recovery candidate

The initial executor deliberately stops on a failed write; manual reruns
against the old target inventory are not supported. This follow-up supports
only a single explicitly selected, already-created, empty domain with exactly
the approved limits. Private inputs must specify `resume_empty_domain` and
finite quota overrides for every selected mailbox. Build the plan with that
one `--domain` and fresh source and target captures. Other domains and
hostname-based forwarding routes are outside this stage; preserve and review
those routes separately. The source database is not changed.

The production executor requires `--resume-empty-domain` and a distinct
short-lived authorization scope `empty-domain-production-recovery`.
It compares all live GET responses and the individual domain settings before
writes. Existing mailboxes, aliases, alias-domain relationships, malformed
inventory, quota drift and unexpected selection are refused. The matching
domain is recorded as exists_skip, never written. All other actions must be
new finite-quota, login-disabled password-preserving mailboxes or local
ordinary aliases. A domain equal to the HTTPS origin hostname is refused;
the operator must independently confirm the actual configured mail hostname
if different from the proxy hostname. No mail routing edits, activation or
cutover are permitted. A rejected write must trigger another review, not a
blind replay. The recovery path has synthetic coverage only until separately
validated; no production release is implied.
