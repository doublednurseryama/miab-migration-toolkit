# Message verification repair

Base: `c7ee3ec15359571a07d70a1916b520610357f181`. Separate review branch
only; no deployment, production access or transfer authorized.

## Failure evidence

An operator reported that real bulk exports contained physical lines with fewer
than six columns, while a simple pilot parsed successfully. Message verification
refused the affected accounts. Physical line counts are not message counts.
The failed reports and original files are evidence, not material to rewrite or
discard. Keep them privately, with checksums if authorized; no production
exports, identities, header values, counts or paths are included here.
The failure does not establish mail loss or prove mail integrity.

The Dovecot 2.3.16 [tab formatter](https://github.com/dovecot/core/blob/2.3.16/src/doveadm/doveadm-print-tab.c)
writes strings and separates them with tabs/newlines without escaping arbitrary
field text. The [fetch implementation](https://github.com/dovecot/core/blob/2.3.16/src/doveadm/doveadm-mail-fetch.c)
joins repeated header values with LF. Both behaviors are also confirmed in
Dovecot 2.3.21.1 ([formatter](https://github.com/dovecot/core/blob/2.3.21.1/src/doveadm/doveadm-print-tab.c),
[fetch](https://github.com/dovecot/core/blob/2.3.21.1/src/doveadm/doveadm-mail-fetch.c)). An embedded tab is also legal emitted
text. A continuation can resemble a complete record; no heuristic repair of
the old stream can prove lossless recovery. Synthetic regressions preserve
these cases, including fake-row-looking text, repeated values, trailing
whitespace and non-UTF-8 bytes. Separately, the old GUID dictionary discarded
duplicates and allowed a target match to be reused; the exact verdict failed
to treat surplus target messages as a mismatch.

## Scoped capture v1

The replacement first enumerates fixed fields (mailbox GUID, UID, message GUID,
virtual size and flags). It then selects exactly one message using mailbox GUID
and UID, checks the echoed identity, and isolates the remainder of the command
output as the final field, removing **only** its formatter-added LF.
The complete emitted Message-ID bytes are SHA-256 hashed before any decoding.
Mailbox names are likewise fetched within a single-record frame, decoded
strictly, and checked again. A second fixed-field inventory must match the
first. JSON records store only metadata and the emitted-value digest, not the
header or message body. Duplicate logical identities, inconsistent counts,
unexpected output, nonzero exits, diagnostics, timeouts and detected drift
fail closed. No overwriting existing evidence; output is 0600 under an
operator-created private directory (0700, outside Git).

This is lossless with respect to the **Dovecot-emitted final field**, not a
byte-level RFC822 hash. Dovecot may normalize header data; absent and empty
values may be indistinguishable. Matching digests are not proof of body or
attachment identity. Inventory checks do not create an atomic snapshot.
Capture from stable evidence or a separately approved quiet window. Each
message needs a scoped command, so performance must be measured in the
isolated lab and then on an approved small pilot before any full recapture.
Dovecot can update its own indexes during metadata reads.

For synthetic lab or separately authorized operator use only (not executed
against production during this repair):

```sh
umask 077
mkdir -p /private/exports/src /private/exports/tgt
# On source, with the owning local Dovecot:
python3 miabmig.py capture-messages --account alpha@example.invalid \
  --out /private/exports/src/alpha@example.invalid.json
# On target, with its owning Dovecot (example container):
python3 miabmig.py capture-messages --container isolated-dovecot \
  --account alpha@example.invalid --out /private/exports/tgt/alpha@example.invalid.json
# On a private offline workspace with both newly captured directories:
python3 miabmig.py verify-messages --source-dir /private/exports/src \
  --target-dir /private/exports/tgt --out /private/exact-result.json
```

The old TSV parser remains a diagnostic compatibility path for ordinary
single-line rows. It no longer drops final-field tabs. It refuses malformed
lines rather than guessing their relationship; even a clean legacy verdict
cannot establish framing and is never accepted by G7. Fresh capture is required.

## Matching and verdict policy

Reserve exact (mailbox name, UID, GUID) pairs before considering fallback.
A residual GUID can match only one source to one target, never a cross-product
or reused target. Ambiguity fails; unique relocation is reported as UID changed
and fails even if size, flags and digest agree. Recent is ignored as before.

- Default `--mode exact`: every selected source message has a unique matching
  target, all compared fields agree, no extras or missing/unparseable exports.
- Explicit `--mode incremental`: allows only surplus destination messages;
  successful verdict is `source_messages_present`, not equality. No other
  discrepancy is waived. It does not authorize deletion or retransmission.
- G7 accepts only schema 2, exact, scoped-only evidence with zero errors and
  matched count equal to compared count; missing fields fail. The gate remains
  advisory and cannot itself establish that the operator selected the full
  expected account roster or a consistent cross-server capture window. Check
  roster coverage separately (including deliberately empty accounts), folder
  metadata, UIDVALIDITY, subscriptions and other existing gates.

## Next authorized work

Review the exact candidate, validate the isolated Dovecot and encrypted-mailcow
lab (including repeated-header capture), and measure cost. Preserve original
private exports and receipts. Only after separate operator approval, collect new
metadata into new private directories and compare; investigate each genuine
difference without re-syncing or changing either production server as part of
this repair. A failed comparison is not authority to delete or copy mail.
