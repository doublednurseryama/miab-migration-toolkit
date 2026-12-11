"""Message-level verification from per-account `doveadm fetch` exports (offline).

Each side exports, per account, with the Dovecot that owns that storage:

  doveadm -f tab fetch -u <account> "mailbox uid guid size.virtual flags hdr.message-id" all

saved as <account>.tsv in a private directory (format verified against
Dovecot 2.3.21 in the lab harness; check the installed versions).
size.virtual is the plaintext size, so it is comparable even though
mailcow encrypts mail at rest. Messages are matched by (mailbox, uid),
then by GUID; Message-IDs are compared as hashes in memory. \\Recent is
ignored. Output is aggregate; an optional private details file names
accounts and mailboxes.
"""
import argparse
import csv
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import sys

from plan import PlanRefused, write_private

FIELDS = ("mailbox", "uid", "guid", "size.virtual", "flags", "hdr.message-id")
IGNORED_FLAGS = {"\\Recent"}


class ExportError(ValueError):
    pass


def parse_export(text):
    """Return {(mailbox, uid): record}; raises ExportError on a bad header or row."""
    rows = list(csv.reader(io.StringIO(text), delimiter="\t", quoting=csv.QUOTE_NONE))
    rows = [r for r in rows if r]
    if not rows:
        return {}
    header = tuple(rows[0])
    if not set(FIELDS) <= set(header):
        raise ExportError("export header lacks required fields")
    idx = {name: header.index(name) for name in FIELDS}
    messages = {}
    for row in rows[1:]:
        if len(row) < len(header):
            raise ExportError("short export row")
        try:
            uid = int(row[idx["uid"]])
            size = int(row[idx["size.virtual"]])
        except ValueError as exc:
            raise ExportError("non-numeric uid or size") from exc
        mid = row[idx["hdr.message-id"]].strip()
        key = (row[idx["mailbox"]], uid)
        if key in messages:
            raise ExportError("duplicate mailbox/uid")
        messages[key] = {
            "guid": row[idx["guid"]],
            "size": size,
            "flags": frozenset(f for f in row[idx["flags"]].split() if f not in IGNORED_FLAGS),
            "mid": hashlib.sha256(mid.encode("utf-8", "replace")).hexdigest() if mid else None,
        }
    return messages


def compare_account(src, tgt):
    counts, issues = Counter(), []
    by_guid = {m["guid"]: key for key, m in tgt.items() if m["guid"]}
    matched_tgt = set()
    for key, s in src.items():
        counts["messages_compared"] += 1
        t, tkey = tgt.get(key), key
        if t is None or (s["guid"] and t["guid"] and t["guid"] != s["guid"]):
            tkey = by_guid.get(s["guid"]) if s["guid"] else None
            t = tgt.get(tkey) if tkey else None
            if t is not None:
                counts["uid_changed"] += 1
                issues.append({"mailbox": key[0], "issue": "uid_changed"})
        if t is None:
            counts["missing_on_target"] += 1
            issues.append({"mailbox": key[0], "issue": "missing_on_target"})
            continue
        matched_tgt.add(tkey)
        if t["size"] != s["size"]:
            counts["size_mismatch"] += 1
            issues.append({"mailbox": key[0], "issue": "size_mismatch"})
        if t["flags"] != s["flags"]:
            counts["flag_mismatch"] += 1
            issues.append({"mailbox": key[0], "issue": "flag_mismatch"})
        if t["mid"] != s["mid"]:
            counts["message_id_mismatch"] += 1
            issues.append({"mailbox": key[0], "issue": "message_id_mismatch"})
    counts["extra_on_target"] = len(set(tgt) - matched_tgt)
    return counts, issues


HARD = ("missing_on_target", "size_mismatch", "flag_mismatch", "message_id_mismatch", "uid_changed")


def compare_dirs(source_dir, target_dir, accounts=None):
    src_files = {p.stem.lower(): p for p in Path(source_dir).glob("*.tsv")}
    tgt_files = {p.stem.lower(): p for p in Path(target_dir).glob("*.tsv")}
    totals, details = Counter(), []
    if accounts is not None:
        wanted = {a.lower() for a in accounts}
        missing = wanted - src_files.keys()
        totals["accounts_missing_export_on_source"] = len(missing)
        details.extend({"account": account, "issues": [{"issue": "source_export_missing"}]}
                       for account in sorted(missing))
        src_files = {a: p for a, p in src_files.items() if a in wanted}
    for account, path in sorted(src_files.items()):
        totals["accounts_compared"] += 1
        if account not in tgt_files:
            totals["accounts_missing_export_on_target"] += 1
            details.append({"account": account, "issues": [{"issue": "target_export_missing"}]})
            continue
        try:
            src = parse_export(path.read_text(encoding="utf-8", errors="replace"))
            tgt = parse_export(tgt_files[account].read_text(encoding="utf-8", errors="replace"))
        except ExportError:
            totals["accounts_unparseable_export"] += 1
            details.append({"account": account, "issues": [{"issue": "export_unparseable"}]})
            continue
        counts, issues = compare_account(src, tgt)
        totals.update(counts)
        if issues or counts["extra_on_target"]:
            totals["accounts_with_issues"] += 1
            details.append({"account": account, "issues": issues,
                            "extra_on_target": counts["extra_on_target"]})
    keys = ("accounts_compared", "accounts_with_issues", "accounts_missing_export_on_source",
            "accounts_missing_export_on_target",
            "accounts_unparseable_export", "messages_compared", "extra_on_target") + HARD
    if any(totals[k] for k in HARD + ("accounts_missing_export_on_source",
                                     "accounts_missing_export_on_target",
                                     "accounts_unparseable_export")):
        verdict = "mismatch"
    elif not totals["accounts_compared"]:
        verdict = "nothing_compared"
    else:
        verdict = "consistent_messages"
    summary = {"schema_version": 1, "scope": "message-level-comparison", "verdict": verdict,
               **{k: totals[k] for k in keys},
               "note": "compares virtual size, flags and Message-ID per message; not a byte-level content hash",
               "migration_ready": False}
    return summary, details


EXPORT_TEMPLATE = ('doveadm -f tab fetch -u {ACCOUNT} '
                   '"mailbox uid guid size.virtual flags hdr.message-id" all > {PRIVATE_DIR}/{ACCOUNT}.tsv')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source-dir", required=True, type=Path, help="Private dir of source <account>.tsv")
    parser.add_argument("--target-dir", required=True, type=Path, help="Private dir of target <account>.tsv")
    parser.add_argument("--account", action="append")
    parser.add_argument("--out", type=Path, help="Optional new private details file")
    args = parser.parse_args(argv)
    try:
        if not args.source_dir.is_dir() or not args.target_dir.is_dir():
            raise OSError
        summary, details = compare_dirs(args.source_dir, args.target_dir, args.account)
        if args.out:
            write_private({"summary": summary, "details": details}, args.out)
    except PlanRefused as exc:
        print(f"Message verification refused: {exc}.", file=sys.stderr)
        return 3
    except FileExistsError:
        print("Message verification refused: output file already exists.", file=sys.stderr)
        return 3
    except OSError:
        print("Message verification failed: unavailable export directory.", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["verdict"] == "consistent_messages" else 1


if __name__ == "__main__":
    raise SystemExit(main())
