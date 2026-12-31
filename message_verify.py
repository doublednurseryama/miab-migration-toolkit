"""Offline message-level verification, plus explicitly invoked local metadata capture.

The Dovecot 2.3 tab formatter does not escape field separators or newlines.
A scoped capture selects exactly one message at a time for arbitrary header
values, hashes the entire emitted value (without trimming or decoding), and
checks a fixed-field inventory before and after. No message body is fetched.
Legacy TSV remains diagnostic only; it cannot establish record framing.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from plan import PlanRefused, write_private, _inside_git_worktree

FIELDS = ("mailbox", "uid", "guid", "size.virtual", "flags", "hdr.message-id")
FIXED = ("mailbox-guid", "uid", "guid", "size.virtual", "flags")
SCOPED = "doveadm-scoped-v1"
LEGACY = "legacy-tsv-unverified"
IGNORED_FLAGS = {"\\Recent"}
DIGEST = re.compile(r"[0-9a-f]{64}")
BOX_GUID = re.compile(r"[0-9a-fA-F]{32}")
ACCOUNT = re.compile(r"[a-zA-Z0-9._%+!$&'=/^`{|}~-]+@[a-zA-Z0-9.-]+")


class ExportError(ValueError):
    pass


def flags_of(value):
    return frozenset(f for f in value.split() if f not in IGNORED_FLAGS)


def number(value, minimum=0):
    if isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
        value = int(value)
    if type(value) is not int or value < minimum:
        raise ExportError("invalid numeric field")
    return value


def insert(messages, mailbox, uid, guid, size, flags, mid):
    if not isinstance(mailbox, str) or not mailbox or "\x00" in mailbox:
        raise ExportError("invalid mailbox")
    if not isinstance(guid, str) or not guid or any(c.isspace() or ord(c) < 32 for c in guid):
        raise ExportError("invalid message GUID")
    key = (mailbox, number(uid, 1))
    if key in messages:
        raise ExportError("duplicate mailbox/uid")
    if not isinstance(flags, str):
        raise ExportError("invalid flags")
    messages[key] = {"guid": guid, "size": number(size), "flags": flags_of(flags), "mid": mid}


def parse_export(text):
    """Legacy diagnostic only: refuse multiline/ambiguous rows, never truncate final fields."""
    lines = text.split("\n")
    if not lines or tuple(lines[0].split("\t")) != FIELDS or lines[-1] != "":
        raise ExportError("invalid legacy header or missing terminator")
    messages = {}
    for line in lines[1:-1]:
        row = line.split("\t", 5)
        if len(row) != 6 or "\r" in line or "\x00" in line:
            raise ExportError("ambiguous legacy row; recapture with scoped format")
        mailbox, uid, guid, size, flags, mid = row
        insert(messages, mailbox, uid, guid, size, flags,
               hashlib.sha256(mid.encode("utf-8")).hexdigest())
    return messages


def _strict_json(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ExportError("duplicate JSON key")
        d[k] = v
    return d


def parse_scoped(text, expected_account=None):
    data = json.loads(text, object_pairs_hook=_strict_json)
    if (not isinstance(data, dict) or set(data) != {"format", "records", "count", "account"}
            or data["format"] != SCOPED or not isinstance(data["records"], list)
            or not isinstance(data["account"], str) or not ACCOUNT.fullmatch(data["account"])
            or (expected_account is not None and data["account"].lower() != expected_account.lower())
            or number(data["count"]) != len(data["records"])):
        raise ExportError("invalid scoped envelope")
    messages = {}
    for row in data["records"]:
        if (not isinstance(row, dict) or set(row) != {"mailbox", "uid", "guid", "size.virtual", "flags", "message_id_sha256"}
                or not isinstance(row["message_id_sha256"], str) or not DIGEST.fullmatch(row["message_id_sha256"])):
            raise ExportError("invalid scoped record")
        insert(messages, row["mailbox"], row["uid"], row["guid"], row["size.virtual"],
               row["flags"], row["message_id_sha256"])
    return messages


def _output(raw, fields):
    prefix = ("\t".join(fields) + "\n").encode("ascii")
    if not raw.startswith(prefix):
        raise ExportError("unexpected Dovecot export header")
    return raw[len(prefix):]


def _inventory(run, account):
    raw = _output(run(["-f", "tab", "fetch", "-u", account, " ".join(FIXED), "all"]), FIXED)
    if raw and not raw.endswith(b"\n"):
        raise ExportError("truncated inventory")
    rows = {}
    for line in raw.split(b"\n")[:-1]:
        fields = line.decode("utf-8", "strict").split("\t")
        if len(fields) != 5:
            raise ExportError("ambiguous fixed-field inventory")
        box, uid, guid, size, flags = fields
        if not BOX_GUID.fullmatch(box):
            raise ExportError("invalid mailbox GUID")
        key = (box, number(uid, 1))
        if key in rows:
            raise ExportError("duplicate inventory key")
        # Reuse the normal record validation; no names or headers in this pass.
        validated = {}
        insert(validated, box, uid, guid, size, flags, None)
        item = validated[key]
        rows[key] = (item["guid"], item["size"], tuple(sorted(item["flags"])))
    return rows


def _scoped_value(run, account, key, guid, field):
    box, uid = key
    fields = ("mailbox-guid", "uid", "guid", field)
    raw = _output(run(["-f", "tab", "fetch", "-u", account, " ".join(fields),
                       "mailbox-guid", box, "uid", str(uid)]), fields)
    prefix = f"{box}\t{uid}\t{guid}\t".encode("utf-8")
    if not raw.startswith(prefix) or not raw.endswith(b"\n"):
        raise ExportError("scoped message missing or identity changed")
    # A single-message search gives an external frame. Strip only the formatter
    # terminator; preserve all tabs, newlines, whitespace and bytes in the value.
    return raw[len(prefix):-1]


def capture_scoped(run, account):
    """Capture one exact account; run receives only fixed read-only doveadm argv."""
    if not ACCOUNT.fullmatch(account) or any(c in account for c in "*?/\\"):
        raise ExportError("an exact account is required")
    before = _inventory(run, account)
    names = {}
    representatives = {}
    records = []
    for key, (guid, size, flags) in sorted(before.items()):
        box, uid = key
        if box not in names:
            representatives[box] = key
            names[box] = _scoped_value(run, account, key, guid, "mailbox").decode("utf-8", "strict")
        mid = _scoped_value(run, account, key, guid, "hdr.message-id")
        records.append({"mailbox": names[box], "uid": uid, "guid": guid,
                        "size.virtual": size, "flags": " ".join(flags),
                        "message_id_sha256": hashlib.sha256(mid).hexdigest()})
    # Recheck folder names to detect renames while capturing.
    for box, name in names.items():
        key = representatives[box]
        if _scoped_value(run, account, key, before[key][0], "mailbox").decode("utf-8", "strict") != name:
            raise ExportError("mailbox name changed during capture")
    if before != _inventory(run, account):
        raise ExportError("mailbox inventory changed during capture; retry against stable evidence")
    data = {"format": SCOPED, "account": account.lower(), "count": len(records), "records": records}
    parse_scoped(json.dumps(data))  # reject duplicate logical identities before publishing
    return data


def capture_main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only local Dovecot metadata capture (operator-run).")
    parser.add_argument("--account", required=True)
    parser.add_argument("--out", required=True, type=Path, help="New private <account>.json file")
    parser.add_argument("--container", help="Explicit local Docker container running Dovecot")
    parser.add_argument("--timeout", type=int, default=300, help="Timeout per read command in seconds")
    args = parser.parse_args(argv)
    if args.container and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", args.container):
        parser.error("invalid container name")
    if args.out.name != args.account.lower() + ".json" or args.timeout <= 0:
        parser.error("output must be named <lowercase account>.json; timeout must be positive")
    prefix = ["docker", "exec", args.container, "doveadm"] if args.container else ["doveadm"]

    def run(cmd):
        result = subprocess.run(prefix + cmd, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=args.timeout, check=False)
        if result.returncode or result.stderr:
            raise ExportError("Dovecot capture failed or emitted diagnostics")
        return result.stdout

    try:
        if (args.out.exists() or _inside_git_worktree(args.out.absolute())
                or _inside_git_worktree(args.out.resolve()) or not args.out.parent.is_dir()
                or args.out.parent.stat().st_mode & 0o077):
            raise PlanRefused("invalid private destination")
        data = capture_scoped(run, args.account)
        write_private(data, args.out)
    except (ExportError, UnicodeError, OSError, ValueError, PlanRefused, subprocess.TimeoutExpired):
        print("Capture refused or failed; no successful capture published.", file=sys.stderr)
        return 1
    print(json.dumps({"format": SCOPED, "messages_captured": data["count"], "migration_ready": False}))
    return 0


def compare_account(src, tgt):
    counts, issues = Counter(), []
    # Reserve exact mailbox/UID/GUID matches globally before any GUID fallback.
    pairs = {k: k for k, s in src.items() if k in tgt and s["guid"] == tgt[k]["guid"]}
    unmatched_src, unmatched_tgt = defaultdict(list), defaultdict(list)
    for k in src.keys() - pairs.keys():
        unmatched_src[src[k]["guid"]].append(k)
    for k in tgt.keys() - set(pairs.values()):
        unmatched_tgt[tgt[k]["guid"]].append(k)
    for guid, keys in unmatched_src.items():
        candidates = unmatched_tgt.get(guid, [])
        if len(keys) == len(candidates) == 1:
            pairs[keys[0]] = candidates[0]
        elif candidates:
            counts["ambiguous_guid"] += len(keys)
            issues.extend({"mailbox": k[0], "issue": "ambiguous_guid"} for k in keys)
    for key, s in src.items():
        counts["messages_compared"] += 1
        tkey = pairs.get(key)
        if tkey is None:
            counts["missing_on_target"] += 1
            issues.append({"mailbox": key[0], "issue": "missing_on_target"})
            continue
        counts["matched_messages"] += 1
        if key != tkey:
            counts["uid_changed"] += 1
            issues.append({"mailbox": key[0], "issue": "uid_changed"})
        t = tgt[tkey]
        for field, label in (("size", "size_mismatch"), ("flags", "flag_mismatch"), ("mid", "message_id_mismatch")):
            if s[field] != t[field]:
                counts[label] += 1
                issues.append({"mailbox": key[0], "issue": label})
    counts["extra_on_target"] = len(tgt) - len(pairs)
    return counts, issues


HARD = ("missing_on_target", "size_mismatch", "flag_mismatch", "message_id_mismatch", "uid_changed", "ambiguous_guid")
ACCOUNT_ERRORS = ("accounts_missing_export_on_source", "accounts_missing_export_on_target", "accounts_unparseable_export")


def _exports(directory):
    files = defaultdict(list)
    for p in Path(directory).iterdir():
        if p.suffix in (".tsv", ".json") and p.is_file():
            files[p.stem.lower()].append(p)
    return files


def _parse_file(path):
    # Decode strictly and never collapse CRLF into LF. Corrupt exports fail closed.
    data = path.read_bytes().decode("utf-8", "strict")
    if path.suffix == ".json":
        return parse_scoped(data, path.stem), SCOPED
    return parse_export(data), LEGACY


def compare_dirs(source_dir, target_dir, accounts=None, mode="exact"):
    if mode not in ("exact", "incremental"):
        raise ValueError("invalid comparison mode")
    src_files, tgt_files = _exports(source_dir), _exports(target_dir)
    totals, details, formats = Counter(), [], set()
    wanted = {a.lower() for a in accounts} if accounts is not None else set(src_files) | set(tgt_files)
    for account in sorted(wanted):
        if account not in src_files:
            totals["accounts_missing_export_on_source"] += 1
            details.append({"account": account, "issues": [{"issue": "source_export_missing"}]})
            continue
        totals["accounts_compared"] += 1
        if account not in tgt_files:
            totals["accounts_missing_export_on_target"] += 1
            details.append({"account": account, "issues": [{"issue": "target_export_missing"}]})
            continue
        try:
            if len(src_files[account]) != 1 or len(tgt_files[account]) != 1:
                raise ExportError("duplicate account export")
            src, sf = _parse_file(src_files[account][0])
            tgt, tf = _parse_file(tgt_files[account][0])
            if sf != tf:
                raise ExportError("mixed capture formats")
            formats.add(sf)
        except (ValueError, UnicodeError, OSError):
            totals["accounts_unparseable_export"] += 1
            details.append({"account": account, "issues": [{"issue": "export_unparseable"}]})
            continue
        counts, issues = compare_account(src, tgt)
        totals.update(counts)
        if issues or counts["extra_on_target"]:
            totals["accounts_with_issues"] += 1
            details.append({"account": account, "issues": issues, "extra_on_target": counts["extra_on_target"]})
    keys = ("accounts_compared", "accounts_with_issues", "messages_compared", "matched_messages", "extra_on_target") + ACCOUNT_ERRORS + HARD
    if any(totals[k] for k in HARD + ACCOUNT_ERRORS) or (mode == "exact" and totals["extra_on_target"]):
        verdict = "mismatch"
    elif not totals["accounts_compared"]:
        verdict = "nothing_compared"
    else:
        verdict = "consistent_messages" if mode == "exact" else "source_messages_present"
    summary = {"schema_version": 2, "scope": "message-level-comparison", "verdict": verdict,
               "comparison_mode": mode, "capture_formats": sorted(formats),
               **{k: totals[k] for k in keys},
               "note": "compares metadata and emitted Message-ID hashes, not byte-level message content; legacy framing is unverified",
               "migration_ready": False}
    return summary, details


EXPORT_TEMPLATE = ('miabmig capture-messages --account {ACCOUNT} --out {PRIVATE_DIR}/{ACCOUNT}.json')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source-dir", required=True, type=Path, help="Private dir of source <account>.json (legacy .tsv diagnostic)")
    parser.add_argument("--target-dir", required=True, type=Path, help="Private dir of target <account>.json (legacy .tsv diagnostic)")
    parser.add_argument("--account", action="append")
    parser.add_argument("--mode", choices=("exact", "incremental"), default="exact")
    parser.add_argument("--out", type=Path, help="Optional new private details file")
    args = parser.parse_args(argv)
    try:
        if not args.source_dir.is_dir() or not args.target_dir.is_dir():
            raise OSError
        summary, details = compare_dirs(args.source_dir, args.target_dir, args.account, args.mode)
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
    return 0 if summary["verdict"] in ("consistent_messages", "source_messages_present") else 1


if __name__ == "__main__":
    raise SystemExit(main())
