"""Offline post-sync verification: compare source and target Maildir++ metadata.

Compares per-folder message counts (cur/ + new/), standard IMAP flags
parsed from Maildir file names (":2,<flags>"), UIDVALIDITY from each
folder's dovecot-uidlist header, and subscriptions. Byte sizes are never
compared: mailcow encrypts mail at rest (Dovecot mail_crypt).

Reads only directory listings, dovecot-uidlist header lines and
subscriptions files; never opens messages and never follows symlinks.
Standard output is aggregate. An optional private detail file (0600,
outside Git worktrees) lists the accounts and folders that differ.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import sys

from plan import PlanRefused, write_private

FLAGS = {"S": "seen", "R": "answered", "F": "flagged", "T": "deleted", "D": "draft"}
_UIDVALIDITY = re.compile(r"\bV(\d+)\b")


def _folder_stats(path):
    """Counts and flag totals for one Maildir folder, or None if it is not one."""
    counts, found = Counter(), False
    for sub in ("cur", "new"):
        try:
            entries = list(os.scandir(path / sub))
        except FileNotFoundError:
            continue
        found = True
        for entry in entries:
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            counts["messages"] += 1
            _, sep, flags = entry.name.rpartition(":2,")
            if sep:
                for flag in flags:
                    if flag in FLAGS:
                        counts[FLAGS[flag]] += 1
                    elif "a" <= flag <= "z":
                        counts["keywords"] += 1
    if not found:
        return None
    counts["uidvalidity"] = _uidvalidity(path / "dovecot-uidlist")
    return counts


def _uidvalidity(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            match = _UIDVALIDITY.search(f.readline(256))
    except OSError:
        return None
    return int(match.group(1)) if match else None


def _subscriptions(path):
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    if lines and lines[0].startswith("V\t"):
        lines = lines[1:]  # Dovecot v2 subscriptions header
    return frozenset(l.strip() for l in lines if l.strip())


def account_snapshot(path):
    """Folder stats keyed by Maildir++ folder name ('' is INBOX)."""
    path = Path(path)
    folders = {}
    inbox = _folder_stats(path)
    if inbox is not None:
        folders[""] = inbox
    try:
        entries = list(os.scandir(path))
    except OSError:
        return None
    for entry in entries:
        if entry.name.startswith(".") and entry.name not in (".", "..") and \
                not entry.is_symlink() and entry.is_dir(follow_symlinks=False):
            stats = _folder_stats(Path(entry.path))
            if stats is not None:
                folders[entry.name] = stats
    return {"folders": folders, "subscriptions": _subscriptions(path / "subscriptions")}


def _accounts(root):
    found = {}
    for domain in os.scandir(root):
        if domain.is_symlink() or not domain.is_dir(follow_symlinks=False):
            continue
        for account in os.scandir(domain.path):
            if not account.is_symlink() and account.is_dir(follow_symlinks=False):
                found[f"{account.name}@{domain.name}".lower()] = Path(account.path)
    return found


def compare_trees(source_root, target_root, accounts=None):
    src_accounts, tgt_accounts = _accounts(source_root), _accounts(target_root)
    if accounts is not None:
        wanted = {a.lower() for a in accounts}
        src_accounts = {a: p for a, p in src_accounts.items() if a in wanted}
    totals, details = Counter(), []
    for address, src_path in sorted(src_accounts.items()):
        src = account_snapshot(src_path)
        if src is None or not src["folders"]:
            totals["source_not_maildir"] += 1
            continue
        totals["accounts_compared"] += 1
        issues = []
        tgt_path = tgt_accounts.get(address)
        tgt = account_snapshot(tgt_path) if tgt_path else None
        if tgt is None:
            totals["accounts_missing_on_target"] += 1
            details.append({"account": address, "issues": ["missing_on_target"]})
            continue
        for folder, s in sorted(src["folders"].items()):
            t = tgt["folders"].get(folder)
            totals["folders_compared"] += 1
            if t is None:
                totals["folders_missing_on_target"] += 1
                issues.append({"folder": folder or "INBOX", "issue": "missing_on_target"})
                continue
            if t["messages"] < s["messages"]:
                totals["folders_target_short"] += 1
                issues.append({"folder": folder or "INBOX", "issue": "target_short",
                               "source": s["messages"], "target": t["messages"]})
            elif t["messages"] > s["messages"]:
                totals["folders_target_extra"] += 1
                issues.append({"folder": folder or "INBOX", "issue": "target_extra",
                               "source": s["messages"], "target": t["messages"]})
            elif any(s[f] != t[f] for f in (*FLAGS.values(), "keywords")):
                totals["folders_flag_mismatch"] += 1
                issues.append({"folder": folder or "INBOX", "issue": "flag_counts_differ"})
            if s["uidvalidity"] is None or t["uidvalidity"] is None:
                totals["folders_uidvalidity_unknown"] += 1
            elif s["uidvalidity"] != t["uidvalidity"]:
                totals["folders_uidvalidity_changed"] += 1
                issues.append({"folder": folder or "INBOX", "issue": "uidvalidity_changed"})
        extra = set(tgt["folders"]) - set(src["folders"])
        totals["folders_only_on_target"] += len(extra)
        if src["subscriptions"] is None or tgt["subscriptions"] is None:
            totals["accounts_subscriptions_unknown"] += 1
        elif src["subscriptions"] - tgt["subscriptions"]:
            totals["accounts_subscriptions_missing"] += 1
            issues.append({"issue": "subscriptions_missing_on_target",
                           "count": len(src["subscriptions"] - tgt["subscriptions"])})
        if issues:
            totals["accounts_with_issues"] += 1
            details.append({"account": address, "issues": issues})
    hard = ("accounts_missing_on_target", "folders_missing_on_target", "folders_target_short",
            "folders_flag_mismatch", "folders_uidvalidity_changed", "accounts_subscriptions_missing")
    unknown = ("folders_uidvalidity_unknown", "accounts_subscriptions_unknown")
    if not totals["accounts_compared"]:
        verdict = "nothing_compared"
    elif any(totals[k] for k in hard):
        verdict = "mismatch"
    elif any(totals[k] for k in unknown):
        verdict = "incomplete"
    else:
        verdict = "consistent_metadata"
    keys = ("accounts_compared", "accounts_with_issues", "source_not_maildir", "folders_compared",
            "folders_only_on_target", "folders_target_extra") + hard + unknown
    summary = {"schema_version": 1, "scope": "maildir-metadata-comparison", "verdict": verdict,
               **{k: totals[k] for k in keys},
               "note": "metadata only; does not prove message content integrity",
               "migration_ready": False}
    return summary, details


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source-root", required=True, type=Path, help="Source mail/mailboxes copy")
    parser.add_argument("--target-root", required=True, type=Path, help="Target vmail copy (read-only)")
    parser.add_argument("--account", action="append", help="Limit to an account (repeatable)")
    parser.add_argument("--out", type=Path, help="Optional new private file for per-account details")
    args = parser.parse_args(argv)
    try:
        summary, details = compare_trees(args.source_root, args.target_root, args.account)
        if args.out:
            write_private({"summary": summary, "details": details}, args.out)
    except PlanRefused as exc:
        print(f"Verification refused: {exc}.", file=sys.stderr)
        return 3
    except FileExistsError:
        print("Verification refused: output file already exists.", file=sys.stderr)
        return 3
    except OSError:
        print("Verification failed: unavailable or unreadable root.", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["verdict"] == "consistent_metadata" else 1


if __name__ == "__main__":
    raise SystemExit(main())
