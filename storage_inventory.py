"""Read-only, aggregate inventory of MIAB mail storage and Sieve filters.

Layout (mail-in-a-box setup/mail-dovecot.sh): Maildir++ at
mail/mailboxes/<domain>/<user> (INBOX at the root, folders as ".Name"
subdirectories); active Sieve script mail/sieve/<domain>/<user>.sieve
(a ManageSieve symlink into mail/sieve/<domain>/<user>/); global scripts
in mail/sieve/global_before and global_after.

Only file metadata is read for mail; message contents are never opened.
Sieve scripts are read to list `require`d extensions and whether
`redirect` appears; script text, paths and names are never emitted.
Symlinks are never followed, except an active-script link that resolves
inside the Sieve root.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import sys

MIB = 1024 ** 2
GIB = 1024 ** 3
SIZE_BUCKETS = ((100 * MIB, "lt_100MiB"), (GIB, "lt_1GiB"), (10 * GIB, "lt_10GiB"))
SIEVE_EXTENSIONS = {
    "fileinto", "envelope", "reject", "ereject", "vacation", "vacation-seconds", "imap4flags",
    "body", "regex", "variables", "include", "copy", "relational", "comparator-i;ascii-numeric",
    "date", "index", "mailbox", "mboxmetadata", "servermetadata", "editheader", "spamtest",
    "spamtestplus", "virustest", "duplicate", "enotify", "environment", "foreverypart", "mime",
    "extracttext", "encoded-character", "subaddress", "ihave", "special-use", "imapsieve",
    "vnd.dovecot.pipe", "vnd.dovecot.filter", "vnd.dovecot.execute", "vnd.dovecot.debug",
    "vnd.dovecot.environment", "vnd.dovecot.report",
}
MAX_SIEVE_BYTES = 1024 * 1024
_COMMENTS = re.compile(r"#[^\n]*|/\*.*?\*/", re.S)
_REQUIRE = re.compile(r"\brequire\s*(\[[^\]]*\]|\"[^\"]*\")\s*;", re.I)
_STRING = re.compile(r"\"((?:[^\"\\]|\\.)*)\"")
_STRINGS_ONLY = re.compile(r"\"(?:[^\"\\]|\\.)*\"|text:.*?\n\.\r?\n", re.S)


def _bucket(size):
    for limit, label in SIZE_BUCKETS:
        if size < limit:
            return label
    return "ge_10GiB"


def _is_dir(entry):
    return entry.is_dir(follow_symlinks=False)


def _scan_messages(folder, stats):
    """Count message files in cur/ and new/; tmp/ entries are in-flight deliveries."""
    found = False
    for sub in ("cur", "new", "tmp"):
        path = folder / sub
        try:
            entries = list(os.scandir(path))
        except FileNotFoundError:
            continue
        except OSError:
            stats["unreadable"] += 1
            continue
        found = True
        for entry in entries:
            if entry.is_symlink():
                stats["symlinks_skipped"] += 1
            elif entry.is_file(follow_symlinks=False):
                if sub == "tmp":
                    stats["tmp_files"] += 1
                else:
                    stats["messages"] += 1
                    stats["bytes"] += entry.stat(follow_symlinks=False).st_size
    return found


def scan_account(path):
    """Aggregate one Maildir++ account; returns a Counter (no names)."""
    stats = Counter()
    path = Path(path)
    if _scan_messages(path, stats):
        stats["folders"] += 1
    try:
        entries = list(os.scandir(path))
    except OSError:
        stats["unreadable"] += 1
        return stats
    names = set()
    for entry in entries:
        names.add(entry.name)
        if entry.is_symlink():
            stats["symlinks_skipped"] += 1
        elif entry.name.startswith(".") and entry.name not in (".", "..") and _is_dir(entry):
            if _scan_messages(Path(entry.path), stats):
                stats["folders"] += 1
    stats["has_uidlist"] = int("dovecot-uidlist" in names)
    stats["has_subscriptions"] = int("subscriptions" in names)
    stats["has_maildirsize"] = int("maildirsize" in names)
    return stats


def sieve_features(text):
    """Return (extension labels, uses_redirect) from a script; heuristic, not a parser."""
    text = _COMMENTS.sub(" ", text)
    labels = set()
    for match in _REQUIRE.finditer(text):
        for name in _STRING.findall(match.group(1)):
            name = name.strip().lower()
            labels.add(name if name in SIEVE_EXTENSIONS else "other")
    code = _STRINGS_ONLY.sub('""', text)
    return labels, bool(re.search(r"\bredirect\b", code, re.I))


def _read_script(path, stats):
    try:
        if path.stat().st_size > MAX_SIEVE_BYTES:
            stats["sieve_oversize"] += 1
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        stats["unreadable"] += 1
        return None


def scan_sieve(sieve_root, accounts=None):
    """Aggregate Sieve usage. accounts: optional set of 'user@domain' to restrict per-user scripts."""
    root = Path(sieve_root)
    real_root = os.path.realpath(root)
    stats, extensions = Counter(), Counter()
    active = set()
    for scope in ("global_before", "global_after"):
        try:
            for entry in os.scandir(root / scope):
                if entry.is_file(follow_symlinks=False) and entry.name.endswith(".sieve"):
                    stats[f"{scope}_scripts"] += 1
        except FileNotFoundError:
            pass
    for domain in sorted(os.scandir(root), key=lambda e: e.name):
        if not _is_dir(domain) or domain.name in ("global_before", "global_after"):
            continue
        for entry in os.scandir(domain.path):
            if entry.is_file(follow_symlinks=False) or entry.is_symlink():
                if not entry.name.endswith(".sieve"):
                    continue
                address = f"{entry.name[:-6]}@{domain.name}".lower()
                if accounts is not None and address not in accounts:
                    continue
                target = os.path.realpath(entry.path)
                if os.path.commonpath([real_root, target]) != real_root or not os.path.isfile(target):
                    stats["active_links_outside_root_or_dangling"] += 1
                    continue
                text = _read_script(Path(target), stats)
                if text is None:
                    continue
                active.add(address)
                labels, redirect = sieve_features(text)
                extensions.update(labels)
                stats["scripts_using_redirect"] += int(redirect)
            elif _is_dir(entry):
                address = f"{entry.name}@{domain.name}".lower()
                if accounts is not None and address not in accounts:
                    continue
                stats["personal_script_files"] += sum(
                    1 for f in os.scandir(entry.path)
                    if f.is_file(follow_symlinks=False) and f.name.endswith(".sieve"))
    stats["accounts_with_active_script"] = len(active)
    return stats, extensions


def sieve_account_facts(sieve_root):
    """Per-account Sieve facts keyed by address, in memory only. Never print."""
    root = Path(sieve_root)
    real_root = os.path.realpath(root)
    facts = {}
    for domain in os.scandir(root):
        if not _is_dir(domain) or domain.name in ("global_before", "global_after"):
            continue
        for entry in os.scandir(domain.path):
            if _is_dir(entry):
                address = f"{entry.name}@{domain.name}".lower()
                info = facts.setdefault(address, {"active": False, "scripts": 0, "labels": set(),
                                                  "redirect": False, "broken_active_link": False})
                info["scripts"] += sum(1 for f in os.scandir(entry.path)
                                       if f.is_file(follow_symlinks=False) and f.name.endswith(".sieve"))
            elif entry.name.endswith(".sieve") and (entry.is_symlink() or entry.is_file(follow_symlinks=False)):
                address = f"{entry.name[:-6]}@{domain.name}".lower()
                info = facts.setdefault(address, {"active": False, "scripts": 0, "labels": set(),
                                                  "redirect": False, "broken_active_link": False})
                target = os.path.realpath(entry.path)
                if os.path.commonpath([real_root, target]) != real_root or not os.path.isfile(target):
                    info["broken_active_link"] = True
                    continue
                text = _read_script(Path(target), Counter())
                if text is None:
                    info["broken_active_link"] = True
                    continue
                info["active"] = True
                info["labels"], info["redirect"] = sieve_features(text)
    return facts


def storage_facts(mailboxes_root):
    """Per-account Counters keyed by address, for in-memory comparison only. Never print."""
    facts = {}
    for domain in os.scandir(mailboxes_root):
        if domain.is_symlink() or not _is_dir(domain):
            continue
        for account in os.scandir(domain.path):
            if account.is_symlink() or not _is_dir(account):
                continue
            stats = scan_account(account.path)
            if stats["folders"]:
                facts[f"{account.name}@{domain.name}".lower()] = stats
    return facts


def storage_inventory(mailboxes_root, sieve_root=None):
    root = Path(mailboxes_root)
    totals, buckets = Counter(), Counter()
    accounts = set()
    for domain in os.scandir(root):
        if domain.is_symlink():
            totals["symlinks_skipped"] += 1
            continue
        if not _is_dir(domain):
            totals["non_directory_entries"] += 1
            continue
        for account in os.scandir(domain.path):
            if account.is_symlink():
                totals["symlinks_skipped"] += 1
                continue
            if not _is_dir(account):
                totals["non_directory_entries"] += 1
                continue
            stats = scan_account(account.path)
            if not stats["folders"]:
                totals["directories_without_maildir"] += 1
                continue
            accounts.add(f"{account.name}@{domain.name}".lower())
            buckets[_bucket(stats["bytes"])] += 1
            for key in ("messages", "bytes", "folders", "tmp_files", "unreadable", "symlinks_skipped"):
                totals[key] += stats[key]
            totals["accounts_without_uidlist"] += 1 - stats["has_uidlist"]
            totals["accounts_without_subscriptions"] += 1 - stats["has_subscriptions"]
            totals["accounts_without_maildirsize"] += 1 - stats["has_maildirsize"]
            totals["accounts_with_tmp_files"] += int(stats["tmp_files"] > 0)
    result = {
        "schema_version": 1,
        "scope": "source-mail-storage-metadata-only",
        "maildir_accounts": len(accounts),
        "messages": totals["messages"],
        "message_bytes": totals["bytes"],
        "folders": totals["folders"],
        "account_size_buckets": dict(sorted(buckets.items())),
        "accounts_with_tmp_files": totals["accounts_with_tmp_files"],
        "accounts_without_uidlist": totals["accounts_without_uidlist"],
        "accounts_without_subscriptions": totals["accounts_without_subscriptions"],
        "accounts_without_maildirsize": totals["accounts_without_maildirsize"],
        "directories_without_maildir": totals["directories_without_maildir"],
        "non_directory_entries": totals["non_directory_entries"],
        "symlinks_skipped": totals["symlinks_skipped"],
        "unreadable_entries": totals["unreadable"],
        "sieve": None,
        "migration_ready": False,
    }
    if sieve_root is not None:
        stats, extensions = scan_sieve(sieve_root)
        result["sieve"] = {
            "accounts_with_active_script": stats["accounts_with_active_script"],
            "personal_script_files": stats["personal_script_files"],
            "global_before_scripts": stats["global_before_scripts"],
            "global_after_scripts": stats["global_after_scripts"],
            "scripts_using_redirect": stats["scripts_using_redirect"],
            "required_extension_counts": dict(sorted(extensions.items())),
            "active_links_outside_root_or_dangling": stats["active_links_outside_root_or_dangling"],
            "oversize_scripts_skipped": stats["sieve_oversize"],
            "unreadable_entries": stats["unreadable"],
        }
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--mailboxes-root", required=True, type=Path,
                        help="Read-only path to an authorized copy or mount of mail/mailboxes")
    parser.add_argument("--sieve-root", type=Path, help="Optional path to mail/sieve")
    args = parser.parse_args(argv)
    try:
        result = storage_inventory(args.mailboxes_root, args.sieve_root)
    except OSError:
        print("Storage inventory failed: unavailable or unreadable root.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
