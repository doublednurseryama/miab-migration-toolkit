"""Offline Duplicity backup-chain check from file NAMES only (never opens or decrypts files).

MIAB (management/backup.py) writes encrypted Duplicity backups of
STORAGE_ROOT (excluding backup/) with Postfix and Dovecot stopped, so each
backup point is a consistent snapshot. Restoring needs the full set and
every incremental set up to the chosen time, each with its manifest and
contiguous volumes, plus the passphrase in backup/secret_key.txt (kept
private; never handled here).

Input: a directory listing of the backup target (one name per line, for
example `ls` output saved privately) or a local directory whose names are
read. Output: aggregate chain facts and candidate restore points (times
only).
"""
import argparse
from collections import defaultdict
import datetime
import json
from pathlib import Path
import re
import sys

T = r"(\d{8}T\d{6}Z)"
FULL = re.compile(rf"^duplicity-full\.{T}\.(manifest|vol(\d+)\.difftar)(\.gpg|\.gz)?$")
INC = re.compile(rf"^duplicity-inc\.{T}\.to\.{T}\.(manifest|vol(\d+)\.difftar)(\.gpg|\.gz)?$")
FULL_SIG = re.compile(rf"^duplicity-full-signatures\.{T}\.sigtar(\.gpg|\.gz)?$")
NEW_SIG = re.compile(rf"^duplicity-new-signatures\.{T}\.to\.{T}\.sigtar(\.gpg|\.gz)?$")


def _t(text):
    return datetime.datetime.strptime(text, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)


def analyze(names, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    sets = defaultdict(lambda: {"manifest": False, "vols": set()})
    full_sigs, new_sigs, ignored, encrypted = set(), set(), 0, set()
    for name in (n.strip().rsplit("/", 1)[-1] for n in names if n.strip()):
        m = FULL.match(name)
        if m:
            key = ("full", m.group(1), m.group(1))
            part, vol, ext = m.group(2), m.group(3), m.group(4)
        else:
            m = INC.match(name)
            if m:
                key = ("inc", m.group(1), m.group(2))
                part, vol, ext = m.group(3), m.group(4), m.group(5)
            else:
                if FULL_SIG.match(name):
                    full_sigs.add(FULL_SIG.match(name).group(1))
                elif NEW_SIG.match(name):
                    new_sigs.add(NEW_SIG.match(name).groups()[:2])
                else:
                    ignored += 1
                continue
        encrypted.add(ext == ".gpg")
        if part == "manifest":
            sets[key]["manifest"] = True
        else:
            sets[key]["vols"].add(int(vol))
    problems = defaultdict(int)
    for key, info in sets.items():
        if not info["manifest"]:
            problems["sets_missing_manifest"] += 1
        if not info["vols"] or sorted(info["vols"]) != list(range(1, max(info["vols"]) + 1)):
            problems["sets_with_volume_gaps"] += 1
    chains = []
    fulls = sorted(k for k in sets if k[0] == "full")
    incs = sorted((k for k in sets if k[0] == "inc"), key=lambda k: k[1])
    for i, full in enumerate(fulls):
        next_full = fulls[i + 1][1] if i + 1 < len(fulls) else None
        chain = {"full": full[1], "points": [full[1]], "broken_at": None, "sets": [full]}
        end = full[1]
        for inc in incs:
            if inc[1] < full[1] or (next_full and inc[1] >= next_full):
                continue
            if inc[1] != end:
                chain["broken_at"] = end
                problems["incremental_gaps"] += 1
                break
            chain["points"].append(inc[2])
            chain["sets"].append(inc)
            end = inc[2]
        if full[1] not in full_sigs:
            problems["full_sets_missing_signatures"] += 1
        chains.append(chain)
    orphan_incs = [k for k in incs if not any(c["full"] <= k[1] for c in chains)]
    if orphan_incs:
        problems["incrementals_without_full"] += len(orphan_incs)

    def usable(chain):
        good = []
        for point, key in zip(chain["points"], chain["sets"]):
            if not sets[key]["manifest"] or not sets[key]["vols"] or \
                    sorted(sets[key]["vols"]) != list(range(1, max(sets[key]["vols"]) + 1)):
                break
            good.append(point)
        return good

    restore_points = sorted({p for c in chains for p in usable(c)})
    latest = restore_points[-1] if restore_points else None
    return {
        "schema_version": 1,
        "scope": "duplicity-chain-names-only",
        "full_sets": len(fulls),
        "incremental_sets": len(incs),
        "chains": len(chains),
        "encrypted_names_only": encrypted == {True} if encrypted else None,
        "unrecognized_names": ignored,
        "problems": dict(sorted(problems.items())),
        "restore_points": restore_points,
        "latest_restore_point": latest,
        "latest_age_hours": None if latest is None else round((now - _t(latest)).total_seconds() / 3600, 1),
        "note": "names only: proves nothing about decryptability or content; run a test restore",
        "migration_ready": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--listing", type=Path, help="File with one backup file name per line")
    src.add_argument("--dir", type=Path, help="Local backup directory (names are read, files are not)")
    args = parser.parse_args(argv)
    try:
        names = args.listing.read_text(encoding="utf-8").splitlines() if args.listing \
            else [p.name for p in args.dir.iterdir()]
    except OSError:
        print("Chain check failed: unreadable listing or directory.", file=sys.stderr)
        return 2
    result = analyze(names)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["latest_restore_point"] and not result["problems"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
