"""Snapshot consistency checks and run-manifest authentication (offline).

Source: SQLite `PRAGMA quick_check` on a read-only connection, and detection
of a hot rollback journal or a non-empty write-ahead log beside the copy
(either means the copy may not be a consistent point-in-time snapshot).

Target: how far apart the saved API responses were captured, from an
optional capture.json written by capture_target.py, otherwise from file
modification times, and the skew between source and target snapshots.

Manifests: optional HMAC-SHA256 over manifest.json with a private key file
(at least 32 bytes, not readable by group or others).
"""
from contextlib import closing
import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat

from target_inventory import ENDPOINTS

MIN_KEY_BYTES = 32


class ManifestKeyError(ValueError):
    pass


def source_snapshot(db):
    path = Path(db).resolve(strict=True)
    result = {"quick_check": "failed", "journal_present": False, "wal_nonempty": False}
    journal, wal = Path(str(path) + "-journal"), Path(str(path) + "-wal")
    result["journal_present"] = journal.exists()
    result["wal_nonempty"] = wal.exists() and wal.stat().st_size > 0
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as conn:
            rows = conn.execute("PRAGMA quick_check").fetchall()
        result["quick_check"] = "ok" if rows == [("ok",)] else "failed"
    except sqlite3.Error:
        result["quick_check"] = "failed"
    result["mtime"] = path.stat().st_mtime
    return result


def _parse_time(value):
    try:
        t = datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.timestamp() if t.tzinfo else None


def target_snapshot(api_dir):
    api_dir = Path(api_dir)
    capture = api_dir / "capture.json"
    times, source = [], "mtime"
    if capture.is_file():
        try:
            data = json.loads(capture.read_text(encoding="utf-8"))
            started, finished = _parse_time(data.get("started")), _parse_time(data.get("finished"))
        except (ValueError, AttributeError):
            started = finished = None
        if started is not None and finished is not None and finished >= started:
            return {"window_seconds": finished - started, "time_source": "capture_record",
                    "reference_time": finished}
        source = "mtime_capture_record_invalid"
    for filename in ENDPOINTS.values():
        path = api_dir / filename
        if path.is_file():
            times.append(path.stat().st_mtime)
    if not times:
        return {"window_seconds": None, "time_source": "none", "reference_time": None}
    return {"window_seconds": max(times) - min(times), "time_source": source, "reference_time": max(times)}


def snapshot_checks(db, api_dir, max_window=300, max_skew=900):
    """Return compatibility-style checks (aggregate only)."""
    checks = []
    src = source_snapshot(db)
    if src["quick_check"] != "ok" or src["journal_present"]:
        status = "blocker"
    elif src["wal_nonempty"]:
        status = "decision_required"
    else:
        status = "ok"
    checks.append({"check": "source_snapshot_consistency", "status": status,
                   "quick_check": src["quick_check"], "journal_present": src["journal_present"],
                   "wal_nonempty": src["wal_nonempty"],
                   "note": "copy users.sqlite with the SQLite backup API or while MIAB management is stopped"})
    tgt = target_snapshot(api_dir)
    window = tgt["window_seconds"]
    checks.append({"check": "target_snapshot_window",
                   "status": "unknown" if window is None else "decision_required" if window > max_window else "ok",
                   "window_seconds": None if window is None else round(window, 1),
                   "max_window_seconds": max_window, "time_source": tgt["time_source"]})
    if tgt["reference_time"] is None:
        checks.append({"check": "source_target_skew", "status": "unknown"})
    else:
        skew = abs(tgt["reference_time"] - src["mtime"])
        checks.append({"check": "source_target_skew", "status": "decision_required" if skew > max_skew else "ok",
                       "skew_seconds": round(skew, 1), "max_skew_seconds": max_skew})
    return checks


def load_key(path):
    path = Path(path)
    st = path.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ManifestKeyError("manifest key must be a regular file")
    if st.st_mode & 0o077:
        raise ManifestKeyError("manifest key must not be readable by group or others")
    key = path.read_bytes().strip()
    if len(key) < MIN_KEY_BYTES:
        raise ManifestKeyError("manifest key too short")
    return key


def sign(key, data):
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def verify(key, data, signature):
    return hmac.compare_digest(sign(key, data), signature.strip())
