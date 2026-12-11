"""Capture a mailcow target snapshot with read-only GET requests (operator-run).

Issues only the five GET requests that target_inventory.py reads, using an
API key read from a private file (never a command-line argument), and
writes each response plus capture.json (start/finish times) into a NEW
private directory (0700, files 0600, refused inside a Git worktree). Use a
read-only API key. HTTPS is required except for an explicitly allowed
loopback test server.
"""
import argparse
import datetime
import json
import os
from pathlib import Path
import stat
import sys
import urllib.parse
import urllib.request

from plan import PlanRefused, _inside_git_worktree
from target_inventory import ENDPOINTS

PATHS = {
    "version": "/api/v1/get/status/version",
    "domains": "/api/v1/get/domain/all",
    "mailboxes": "/api/v1/get/mailbox/all",
    "aliases": "/api/v1/get/alias/all",
    "alias_domains": "/api/v1/get/alias-domain/all",
}
MAX_BYTES = 64 * 1024 * 1024


class CaptureError(Exception):
    pass


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def read_api_key(path):
    st = Path(path).stat()
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
        raise CaptureError("API key file must be a regular file readable only by its owner")
    key = Path(path).read_text(encoding="utf-8").strip()
    if not key or any(c in key for c in "\r\n"):
        raise CaptureError("API key file is empty or malformed")
    return key


def check_base_url(url, allow_loopback_http=False):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return url.rstrip("/")
    if allow_loopback_http and parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost", "::1"):
        return url.rstrip("/")
    raise CaptureError("base URL must be https (http only for an allowed loopback test server)")


def capture(base_url, api_key, out_dir, timeout=30, opener=urllib.request.urlopen):
    out = Path(out_dir).absolute()
    if _inside_git_worktree(out / "x"):
        raise PlanRefused("refusing to write a target snapshot inside a Git worktree")
    out.mkdir(mode=0o700)
    os.chmod(out, 0o700)
    started = _now()
    for name, path in PATHS.items():
        req = urllib.request.Request(base_url + path, method="GET",
                                     headers={"X-API-Key": api_key, "Accept": "application/json"})
        with opener(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise CaptureError("unexpected HTTP status")
            body = resp.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise CaptureError("response too large")
        json.loads(body)  # must be JSON; content is not interpreted here
        fd = os.open(out / ENDPOINTS[name], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(body)
    record = {"started": started, "finished": _now(), "endpoints": sorted(PATHS), "method": "GET"}
    fd = os.open(out / "capture.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2)
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base-url", required=True, help="https://<mailcow host>")
    parser.add_argument("--api-key-file", required=True, type=Path, help="File holding a READ-ONLY API key (0600)")
    parser.add_argument("--out", required=True, type=Path, help="New private snapshot directory")
    parser.add_argument("--allow-loopback-http", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        base = check_base_url(args.base_url, args.allow_loopback_http)
        record = capture(base, read_api_key(args.api_key_file), args.out)
    except (CaptureError, PlanRefused) as exc:
        print(f"Capture refused: {exc}.", file=sys.stderr)
        return 3
    except FileExistsError:
        print("Capture refused: output directory already exists.", file=sys.stderr)
        return 3
    except (OSError, ValueError):
        print("Capture failed: request, response or output error.", file=sys.stderr)
        return 2
    print(json.dumps({"captured_endpoints": len(record["endpoints"]), "started": record["started"],
                      "finished": record["finished"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
