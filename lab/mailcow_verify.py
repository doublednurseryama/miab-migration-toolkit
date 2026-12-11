"""Run mailcow's own password verifier (PHP) against synthetic hashes, without vendoring it.

mailcow verifies mailbox passwords for every login path (UI, Dovecot via
mailcowauth.php, DAV/EAS via sogo-auth.php) with `verify_hash()` in
data/web/inc/functions.inc.php. This fetches that file at a pinned commit,
extracts `verify_salted_hash()` and `verify_hash()` (they use only PHP
built-ins), and runs them with php-cli. The hash and password go to PHP on
stdin, never as arguments. mailcow is GPL-3.0; nothing is copied into this
repository.
"""
import json
from pathlib import Path
import shutil
import subprocess
import urllib.request

MAILCOW_COMMIT = "4721f2e7060e2bec35f1d8c2d32683d49ea78760"  # tag 2026-11b
SOURCE_URL = ("https://raw.githubusercontent.com/mailcow/mailcow-dockerized/"
              f"{MAILCOW_COMMIT}/data/web/inc/functions.inc.php")
FUNCTIONS = ("verify_salted_hash", "verify_hash")


def php_available():
    return shutil.which("php") is not None


def extract(source, name):
    start = source.index(f"function {name}(")
    depth, i = 0, source.index("{", start)
    while True:
        ch = source[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[start:i + 1]
        i += 1


def build_verifier(directory, source_text=None):
    if source_text is None:
        with urllib.request.urlopen(SOURCE_URL, timeout=30) as r:  # pinned commit, public source
            source_text = r.read().decode("utf-8")
    body = "\n\n".join(extract(source_text, n) for n in FUNCTIONS)
    script = Path(directory) / "mailcow_verify.php"
    script.write_text("<?php\n" + body + """

$in = json_decode(stream_get_contents(STDIN), true);
echo verify_hash($in['hash'], $in['password']) ? "1" : "0";
""")
    return script


def verify(script, hash_value, password):
    r = subprocess.run(["php", "-n", str(script)], input=json.dumps({"hash": hash_value, "password": password}),
                       capture_output=True, text=True, timeout=30)
    if r.returncode != 0 or r.stdout not in ("0", "1"):
        raise RuntimeError("php verifier failed")
    return r.stdout == "1"
