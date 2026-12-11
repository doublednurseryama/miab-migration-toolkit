"""Per-account credential policy for provisioning plans (private input, public defaults).

A policy file is private (it names accounts). Without one, every account
is a `human` account under DEFAULT_POLICY. Classes:

- human: forced password change on first login (mailcow `force_pw_update`),
  preserving the source hash for initial login when its scheme is
  lab-verified, otherwise a unique temporary credential generated at apply
  time and delivered out of band. In mailcow (source-read @ 4721f2e,
  2026-11b) force_pw_update only marks the web session: Dovecot-path logins
  (mailcowauth.php -> user_login, is_internal) for IMAP, POP3, SMTP and
  Sieve, and DAV/EAS through sogo-auth.php, still succeed. The UI, the API,
  SOGo (whose own login uses a random hash) and app-password creation are
  blocked until the change. So by default every per-service `*_access` flag
  that user_login checks is set to 0 until the change is confirmed
  (`credential_gate.py` reports when); still to be proven in a mailcow lab.
- service: no interactive enrolment. Credentials rotate in a coordinated
  change with every dependent system; a rotation plan reference is required
  before the account can leave `needs_decision`.
- shared: as service, or with `"mailcow_shared": true` on the class or the
  account a mailcow shared mailbox (`shared=1`): no login of its own, opened
  by group members (members still need a private mapping and verification).
"""
import copy
import fnmatch
import json
from pathlib import Path

CLASSES = ("human", "service", "shared")
GATED_PROTOCOLS = ("imap_access", "pop3_access", "smtp_access", "sieve_access", "dav_access", "eas_access")
DEFAULT_POLICY = {
    "default_class": "human",
    "classes": {
        "human": {"force_pw_update": True, "gate_protocols_until_changed": True,
                  "credential": "preserve_if_verified_else_temporary"},
        "service": {"force_pw_update": False, "gate_protocols_until_changed": False,
                    "credential": "coordinated_rotation"},
        "shared": {"force_pw_update": False, "gate_protocols_until_changed": False,
                   "credential": "coordinated_rotation"},
    },
    "accounts": {},
    "patterns": [],
}


class PolicyError(ValueError):
    pass


def load_policy(path=None):
    policy = copy.deepcopy(DEFAULT_POLICY)
    if path is None:
        return policy
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise PolicyError("policy must be a JSON object")
    for key in ("default_class",):
        if key in data:
            policy[key] = data[key]
    for name, overrides in (data.get("classes") or {}).items():
        if name not in CLASSES or not isinstance(overrides, dict):
            raise PolicyError("unknown class in policy")
        policy["classes"][name].update(overrides)
    accounts = data.get("accounts") or {}
    if not isinstance(accounts, dict):
        raise PolicyError("accounts must be an object")
    for address, entry in accounts.items():
        entry = {"class": entry} if isinstance(entry, str) else entry
        if not isinstance(entry, dict) or entry.get("class") not in CLASSES:
            raise PolicyError("invalid account entry")
        policy["accounts"][address.lower()] = entry
    for item in data.get("patterns") or []:
        if not isinstance(item, dict) or item.get("class") not in CLASSES or not item.get("match"):
            raise PolicyError("invalid pattern entry")
        policy["patterns"].append({"match": item["match"].lower(), "class": item["class"]})
    if policy["default_class"] not in CLASSES:
        raise PolicyError("invalid default class")
    return policy


def account_policy(policy, address):
    """Return (class name, merged settings, account entry) for one address."""
    address = address.lower()
    entry = policy["accounts"].get(address)
    if entry is None:
        for item in policy["patterns"]:
            if fnmatch.fnmatchcase(address, item["match"]):
                entry = {"class": item["class"]}
                break
    entry = entry or {"class": policy["default_class"]}
    return entry["class"], policy["classes"][entry["class"]], entry


def credential_plan(policy, address, scheme, verified_schemes, documented_schemes):
    """Decide the credential method for one mailbox.

    Returns (params, status, reason). Never sees or returns hash values,
    only the scheme label classified inside SQLite.
    """
    cls, settings, entry = account_policy(policy, address)
    params = {"account_class": cls,
              "force_pw_update": 1 if settings.get("force_pw_update") else 0}
    if cls == "shared" and (entry.get("mailcow_shared") or settings.get("mailcow_shared")):
        params.update({"credential": "mailcow_shared_no_login", "shared": 1, "force_pw_update": 0,
                       "password": "EMPTY_SHARED_MAILBOX_NO_LOGIN"})
        if entry.get("members_ref"):
            params["members_ref"] = "PRIVATE_REFERENCE_RECORDED"
            return params, "needs_verification", "shared_mailbox_members_unverified"
        return params, "needs_decision", "shared_mailbox_requires_member_mapping"
    if cls in ("service", "shared"):
        params["credential"] = "coordinated_rotation"
        params["password"] = "GENERATE_UNUSABLE_AT_APPLY_NEVER_STORED"
        if entry.get("rotation_plan_ref"):
            params["rotation_plan_ref"] = "PRIVATE_REFERENCE_RECORDED"
            return params, "needs_verification", "service_rotation_plan_unverified"
        return params, "needs_decision", "service_account_requires_coordinated_rotation"
    if scheme in verified_schemes:
        params["credential"] = "preserve_source_hash"
        status, reason = "proposed", None
    elif scheme in documented_schemes:
        params["credential"] = "preserve_source_hash"
        status, reason = "needs_verification", "hash_scheme_not_lab_verified"
    else:
        params["credential"] = "unique_temporary_credential"
        params["password"] = "GENERATE_UNIQUE_TEMPORARY_AT_APPLY_DELIVER_OUT_OF_BAND"
        status, reason = "proposed", "temporary_credential_for_unsupported_scheme"
        if not settings.get("force_pw_update"):
            status, reason = "needs_decision", "temporary_credential_without_forced_change"
    if settings.get("gate_protocols_until_changed") and params["force_pw_update"]:
        for proto in GATED_PROTOCOLS:
            params[proto] = 0
        params["protocol_gate"] = "enable_after_confirmed_password_change"
    return params, status, reason
