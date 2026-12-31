"""Dry-run MIAB -> mailcow provisioning plan (offline; never executes anything).

Builds an ordered, dependency-linked list of proposed mailcow API actions
from a source users.sqlite snapshot and a saved target API snapshot. The
plan contains account identities, so it is written only to a new private
file (mode 0600, outside any Git worktree). Standard output carries an
aggregate summary only. No passwords or hashes are read or written.

Target semantics (mailcow openapi.yaml): add/domain maxquota/defquota in
MiB and non-zero; add/mailbox quota in MiB, 0 = unlimited (needs the
unlimited_quota ACL), active 2 = login disabled but mail accepted; the API
accepts plaintext passwords only, so hash import is a separate,
unverified step; alias goto is comma separated; "@domain" is a catch-all;
an alias domain maps the same local part to its target domain.
"""
import argparse
from collections import Counter
import datetime
import hashlib
import json
import math
import os
import re
from pathlib import Path
import sqlite3
import sys

from compat import compare
import compat
from compat import MAILCOW_DOC_VERIFY
from inventory import UnsupportedSchema, _domain, source_facts
from policy import PolicyError, credential_plan, load_policy
from target_inventory import ENDPOINTS, alias_domain_matches, target_facts

PLAN_SCHEMA = 1
MIB = 1024 ** 2
STAGED_ACTIVE = 2  # proposal: login disabled until credentials are resolved
# REQUIRED on every add/domain. SOGo builds its per-domain user sources only at container start, and
# add/domain restarts it only with restart_sogo=1 (default 0; openapi.yaml "SOGo sees the new domain only
# after a restart"). Without it, DAV and ActiveSync answer 403 even for correct passwords (lab runs
# 48844887560 and 48845801751; fixed in 48846462031, docs/MAILCOW-LAB.md).
RESTART_SOGO = 1


SEVERITY = ("proposed", "exists_skip", "needs_verification", "needs_decision", "conflict", "blocked")
DOMAIN_INPUT_KEYS = ("maxquota_mib", "defquota_mib", "quota_mib", "mailboxes", "aliases")


class PlanRefused(Exception):
    pass


class InputError(ValueError):
    pass


def load_inputs(path=None):
    """Private operator inputs: {"domains": {name: {maxquota_mib, defquota_mib, quota_mib, mailboxes, aliases}},
    "sender_acl_remove": [{"mailbox": ..., "entry": ...}], "allow_unlimited_quota": [domain],
    "alias_routes": [snapshot-bound route decisions]}. Optional lists are explicit owner approvals.
    Without them, preserve existing permissions, quota guards and configured-only alias behavior."""
    if path is None:
        return {"domains": {}, "sender_acl_remove": []}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    domains = data.get("domains") if isinstance(data, dict) else None
    if not isinstance(domains, dict):
        raise InputError("inputs need a domains object")
    clean = {}
    for name, limits in domains.items():
        if not isinstance(limits, dict) or not all(
                isinstance(limits.get(k), int) and not isinstance(limits.get(k), bool) and limits[k] > 0
                for k in DOMAIN_INPUT_KEYS):
            raise InputError("each domain needs positive integer limits")
        if not limits["defquota_mib"] <= limits["maxquota_mib"] <= limits["quota_mib"]:
            raise InputError("need defquota_mib <= maxquota_mib <= quota_mib")
        clean[name.lower()] = {k: limits[k] for k in DOMAIN_INPUT_KEYS}
    removals = data.get("sender_acl_remove", [])
    if not isinstance(removals, list) or not all(
            isinstance(r, dict) and set(r) == {"mailbox", "entry"}
            and all(isinstance(v, str) and v.strip() for v in r.values()) for r in removals):
        raise InputError("sender_acl_remove must be a list of {mailbox, entry}")
    approvals = _route_inputs(data)
    return {"domains": clean,
            "sender_acl_remove": [{k: v.strip().lower() for k, v in r.items()} for r in removals],
            **approvals}


def _worse(a, b):
    return a if SEVERITY.index(a[0]) >= SEVERITY.index(b[0]) else b


def _fingerprint(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _snapshot_fingerprints(db, api_dir):
    prints = {"source_db": _fingerprint(db)}
    for name, filename in ENDPOINTS.items():
        path = Path(api_dir) / filename
        prints[f"target_{name}"] = _fingerprint(path) if path.is_file() else None
    return prints


def _dests(destination):
    return [d.strip().lower() for d in (destination or "").split(",") if d.strip()]


def _route_inputs(data):
    """Validate explicit owner decisions; no source identity is included in errors."""
    domains = data.get("allow_unlimited_quota", [])
    if not isinstance(domains, list) or not all(
            isinstance(d, str) and re.fullmatch(r"[a-zA-Z0-9.-]+", d) for d in domains):
        raise InputError("allow_unlimited_quota must be a list of domain names")
    domains = [d.lower() for d in domains]
    if len(set(domains)) != len(domains):
        raise InputError("duplicate unlimited quota approval")
    routes = data.get("alias_routes", [])
    if not isinstance(routes, list):
        raise InputError("alias_routes must be a list")
    clean, seen = [], set()

    def address(value):
        if not isinstance(value, str) or not re.fullmatch(r"[^\s@,]+@[^\s@,]+", value):
            raise InputError("alias routes require ordinary email addresses")
        return value.lower()

    def addresses(values):
        if not isinstance(values, list) or not values:
            raise InputError("alias route destinations must be nonempty lists")
        result = [address(v) for v in values]
        if len(set(result)) != len(result):
            raise InputError("duplicate alias route destination")
        return result

    for r in routes:
        if (not isinstance(r, dict) or set(r) !=
                {"source_kind", "source", "expected_destinations", "destinations"}
                or r["source_kind"] not in ("configured", "automatic")):
            raise InputError("invalid alias route approval")
        source = address(r["source"])
        if source in seen:
            raise InputError("duplicate alias route approval")
        seen.add(source)
        clean.append({"source_kind": r["source_kind"], "source": source,
                      "expected_destinations": addresses(r["expected_destinations"]),
                      "destinations": addresses(r["destinations"])})
    quotas = data.get("unlimited_to_finite_mib", {})
    if not isinstance(quotas, dict):
        raise InputError("finite quota approvals must be an object")
    finite = {}
    for user, quota in quotas.items():
        user = address(user)
        if user in finite or not isinstance(quota, int) or isinstance(quota, bool) or quota <= 0:
            raise InputError("finite quota approvals need unique accounts and positive integer MiB")
        if _domain(user) in domains:
            raise InputError("finite and unlimited quota approvals overlap")
        finite[user] = quota
    resume = data.get("resume_empty_domain")
    if resume is not None and (not isinstance(resume, str)
                               or not re.fullmatch(r"[a-zA-Z0-9.-]+", resume)):
        raise InputError("resume_empty_domain must name one domain")
    result = {"allow_unlimited_quota": domains, "alias_routes": clean,
              "unlimited_to_finite_mib": finite}
    if resume is not None:
        result["resume_empty_domain"] = resume.lower()
    return result


def _approved_source(src, approvals):
    """Apply approved snapshot-bound overrides to a copy, never the source DB."""
    configured = list(src["aliases"])
    automatic = list(src["auto_aliases"])
    auto_sources = set()
    for route in approvals["alias_routes"]:
        source = route["source"]
        rows = configured if route["source_kind"] == "configured" else automatic
        matches = [(i, row) for i, row in enumerate(rows)
                   if (row[0] or "").strip().lower() == source]
        if len(matches) != 1:
            raise InputError("alias approval must identify exactly one snapshot row")
        i, row = matches[0]
        if set(_dests(row[1])) != set(route["expected_destinations"]):
            raise InputError("alias approval does not match snapshot destinations")
        replacement = (source, ",".join(route["destinations"]), row[2])
        if route["source_kind"] == "configured":
            configured[i] = replacement
        else:
            if any((r[0] or "").strip().lower() == source for r in configured):
                raise InputError("automatic route overlaps a configured alias")
            configured.append(replacement)
            auto_sources.add(source)
    users = dict(src["users"])
    for user, quota in approvals["unlimited_to_finite_mib"].items():
        if users.get(user, (None,))[0] != "unlimited":
            raise InputError("finite quota approval requires a source unlimited mailbox")
        users[user] = ("megabytes", quota * MIB)
    return dict(src, aliases=configured, users=users), auto_sources


def _ordered_aliases(rows):
    """Destinations before forwarding aliases; unresolved cycles fail closed."""
    pending = {row[0]: row for row in rows}
    if len(pending) != len(rows):
        raise InputError("duplicate normalized alias sources")
    while pending:
        ready = sorted(s for s, (_, dests, _) in pending.items()
                       if not any(d in pending for d in dests))
        if not ready:
            for s in sorted(pending):
                yield pending[s], True
            return
        for s in ready:
            yield pending.pop(s), False


def _senders(value):
    if value is None:
        return None
    parts = [p.strip().lower() for p in str(value).replace("\n", ",").split(",") if p.strip()]
    return parts or None


def _quota_mib(cls, size):
    """Return (mib, issue). mailcow mailbox quota is whole MiB; 0 = unlimited."""
    if cls == "unlimited":
        return 0, None
    if cls in ("megabytes", "gigabytes"):
        return size // MIB, None
    if cls == "bare_bytes":
        return max(1, math.ceil(size / MIB)), "bare_bytes_rounded_up"
    return None, f"quota_{cls}"


class Planner:
    def __init__(self, src, tgt, domains=None, accounts=None, policy=None, inputs=None):
        approvals = _route_inputs(inputs or {})
        self.src, self.automatic_routes = _approved_source(src, approvals)
        self.tgt = tgt
        self.policy = policy or load_policy()
        self.inputs = dict({"domains": {}, "sender_acl_remove": []}, **(inputs or {}))
        self.inputs.update(approvals)
        self.sender_acl_review = []
        self.actions, self.index = [], {}
        self.domains_filter = {d.lower() for d in domains or []}
        self.accounts_filter = {a.lower() for a in accounts or []}

    def add(self, op, obj, params=None, requires=(), status="proposed", reason=None):
        key = (op, obj)
        if key in self.index:
            return self.index[key]
        action = {"id": len(self.actions) + 1, "op": op, "object": obj, "status": status,
                  "params": params or {}, "requires": sorted(set(r for r in requires if r))}
        if reason:
            action["reason"] = reason
        self.actions.append(action)
        self.index[key] = action["id"]
        return action["id"]

    @staticmethod
    def _covers(acl, address):
        return address in acl or "*" in acl or f"@{_domain(address)}" in acl

    def _sender_acl(self, sender, alias, alias_id, users, t_mailboxes, mailbox_ids):
        """Grant `sender` send-as for `alias` (MIAB permitted_senders). Lab P10: mailcow's sender_acl
        replaces the whole list, so the apply is a union that keeps every existing entry."""
        obj = f"{sender}|{alias}"
        if sender not in users:
            self.add("edit_mailbox_sender_acl", obj, status="needs_decision",
                     reason="permitted_sender_not_a_source_mailbox")
            return
        acl = (t_mailboxes.get(sender) or {}).get("sender_acl") if sender in t_mailboxes else frozenset()
        if acl is None:
            self.add("edit_mailbox_sender_acl", obj, {"mailbox": sender, "add_sender_acl": alias,
                                                       "apply": "union_preserve_existing"},
                     [alias_id, mailbox_ids.get(sender)], status="needs_verification",
                     reason="target_sender_acl_unknown")
        elif self._covers(acl, alias):
            self.add("edit_mailbox_sender_acl", obj, status="exists_skip", reason="already_permitted_on_target")
        else:
            self.add("edit_mailbox_sender_acl", obj, {"mailbox": sender, "add_sender_acl": alias,
                                                       "apply": "union_preserve_existing"},
                     [alias_id, mailbox_ids.get(sender)])

    def _sender_acl_drift(self, sel_users, t_mailboxes, sel_aliases):
        """Target send-as entries the source does not explain. Kept unless the operator inputs approve
        their removal (sender_acl_remove); never removed on the planner's own initiative."""
        expected = {}
        for source, _, senders in sel_aliases:
            for sender in senders or []:
                expected.setdefault(sender, set()).add(source)
        approved = {(r["mailbox"], r["entry"]) for r in self.inputs.get("sender_acl_remove", [])}
        for user in sorted(sel_users):
            acl = (t_mailboxes.get(user) or {}).get("sender_acl") if user in t_mailboxes else None
            if user in t_mailboxes and acl is None:
                self.sender_acl_review.append({"mailbox": user, "finding": "target_sender_acl_unknown"})
                continue
            for entry in sorted((acl or frozenset()) - expected.get(user, set())):
                if (user, entry) in approved:
                    self.add("remove_mailbox_sender_acl", f"{user}|{entry}",
                             {"mailbox": user, "remove_sender_acl": entry, "apply": "read_remove_write"},
                             status="proposed", reason="operator_approved_removal")
                    decision = "remove_approved"
                else:
                    decision = "preserve"
                self.sender_acl_review.append({"mailbox": user, "entry": entry,
                                               "finding": "target_only_permission", "decision": decision})
        for user, entry in sorted(approved):
            if user not in sel_users or entry not in ((t_mailboxes.get(user) or {}).get("sender_acl") or ()):
                self.sender_acl_review.append({"mailbox": user, "entry": entry,
                                               "finding": "approved_removal_not_present", "decision": "none"})

    def selected(self, address):
        if not self.domains_filter and not self.accounts_filter:
            return True
        return address in self.accounts_filter or _domain(address) in self.domains_filter

    def build(self):
        users, tgt = self.src["users"], self.tgt
        t_domains = tgt["domains"] or {}
        t_mailboxes = tgt["mailboxes"] or {}
        t_aliases = tgt["aliases"] or {}
        t_alias_domains = tgt["alias_domains"] or {}
        sel_users = {u: q for u, q in users.items() if self.selected(u)}
        aliases = [(s.strip().lower(), _dests(d), _senders(p))
                   for s, d, p in self.src["aliases"] if s]
        def wanted(source, dests):
            if self.selected(source):
                return True
            if source.startswith("@"):
                # Domain-level rows follow their own domain, or the domain an alias domain targets.
                return source[1:] in self.domains_filter or (
                    len(dests) == 1 and dests[0].startswith("@") and dests[0][1:] in self.domains_filter)
            return False
        sel_aliases = [a for a in aliases if wanted(a[0], a[1])]
        domain_aliases = {s[1:]: d[0][1:] for s, d, _ in sel_aliases
                          if s.startswith("@") and len(d) == 1 and d[0].startswith("@")}
        needed = {_domain(u) for u in sel_users} | {
            _domain(s) or s[1:] for s, d, _ in sel_aliases
            if s[1:] not in domain_aliases and not (s.startswith("@") and d and all(x.startswith("@") for x in d))}
        needed.discard("")
        overrides = self.inputs["unlimited_to_finite_mib"]
        resume = self.inputs.get("resume_empty_domain")
        if resume is not None:
            if (any(v != "ok" for v in tgt["endpoint_status"].values())
                    or tgt["malformed_records"] or tgt["missing_fields"]
                    or self.domains_filter != {resume} or self.accounts_filter or needed != {resume}
                    or resume not in t_domains or resume in t_alias_domains
                    or resume not in self.inputs["domains"]
                    or any(_domain(u) == resume for u in t_mailboxes)
                    or any(_domain(a) == resume or any(_domain(d) == resume for d in row["goto"])
                           for a, row in t_aliases.items())
                    or any(row["target_domain"] == resume for row in t_alias_domains.values())
                    or t_domains[resume]["active"] != 1
                    or t_domains[resume]["max_quota_for_mbox"] != self.inputs["domains"][resume]["maxquota_mib"] * MIB):
                raise InputError("recovery requires one explicitly selected matching empty domain")
            if not sel_users or set(overrides) != set(sel_users):
                raise InputError("recovery requires explicit finite quotas for every selected mailbox")
        if set(overrides) - set(sel_users):
            raise InputError("finite quota approval refers to an unselected mailbox")
        for dom in {_domain(u) for u in overrides}:
            # A matching empty existing domain requires the separate explicit recovery decision.
            if (dom in t_domains and dom != resume) or dom in t_alias_domains or dom not in self.inputs["domains"]:
                raise InputError("finite quota approval requires explicit new-domain limits")
            limits = self.inputs["domains"][dom]
            members = [q for u, q in sel_users.items() if _domain(u) == dom]
            quotas = [_quota_mib(*q)[0] for q in members]
            if any(q is None or q <= 0 for q in quotas):
                raise InputError("finite quota domain must have finite quotas for all selected mailboxes")
            if len(quotas) > limits["mailboxes"] or sum(quotas) > limits["quota_mib"]:
                raise InputError("finite quota domain allocation exceeds approved limits")

        domain_ids = {}
        for dom in sorted(needed):
            if dom in t_domains:
                if dom == resume:
                    lim = self.inputs["domains"][dom]
                    domain_ids[dom] = self.add("create_domain", dom, {
                        "domain": dom, "active": 1, "maxquota": lim["maxquota_mib"],
                        "defquota": lim["defquota_mib"], "quota": lim["quota_mib"],
                        "mailboxes": lim["mailboxes"], "aliases": lim["aliases"],
                        "restart_sogo": RESTART_SOGO}, status="exists_skip",
                        reason="approved_empty_domain_recovery")
                else:
                    domain_ids[dom] = self.add("create_domain", dom, status="exists_skip")
            elif dom in t_alias_domains:
                domain_ids[dom] = self.add("create_domain", dom, status="conflict",
                                           reason="exists_on_target_as_alias_domain")
            elif dom in self.inputs["domains"]:
                lim = self.inputs["domains"][dom]
                domain_ids[dom] = self.add("create_domain", dom, {
                    "domain": dom, "active": 1, "maxquota": lim["maxquota_mib"],
                    "defquota": lim["defquota_mib"], "quota": lim["quota_mib"],
                    "mailboxes": lim["mailboxes"], "aliases": lim["aliases"], "restart_sogo": RESTART_SOGO})
            else:
                domain_ids[dom] = self.add("create_domain", dom, {
                    "domain": dom, "active": 1,
                    "maxquota": "OPERATOR_INPUT_MIB", "defquota": "OPERATOR_INPUT_MIB",
                    "quota": "OPERATOR_INPUT_MIB", "mailboxes": "OPERATOR_INPUT",
                    "aliases": "OPERATOR_INPUT", "restart_sogo": RESTART_SOGO},
                    status="needs_decision", reason="needs_operator_limits")

        for alias_dom, target_dom in sorted(domain_aliases.items()):
            existing = t_alias_domains.get(alias_dom)
            if target_dom not in domain_ids:
                if target_dom in t_domains:
                    domain_ids[target_dom] = self.add("create_domain", target_dom, status="exists_skip")
                else:
                    domain_ids[target_dom] = self.add("create_domain", target_dom, status="blocked",
                                                      reason="target_domain_not_selected")
            req = domain_ids[target_dom]
            if existing is not None:
                if alias_domain_matches(existing, target_dom):
                    self.add("create_alias_domain", alias_dom, status="exists_skip")
                else:
                    reason = ("alias_domain_points_elsewhere_on_target"
                              if existing.get("target_domain") != target_dom
                              else "alias_domain_active_state_differs")
                    self.add("create_alias_domain", alias_dom, status="conflict", reason=reason)
            elif alias_dom in t_domains or alias_dom in needed:
                self.add("create_alias_domain", alias_dom, status="conflict",
                         reason="alias_domain_name_is_a_mailbox_domain")
            else:
                self.add("create_alias_domain", alias_dom,
                         {"alias_domain": alias_dom, "target_domain": target_dom, "active": 1},
                         requires=[req])

        mailbox_ids = {}
        for user, (cls, size) in sorted(sel_users.items()):
            local, dom = user.rsplit("@", 1)
            req = [domain_ids.get(dom)]
            if user in t_mailboxes:
                mib, _ = _quota_mib(cls, size)
                tq = t_mailboxes[user].get("quota")
                if mib is not None and tq is not None and tq != mib * MIB:
                    mailbox_ids[user] = self.add("create_mailbox", user, status="needs_decision",
                                                 reason="existing_mailbox_quota_differs")
                else:
                    mailbox_ids[user] = self.add("create_mailbox", user, status="exists_skip",
                                                 reason="already_on_target_decide_sync_strategy")
                continue
            if user in t_aliases:
                mailbox_ids[user] = self.add("create_mailbox", user, status="conflict",
                                             reason="address_is_target_alias")
                continue
            mib, issue = _quota_mib(cls, size)
            limit = (t_domains.get(dom) or {}).get("max_quota_for_mbox")
            if limit is None and dom in self.inputs["domains"]:
                limit = self.inputs["domains"][dom]["maxquota_mib"] * MIB
            quota_state = ("proposed", None)
            if mib is None:
                quota_state = ("needs_decision", issue)
            elif limit and ((mib == 0 and dom not in self.inputs["allow_unlimited_quota"])
                            or mib * MIB > limit):
                quota_state = ("needs_decision", "quota_exceeds_target_domain_limit")
            elif issue:
                quota_state = ("needs_decision", issue)
            cred, cstatus, creason = credential_plan(
                self.policy, user, self.src.get("schemes", {}).get(user, "unknown"),
                compat.VERIFIED_IMPORT_SCHEMES, MAILCOW_DOC_VERIFY)
            status, reason = _worse(quota_state, (cstatus, creason))
            params = {"local_part": local, "domain": dom, "quota": mib, "active": STAGED_ACTIVE,
                      "password": "SOURCE_HASH_AT_APPLY_NEVER_IN_PLAN", **cred}
            if mib == 0:
                params["requires_acl"] = "unlimited_quota"
            mailbox_ids[user] = self.add("create_mailbox", user, params, req, status, reason)

        alias_rows = [a for a in sel_aliases if a[0][1:] not in domain_aliases]
        selected_aliases = {a[0] for a in alias_rows}
        source_aliases = {a[0] for a in aliases}
        alias_ids = {}
        approved_sources = {r["source"] for r in self.inputs["alias_routes"]}
        for (source, dests, senders), cyclic in _ordered_aliases(alias_rows):
            if cyclic:
                alias_ids[source] = self.add("create_alias", source, status="needs_decision",
                                             reason="alias_route_cycle_or_dependency_on_cycle")
                continue
            dom = _domain(source) or source[1:]
            if source.startswith("@") and any(d.startswith("@") for d in dests):
                alias_ids[source] = self.add("create_alias", source, status="needs_decision",
                                             reason="multi_target_domain_alias_unsupported")
                continue
            if not dests:
                alias_ids[source] = self.add("create_alias", source, status="needs_decision",
                                             reason="empty_destination")
                continue
            reqs = [domain_ids.get(dom)] + [mailbox_ids.get(d) for d in dests]
            reqs += [alias_ids.get(d) for d in dests]
            if any(d in source_aliases and d not in selected_aliases for d in dests):
                alias_ids[source] = self.add("create_alias", source, requires=reqs,
                                             status="needs_decision", reason="alias_destination_not_selected")
                continue
            if source in approved_sources:
                if any(d in users and d not in mailbox_ids and d not in t_mailboxes for d in dests):
                    alias_ids[source] = self.add("create_alias", source, requires=reqs,
                                                 status="needs_decision", reason="mailbox_destination_not_selected")
                    continue
            existing = t_aliases.get(source)
            want_sender = 1 if senders is None and source not in self.automatic_routes else 0
            if source in users or source in t_mailboxes:
                alias_ids[source] = self.add("create_alias", source, status="needs_decision",
                                             reason="alias_address_is_a_mailbox")
                continue
            if existing is not None:
                if existing.get("goto") != frozenset(dests):
                    alias_id = self.add("create_alias", source, status="conflict", reason="target_alias_differs")
                elif existing.get("active") != 1:
                    alias_id = self.add("create_alias", source, status="conflict",
                                        reason="target_alias_active_state_differs")
                elif existing.get("sender_allowed") is None:
                    alias_id = self.add("create_alias", source, status="needs_verification",
                                        reason="target_alias_sender_setting_unknown")
                elif existing.get("sender_allowed") != want_sender:
                    alias_id = self.add("create_alias", source, status="conflict",
                                        reason="target_alias_sender_differs")
                else:
                    alias_id = self.add("create_alias", source, requires=[alias_ids.get(d) for d in dests],
                                        status="exists_skip",
                                        reason="already_target_alias")
            else:
                params = {"address": source, "goto": ",".join(dests), "active": 1,
                          "sender_allowed": want_sender}
                alias_id = self.add("create_alias", source, params, reqs)
            alias_ids[source] = alias_id
            for sender in senders or []:
                self._sender_acl(sender, source, alias_id, users, t_mailboxes, mailbox_ids)
        self._sender_acl_drift(sel_users, t_mailboxes, sel_aliases)

        # Propagate: an action is blocked when anything it requires cannot proceed.
        by_id = {a["id"]: a for a in self.actions}
        ok = {"proposed", "exists_skip", "needs_verification"}
        changed = True
        while changed:
            changed = False
            for a in self.actions:
                if a["status"] in ok and any(by_id[r]["status"] not in ok for r in a["requires"]):
                    a["status"], a["reason"] = "blocked", "dependency_not_ready"
                    changed = True
        return self.actions


def validate_plan(plan):
    """Structural and status readiness of a plan. Returns {"ready", "problems"} (counts only)."""
    problems = {}
    bump = lambda k, n=1: problems.__setitem__(k, problems.get(k, 0) + n)
    actions = plan.get("actions", [])
    ids = [a.get("id") for a in actions]
    if len(set(ids)) != len(ids):
        bump("duplicate_action_ids")
    known = set(ids)
    edges = {}
    for a in actions:
        reqs = a.get("requires", [])
        edges[a.get("id")] = reqs
        for r in reqs:
            if r not in known:
                bump("dangling_dependency")
            elif r >= a.get("id", 0):
                bump("dependency_not_before_dependent")
        if a.get("status") not in SEVERITY:
            bump("unknown_status")
        elif a["status"] not in ("proposed", "exists_skip"):
            bump(f"actions_{a['status']}")
        if any(isinstance(v, str) and v.startswith("OPERATOR_INPUT") for v in a.get("params", {}).values()):
            bump("unresolved_operator_input")
    # Cycle detection (Kahn), independent of id ordering.
    indegree = {i: 0 for i in known}
    for i, reqs in edges.items():
        indegree[i] = sum(1 for r in reqs if r in known)
    dependents = {}
    for i, reqs in edges.items():
        for r in reqs:
            dependents.setdefault(r, []).append(i)
    queue = [i for i, d in indegree.items() if d == 0]
    seen = 0
    while queue:
        i = queue.pop()
        seen += 1
        for j in dependents.get(i, []):
            indegree[j] -= 1
            if indegree[j] == 0:
                queue.append(j)
    if seen != len(known):
        bump("dependency_cycle")
    if plan.get("plan_blockers"):
        bump("plan_blockers", len(plan["plan_blockers"]))
    snaps = plan.get("snapshots", {})
    if not snaps.get("source_db") or any(v is None for k, v in snaps.items() if k.startswith("target_")):
        bump("incomplete_snapshot_fingerprints")
    return {"ready": not problems, "problems": dict(sorted(problems.items()))}


def build_plan(db, api_dir, domains=None, accounts=None, now=None, policy=None, inputs=None):
    src, tgt = source_facts(db), target_facts(api_dir)
    planner = Planner(src, tgt, domains, accounts, policy, inputs)
    actions = planner.build()
    checks = compare(planner.src, tgt)
    blockers = [c["check"] for c in checks if c["status"] == "blocker"]
    unknown_target = [n for n, s in tgt["endpoint_status"].items() if s != "ok"]
    counts = {}
    for a in actions:
        counts.setdefault(a["op"], {}).setdefault(a["status"], 0)
        counts[a["op"]][a["status"]] += 1
    plan = {
        "plan_schema": PLAN_SCHEMA,
        "kind": "dry-run-provisioning-plan",
        "created": (now or datetime.datetime.now(datetime.timezone.utc)).isoformat(timespec="seconds"),
        "executable": False,
        "selection": {"domains": sorted(d.lower() for d in domains or []),
                      "accounts": sorted(a.lower() for a in accounts or [])},
        "snapshots": _snapshot_fingerprints(db, api_dir),
        "plan_blockers": blockers + [f"target_endpoint_{n}_not_ok" for n in unknown_target],
        "actions": actions,
        "action_counts": counts,
        "sender_acl_review": planner.sender_acl_review,
        "owner_approvals": {k: planner.inputs[k] for k in
                            ("allow_unlimited_quota", "alias_routes", "unlimited_to_finite_mib", "resume_empty_domain")
                            if k in planner.inputs},
        "notes": [
            "Dry run only: no apply step exists. Review every action.",
            "Passwords: mailcow API takes plaintext only; hash import is a separate unverified step.",
            "Staged mailboxes use active=2 (login disabled, mail accepted) as a proposal.",
            "force_pw_update blocks only the mailcow UI/API/SOGo (source-read @ 4721f2e); IMAP, POP3, "
            "SMTP, Sieve, DAV and EAS stay open unless gated, so they start at 0 until the change is "
            "confirmed (credential_gate.py). Lab verification pending.",
            "Re-plan if any snapshot fingerprint changes.",
        ],
    }
    plan["readiness"] = validate_plan(plan)
    return plan


def summary(plan):
    return {"plan_schema": plan["plan_schema"], "kind": plan["kind"], "executable": False,
            "selection_sizes": {k: len(v) for k, v in plan["selection"].items()},
            "plan_blockers": plan["plan_blockers"], "action_counts": plan["action_counts"],
            "sender_acl_review_counts": dict(sorted(Counter(
                f"{r['finding']}:{r.get('decision', '-')}" for r in plan.get("sender_acl_review", [])).items())),
            "readiness": plan["readiness"]}


def _inside_git_worktree(path):
    for parent in [path.parent, *path.parent.parents]:
        if (parent / ".git").exists():
            return True
    return False


def write_private(plan, out):
    out = Path(out).absolute()
    if _inside_git_worktree(out):
        raise PlanRefused("refusing to write an identity-bearing plan inside a Git worktree")
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=2, sort_keys=True)
        f.write("\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--api-dir", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path,
                        help="New private file for the full plan (0600; not in a Git worktree)")
    parser.add_argument("--domain", action="append", help="Limit to a domain (repeatable)")
    parser.add_argument("--account", action="append", help="Limit to an account (repeatable)")
    parser.add_argument("--policy", type=Path, help="Private account policy JSON (see policy.py)")
    parser.add_argument("--inputs", type=Path, help="Private operator inputs JSON (domain limits)")
    args = parser.parse_args(argv)
    if not args.api_dir.is_dir():
        print("Plan failed: snapshot directory unavailable.", file=sys.stderr)
        return 2
    try:
        plan = build_plan(args.db, args.api_dir, args.domain, args.account,
                          policy=load_policy(args.policy), inputs=load_inputs(args.inputs))
        write_private(plan, args.out)
    except PlanRefused as exc:
        print(f"Plan refused: {exc}.", file=sys.stderr)
        return 3
    except (PolicyError, InputError, ValueError):
        print("Plan failed: invalid policy or inputs file.", file=sys.stderr)
        return 2
    except FileExistsError:
        print("Plan refused: output file already exists.", file=sys.stderr)
        return 3
    except (OSError, sqlite3.Error, UnsupportedSchema):
        print("Plan failed: unavailable input/output or unsupported schema.", file=sys.stderr)
        return 2
    print(json.dumps(summary(plan), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
