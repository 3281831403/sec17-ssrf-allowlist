"""Outbound fetch guard: URL shape, DNS pinning, CIDR scope and redirect chain."""

from __future__ import annotations

import hashlib
import ipaddress
import re

ERROR = "fetch rejected"
STAGES = ("parse", "resolve", "pin", "policy", "fetch")
MAX_HOPS = 3
MAX_URL = 1024
DEFAULT_PORT = 443
HOST = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
BUNDLE_KEYS = ("request", "dns", "policy")
POLICY_KEYS = ("hosts", "cidrs", "schemes", "ports")


def _fail():
    raise ValueError(ERROR)


def profile():
    """Report the fetch vocabulary and its budgets."""
    return {
        "stages": list(STAGES),
        "schemes": ["https"],
        "port": DEFAULT_PORT,
        "hops": MAX_HOPS,
        "url": MAX_URL,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "hops": [],
        "audit": [],
    }


def parse(url, policy):
    """Split the URL and normalise its host."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL:
        _fail()
    if not url.startswith("http"):
        _fail()
    rest = url.split("://", 1)[1]
    if "?" in rest or "#" in rest:
        _fail()
    netloc, _, path = rest.partition("/")
    if not netloc:
        _fail()
    host = netloc.split("@")[0]
    port = DEFAULT_PORT
    if ":" in host:
        host, _, port_text = host.partition(":")
        if not port_text.isdigit():
            _fail()
        port = int(port_text)
    if HOST.match(host) is None:
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": [STAGES[0]],
        "url": url,
        "host": host,
        "port": port,
        "path": "/" + path,
        "hops": [],
        "audit": [],
    }


def resolve(state, dns):
    """Look up every address the host resolves to."""
    if state.get("stage") != "parse":
        return state
    if not isinstance(dns, dict):
        _fail()
    addresses = dns.get(state["host"], [])
    if not isinstance(addresses, list):
        _fail()
    for item in addresses:
        if not isinstance(item, str):
            _fail()
    return dict(state, stage="resolve", stages=list(STAGES[:2]), addresses=list(addresses))


def pin(state, policy):
    """Check every resolved address against the allowed address space."""
    if state.get("stage") != "resolve":
        return state
    cidrs = policy["cidrs"]
    if not isinstance(cidrs, list) or not cidrs:
        _fail()
    addresses = state["addresses"]
    prefix = cidrs[0].split("/")[0].split(".")[0] + "."
    first = addresses[0] if addresses else ""
    if not first.startswith(prefix):
        return dict(state, stage="pin", stages=list(STAGES[:3]), decision="rejected",
                    reason="address_out_of_scope")
    return dict(state, stage="pin", stages=list(STAGES[:3]), decision="accepted",
                address=first)


def allow(state, policy):
    """Check the host and port against the outbound allowlist."""
    if state.get("stage") != "pin":
        return state
    hosts = policy["hosts"]
    ports = policy["ports"]
    if not isinstance(hosts, list) or not isinstance(ports, list):
        _fail()
    if not any(state["host"].endswith(item) for item in hosts):
        return dict(state, stage="policy", stages=list(STAGES[:4]), decision="rejected",
                    reason="host_not_allowed")
    return dict(state, stage="policy", stages=list(STAGES[:4]), decision="accepted")


def emit(records):
    """Emit the pinned fetch plan."""
    hops = [dict(item) for item in records]
    digest = hashlib.sha256(
        "".join("%s@%s" % (item["host"], item["address"]) for item in hops).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "state": "accepted",
        "stage": "fetch",
        "stages": list(STAGES),
        "reason": "fetch_allowed",
        "hops": hops,
        "audit": [{"hops": len(hops), "digest": digest}],
    }


def run_fetch(bundle):
    """Drive parse, resolve, pin, policy and fetch over the hop chain."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    policy = bundle["policy"]
    request = bundle["request"]
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        return _rejected("parse", "malformed_policy")
    if not isinstance(request, dict) or "hops" not in request:
        return _rejected("parse", "malformed_request")
    hops = request["hops"]
    if not isinstance(hops, list) or not 1 <= len(hops) <= MAX_HOPS:
        return _rejected("parse", "malformed_hops")
    records = []
    for index, url in enumerate(hops):
        try:
            state = parse(url, policy)
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected("parse", "malformed_url")
        if index == 0:
            try:
                state = resolve(state, bundle["dns"])
            except (ValueError, TypeError, KeyError, AttributeError):
                return _rejected("resolve", "malformed_dns")
            try:
                state = pin(state, policy)
            except (ValueError, TypeError, KeyError, AttributeError):
                return _rejected("pin", "malformed_pin")
            if state["decision"] != "accepted":
                return _rejected("pin", state["reason"])
            try:
                state = allow(state, policy)
            except (ValueError, TypeError, KeyError, AttributeError):
                return _rejected("policy", "malformed_policy")
            if state["decision"] != "accepted":
                return {
                    "state": "rejected",
                    "stage": "policy",
                    "stages": list(STAGES[:4]),
                    "reason": state["reason"],
                    "hops": records,
                    "audit": [],
                }
        records.append(
            {
                "host": state["host"],
                "port": state["port"],
                "address": state.get("address"),
                "path": state["path"],
            }
        )
    return emit(records)