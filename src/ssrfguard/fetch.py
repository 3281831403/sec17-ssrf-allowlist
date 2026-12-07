"""Outbound fetch guard: URL shape, DNS pinning, CIDR scope and redirect chain.

Every hop of a redirect chain is driven through the same ordered pipeline:

    parse -> resolve -> pin -> policy -> fetch

The parser admits only an exactly-``https`` URL with no query string, fragment
or user information; the host is canonicalised (lower-cased, single trailing
dot removed) before any lookup or comparison.  Resolution must yield a non
empty answer set and *every* answer is converted to an address object and
tested for membership in the policy CIDRs (never by string prefixes).  The
host must then match a policy entry verbatim after canonicalisation and the
port must be in the allowed set.  A failure on any hop rejects the whole
bundle with an empty ``hops`` list: no previously accepted hop is returned.
The driver is purely functional over its inputs and never mutates them.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re

ERROR = "fetch rejected"
STAGES = ("parse", "resolve", "pin", "policy", "fetch")
MAX_HOPS = 3
MAX_URL = 1024
DEFAULT_PORT = 443
# Canonical dotted host name after lower-casing and trailing-dot removal:
# labels of alphanumerics and inner hyphens, separated by dots.
HOST = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
ASCII_DIGITS = re.compile(r"^[0-9]+$")
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
BUNDLE_KEYS = ("request", "dns", "policy")
POLICY_KEYS = ("hosts", "cidrs", "schemes", "ports")
DEFAULT_SCHEMES = ("https",)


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


def _canonical_host(value):
    """Canonicalise a host name: ASCII lower case and one trailing dot off.

    Returns ``None`` for non-string input.  This is the single normalisation
    used by parsing, DNS-key indexing and the host allowlist so the
    canonicalisation and the policy comparison can never disagree.
    """
    if not isinstance(value, str):
        return None
    host = value.lower()
    if host.endswith("."):
        host = host[:-1]
    return host


def parse(url, policy):
    """Split the URL and normalise its host.

    Strict on every URL-shape clause: the scheme must match one of the
    policy schemes verbatim (the shipped policy only lists ``https``), no
    query/fragment/userinfo is allowed, and the host must be a well-formed
    dotted name after canonicalisation.  Any violation raises ``ValueError``
    so the driver can classify it at the parse stage.
    """
    if not isinstance(url, str) or not url or len(url) > MAX_URL:
        _fail()

    scheme, separator, rest = url.partition("://")
    if not separator or not scheme or not rest:
        _fail()
    if SCHEME.match(scheme) is None:
        _fail()

    schemes = policy.get("schemes") if isinstance(policy, dict) else None
    if not isinstance(schemes, list) or not schemes:
        allowed_schemes = DEFAULT_SCHEMES
    else:
        allowed_schemes = schemes
    # Exact, case-sensitive membership: a prefix such as ``http`` must never
    # smuggle in ``https``/``http`` siblings or ``httpx``-style schemes.
    if scheme not in allowed_schemes:
        _fail()

    # Query strings and fragments are forbidden outright (they can carry
    # parser-confusion payloads and are outside the guarded fetch shape).
    if "?" in rest or "#" in rest:
        _fail()

    authority, _, path_part = rest.partition("/")
    if not authority:
        _fail()

    # Any '@' in the authority denotes a userinfo section.  The old code
    # took the part before '@' as the host, which turned
    # ``https://allowlisted@evil/`` into an allowed host; the contract is to
    # refuse userinfo rather than guess which side of the '@' is the host.
    if "@" in authority:
        _fail()

    host_raw = authority
    port = DEFAULT_PORT
    if ":" in authority:
        host_raw, _, port_text = authority.partition(":")
        if ASCII_DIGITS.match(port_text) is None:
            _fail()
        port = int(port_text)

    host = _canonical_host(host_raw)
    if host is None or not host or HOST.match(host) is None:
        _fail()

    return {
        "state": "parsed",
        "stage": "parse",
        "stages": [STAGES[0]],
        "url": url,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": "/" + path_part,
        "hops": [],
        "audit": [],
    }


def _dns_index(dns):
    """Index the resolver table by canonical host without copying the table."""
    index = {}
    for key, answers in dns.items():
        canonical = _canonical_host(key)
        if canonical is not None:
            index[canonical] = answers
    return index


def resolve(state, dns):
    """Look up every address the canonicalised host resolves to.

    A missing key or an empty answer list is a dedicated resolve-stage
    failure (``unresolved_host``); answer lists must contain only strings.
    """
    if state.get("stage") != "parse":
        return state
    if not isinstance(dns, dict):
        _fail()
    host = state["host"]
    addresses = _dns_index(dns).get(host, [])
    if not isinstance(addresses, list):
        _fail()
    cleaned = []
    for item in addresses:
        if not isinstance(item, str) or not item:
            _fail()
        cleaned.append(item)

    base = dict(state, stage="resolve", stages=list(STAGES[:2]), addresses=cleaned)
    if not cleaned:
        base.update(decision="rejected", reason="unresolved_host")
        return base
    base["decision"] = "resolved"
    return base


def _policy_networks(policy):
    cidrs = policy["cidrs"]
    if not isinstance(cidrs, list) or not cidrs:
        _fail()
    networks = []
    for cidr in cidrs:
        if not isinstance(cidr, str) or not cidr:
            _fail()
        # Address-object membership below is the only authorised scope test;
        # parsing the CIDR also surfaces malformed policy as a pin-stage error.
        networks.append(ipaddress.ip_network(cidr, strict=False))
    return networks


def pin(state, policy):
    """Check *every* resolved address against the allowed address space.

    Scope membership is evaluated with ``ipaddress`` objects (``address in
    network``), never with string prefixes.  A single out-of-scope answer —
    for example a loopback record mixed into a public A-record set — fails the
    whole hop.  On success the first answer is retained as the pinned address
    for the fetch plan; all answers were already authorised.
    """
    if state.get("stage") != "resolve":
        return state

    networks = _policy_networks(policy)
    addresses = state["addresses"]
    if not addresses:
        return dict(
            state,
            stage="pin",
            stages=list(STAGES[:3]),
            decision="rejected",
            reason="unresolved_host",
        )

    for item in addresses:
        try:
            address = ipaddress.ip_address(item)
        except ValueError:
            # An answer that is not a literal IP address cannot belong to any
            # policy network: fail closed at the pin stage.
            return dict(
                state,
                stage="pin",
                stages=list(STAGES[:3]),
                decision="rejected",
                reason="address_out_of_scope",
            )
        inside = False
        for network in networks:
            try:
                if address in network:
                    inside = True
                    break
            except TypeError:
                # Different address family (e.g. IPv6 answer vs IPv4 CIDR).
                continue
        if not inside:
            return dict(
                state,
                stage="pin",
                stages=list(STAGES[:3]),
                decision="rejected",
                reason="address_out_of_scope",
            )

    return dict(
        state,
        stage="pin",
        stages=list(STAGES[:3]),
        decision="accepted",
        address=addresses[0],
    )


def allow(state, policy):
    """Check the canonical host verbatim against the list and the port set."""
    if state.get("stage") != "pin":
        return state

    hosts = policy["hosts"]
    ports = policy["ports"]
    if not isinstance(hosts, list) or not hosts:
        _fail()
    if not isinstance(ports, list) or not ports:
        _fail()

    # Canonicalise policy entries with the same rule as request hosts and
    # compare by exact set membership: suffix/prefix concatenation such as
    # ``evilapi.example.com`` must never hit ``api.example.com``.
    allowed_hosts = set()
    for item in hosts:
        canonical = _canonical_host(item)
        if canonical is None or not canonical:
            _fail()
        allowed_hosts.add(canonical)

    if state["host"] not in allowed_hosts:
        return dict(
            state,
            stage="policy",
            stages=list(STAGES[:4]),
            decision="rejected",
            reason="host_not_allowed",
        )

    if state["port"] not in ports:
        return dict(
            state,
            stage="policy",
            stages=list(STAGES[:4]),
            decision="rejected",
            reason="port_not_allowed",
        )

    return dict(
        state,
        stage="policy",
        stages=list(STAGES[:4]),
        decision="accepted",
    )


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
    """Drive parse, resolve, pin, policy and fetch over the hop chain.

    Every hop runs the complete pipeline.  The first failed hop aborts the
    chain and returns a rollback rejection with an empty ``hops`` list, so
    hosts that already passed on earlier hops are never disclosed.
    """
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")

    policy = bundle["policy"]
    request = bundle["request"]
    dns = bundle["dns"]

    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        return _rejected("parse", "malformed_policy")
    if not isinstance(request, dict) or "hops" not in request:
        return _rejected("parse", "malformed_request")

    hops = request["hops"]
    if not isinstance(hops, list) or not 1 <= len(hops) <= MAX_HOPS:
        return _rejected("parse", "malformed_hops")

    records = []
    for url in hops:
        try:
            state = parse(url, policy)
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected("parse", "malformed_url")

        try:
            state = resolve(state, dns)
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected("resolve", "malformed_dns")
        if state.get("decision") == "rejected":
            return _rejected("resolve", state.get("reason", "unresolved_host"))

        try:
            state = pin(state, policy)
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected("pin", "malformed_pin")
        if state.get("decision") == "rejected":
            return _rejected("pin", state.get("reason", "address_out_of_scope"))

        try:
            state = allow(state, policy)
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected("policy", "malformed_policy")
        if state.get("decision") == "rejected":
            return _rejected("policy", state.get("reason", "host_not_allowed"))

        records.append(
            {
                "host": state["host"],
                "port": state["port"],
                "address": state.get("address"),
                "path": state["path"],
            }
        )

    return emit(records)
