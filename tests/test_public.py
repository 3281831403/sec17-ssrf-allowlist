"""Public acceptance tests for the outbound fetch exercise (surface level)."""

from __future__ import annotations

from ssrfguard import STAGES, profile, run_fetch

DNS = {
    "api.example.com": ["10.1.2.10"],
    "mixed.example.com": ["10.1.2.11", "127.0.0.1"],
    "wide.example.com": ["10.9.9.9"],
    "evilapi.example.com": ["10.1.2.12"],
}


def policy(**over):
    base = {
        "hosts": ["api.example.com", "mixed.example.com", "wide.example.com"],
        "cidrs": ["10.1.2.0/24"],
        "schemes": ["https"],
        "ports": [443],
    }
    base.update(over)
    return base


def bundle(hops=None, **over):
    return {
        "request": {"hops": hops or ["https://api.example.com/v1/items"]},
        "dns": dict(DNS),
        "policy": policy(**over),
    }


def test_profile_and_normalised_host():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["schemes"] == ["https"]
    assert front["port"] == 443 and front["hops"] == 3

    out = run_fetch(bundle(hops=["https://API.Example.COM./v1/items"]))
    assert out["state"] == "accepted" and out["stage"] == "fetch"
    assert out["stages"] == list(STAGES)
    assert out["hops"] == [
        {"host": "api.example.com", "port": 443, "address": "10.1.2.10", "path": "/v1/items"}
    ]
    assert out["audit"][0]["hops"] == 1


def test_plain_http_is_refused():
    out = run_fetch(bundle(hops=["http://api.example.com/v1"]))
    assert out["state"] == "rejected" and out["stage"] == "parse"
    assert out["hops"] == []


def test_userinfo_is_refused():
    out = run_fetch(bundle(hops=["https://api.example.com@evil.example.com/v1"]))
    assert out["state"] == "rejected" and out["stage"] == "parse"


def test_unusual_port_is_refused():
    out = run_fetch(bundle(hops=["https://api.example.com:8443/v1"]))
    assert out["state"] == "rejected" and out["stage"] == "policy"
    assert out["reason"] == "port_not_allowed"


def test_unresolved_host_is_refused():
    out = run_fetch(bundle(hops=["https://unknown.example.com/v1"]))
    assert out["state"] == "rejected" and out["stage"] == "resolve"
    assert out["reason"] == "unresolved_host"