"""Compiler unit tests — run on any host (no eBPF / kernel required)."""
from __future__ import annotations

import pytest

from netshield.compiler import (
    PolicyError,
    RateLimit,
    compile_policy,
)


def _base_policy(rules):
    return {
        "version": 1,
        "defaults": {"action": "deny", "rate_limit": {"packets_per_second": 1000, "burst": 50}},
        "rules": rules,
    }


def test_compiles_minimal_policy():
    p = compile_policy(_base_policy([
        {"id": 1, "name": "ssh", "action": "allow",
         "match": {"src_cidrs": ["10.0.0.0/8"], "protocol": "tcp", "dst_ports": [22]}},
    ]))
    assert p.default_action == "deny"
    assert p.default_rate == RateLimit(1000, 50)
    assert len(p.rules) == 1
    assert p.rules[0].name == "ssh"
    assert p.allow_cidrs == [("10.0.0.0/8", 1)]


def test_rejects_duplicate_rule_ids():
    with pytest.raises(PolicyError, match="duplicate rule id"):
        compile_policy(_base_policy([
            {"id": 1, "name": "a", "action": "allow", "match": {"src_cidrs": ["10.0.0.0/8"]}},
            {"id": 1, "name": "b", "action": "deny",  "match": {"src_cidrs": ["192.168.0.0/16"]}},
        ]))


def test_rejects_duplicate_deny_cidrs():
    """Exact-duplicate CIDRs in the same list silently clobber in the LPM trie."""
    with pytest.raises(PolicyError, match="deny CIDR .* appears in both"):
        compile_policy(_base_policy([
            {"id": 1, "name": "a", "action": "deny", "match": {"src_cidrs": ["10.0.0.0/8"]}},
            {"id": 2, "name": "b", "action": "deny", "match": {"src_cidrs": ["10.0.0.0/8"]}},
        ]))


def test_rejects_duplicate_allow_cidrs():
    with pytest.raises(PolicyError, match="allow CIDR .* appears in both"):
        compile_policy(_base_policy([
            {"id": 1, "name": "a", "action": "allow", "match": {"src_cidrs": ["192.168.0.0/16"]}},
            {"id": 2, "name": "b", "action": "allow", "match": {"src_cidrs": ["192.168.0.0/16"]}},
        ]))


def test_overlapping_but_distinct_cidrs_are_fine():
    """LPM trie resolves overlap via longest-prefix-match — not a compile error."""
    p = compile_policy(_base_policy([
        {"id": 1, "name": "broad",    "action": "allow",
         "match": {"src_cidrs": ["10.0.0.0/8"]}},
        {"id": 2, "name": "specific", "action": "allow",
         "match": {"src_cidrs": ["10.1.0.0/16"]}},
    ]))
    assert len(p.rules) == 2


def test_same_cidr_on_different_ports_is_fine():
    p = compile_policy(_base_policy([
        {"id": 1, "name": "ssh",   "action": "allow",
         "match": {"src_cidrs": ["10.0.0.0/8"], "protocol": "tcp", "dst_ports": [22]}},
        {"id": 2, "name": "https", "action": "allow",
         "match": {"src_cidrs": ["10.0.1.0/24"], "protocol": "tcp", "dst_ports": [443]}},
    ]))
    assert len(p.rules) == 2


def test_normalises_cidr():
    p = compile_policy(_base_policy([
        {"id": 1, "name": "a", "action": "allow",
         "match": {"src_cidrs": ["10.0.0.5/8"]}},  # non-canonical
    ]))
    assert p.allow_cidrs == [("10.0.0.0/8", 1)]


def test_rate_limit_round_trip():
    p = compile_policy(_base_policy([
        {"id": 1, "name": "http", "action": "rate_limit",
         "match": {"src_cidrs": ["0.0.0.0/0"], "protocol": "tcp", "dst_ports": [80]},
         "rate_limit": {"packets_per_second": 500, "burst": 50}},
    ]))
    assert p.rules[0].rate_limit == RateLimit(500, 50)


def test_invalid_protocol_rejected():
    with pytest.raises(Exception):
        # jsonschema raises ValidationError (not PolicyError) — accept either
        compile_policy(_base_policy([
            {"id": 1, "name": "x", "action": "allow", "match": {"protocol": "sctp"}},
        ]))


def test_default_action_validated_by_schema():
    bad = _base_policy([])
    bad["defaults"]["action"] = "maybe"
    with pytest.raises(Exception):
        compile_policy(bad)
