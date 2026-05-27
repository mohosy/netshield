"""Loader tests — uses NullBackend so they run on macOS / CI."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from netshield.compiler import compile_from_file
from netshield.loader import NetShield, NullBackend, VERDICT_DENY


POLICY = Path(__file__).resolve().parents[2] / "policy" / "example.yaml"


def test_example_policy_compiles():
    p = compile_from_file(POLICY)
    assert p.default_action == "deny"
    assert any(r.name == "allow_corp_management" for r in p.rules)


def test_install_writes_all_cidrs_to_null_backend():
    p = compile_from_file(POLICY)
    backend = NullBackend()
    shield = NetShield(ifname="eth0", backend=backend)
    shield.install(p)

    # Every deny + allow CIDR should be present in the null backend after install.
    deny_cidrs = {c for c, _ in p.deny_cidrs}
    allow_cidrs = {c for c, _ in p.allow_cidrs}
    assert deny_cidrs.issubset(backend.deny.keys())
    assert allow_cidrs.issubset(backend.allow.keys())

    # Config map written with the right defaults.
    action, pps, burst = backend.config
    assert action == VERDICT_DENY
    assert pps == p.default_rate.packets_per_second
    assert burst == p.default_rate.burst

    # XDP attached.
    assert "eth0" in backend.attached


def test_uninstall_detaches():
    backend = NullBackend()
    shield = NetShield(ifname="eth0", backend=backend)
    shield.install(compile_from_file(POLICY))
    shield.uninstall()
    assert backend.attached == []


def test_forced_null_backend_via_env(monkeypatch):
    monkeypatch.setenv("NETSHIELD_BACKEND", "null")
    s = NetShield.make("eth0")
    assert isinstance(s.backend, NullBackend)
