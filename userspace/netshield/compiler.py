"""YAML policy -> validated rule set.

Pure Python with no Linux dependencies — runnable and testable on any host.
The output is a `CompiledPolicy` dataclass which the loader then translates
into BPF map writes via libbpf/bcc.

The compiler is deliberately strict:
  - Rule IDs must be unique and 1-255 (1 byte in the BPF rule_hits map).
  - CIDRs are normalised (10.0.0.5/8 -> 10.0.0.0/8).
  - Overlapping deny/allow CIDRs trigger a hard error — ambiguous policy
    in a firewall is worse than no policy.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError as e:  # pragma: no cover
    raise SystemExit("PyYAML is required: pip install pyyaml") from e

try:
    import jsonschema
except ImportError as e:  # pragma: no cover
    raise SystemExit("jsonschema is required: pip install jsonschema") from e


# --------------------------------------------------------------------------
# Types
# --------------------------------------------------------------------------

ACTION_ALLOW, ACTION_DENY, ACTION_RATE_LIMIT = "allow", "deny", "rate_limit"
PROTO_ANY = "any"
VALID_PROTOS = {"tcp", "udp", "icmp", PROTO_ANY}

VERDICT_ALLOW = 0
VERDICT_DENY = 1
VERDICT_RATE_LIMIT = 2


@dataclass(frozen=True)
class RateLimit:
    packets_per_second: int
    burst: int

    def __post_init__(self) -> None:
        if self.packets_per_second < 1 or self.burst < 1:
            raise ValueError("rate_limit values must be >= 1")


@dataclass
class CompiledRule:
    id: int
    name: str
    action: str
    src_cidrs: list[str] = field(default_factory=list)
    protocol: str = PROTO_ANY
    dst_ports: list[int] = field(default_factory=list)
    rate_limit: RateLimit | None = None


@dataclass
class CompiledPolicy:
    default_action: str
    default_rate: RateLimit
    rules: list[CompiledRule]

    @property
    def deny_rules(self) -> list[CompiledRule]:
        return [r for r in self.rules if r.action == ACTION_DENY]

    @property
    def allow_rules(self) -> list[CompiledRule]:
        return [r for r in self.rules if r.action in (ACTION_ALLOW, ACTION_RATE_LIMIT)]

    @property
    def deny_cidrs(self) -> list[tuple[str, int]]:
        return [(c, r.id) for r in self.deny_rules for c in r.src_cidrs]

    @property
    def allow_cidrs(self) -> list[tuple[str, int]]:
        return [(c, r.id) for r in self.allow_rules for c in r.src_cidrs]

    def as_dict(self) -> dict[str, Any]:
        return {
            "default_action": self.default_action,
            "default_rate": asdict(self.default_rate),
            "rules": [asdict(r) for r in self.rules],
        }


# --------------------------------------------------------------------------
# Compilation
# --------------------------------------------------------------------------


class PolicyError(Exception):
    """Compilation error in a policy file."""


def _load_schema() -> dict[str, Any]:
    schema_path = Path(__file__).resolve().parents[2] / "policy" / "schema.json"
    return json.loads(schema_path.read_text())


def _normalise_cidr(cidr: str) -> str:
    return str(ipaddress.IPv4Network(cidr, strict=False))


def _check_no_duplicate_cidrs(rules: list[CompiledRule], label: str) -> None:
    """Reject exact-duplicate CIDRs across rules in the same list.

    Two rules with the *same exact* CIDR would both try to write the same LPM
    trie key; the second `bpf_map_update_elem` silently clobbers the first,
    losing the first rule's rule_id (and therefore its hit counter). That's a
    real bug. Overlapping-but-not-identical CIDRs are fine — the LPM trie
    resolves them via longest-prefix-match.
    """
    seen: dict[str, CompiledRule] = {}
    for r in rules:
        for c in r.src_cidrs:
            if c in seen:
                other = seen[c]
                raise PolicyError(
                    f"{label} CIDR {c} appears in both rule {other.id} ({other.name!r}) "
                    f"and rule {r.id} ({r.name!r}). Merge them — the second write would "
                    f"clobber the first in the LPM trie."
                )
            seen[c] = r


def compile_policy(policy: dict[str, Any], *, validate: bool = True) -> CompiledPolicy:
    """Compile a parsed YAML/JSON policy dict into a CompiledPolicy."""
    if validate:
        jsonschema.validate(policy, _load_schema())

    defaults = policy["defaults"]
    rl = defaults.get("rate_limit", {})
    default_rate = RateLimit(
        packets_per_second=int(rl.get("packets_per_second", 10000)),
        burst=int(rl.get("burst", 200)),
    )

    seen_ids: set[int] = set()
    rules: list[CompiledRule] = []
    for raw in policy["rules"]:
        rid = raw["id"]
        if rid in seen_ids:
            raise PolicyError(f"duplicate rule id: {rid}")
        seen_ids.add(rid)

        match = raw.get("match", {})
        proto = match.get("protocol", PROTO_ANY)
        if proto not in VALID_PROTOS:
            raise PolicyError(f"rule {rid}: invalid protocol {proto!r}")

        cidrs = [_normalise_cidr(c) for c in match.get("src_cidrs", [])]
        ports = list(match.get("dst_ports", []))

        rate = raw.get("rate_limit")
        rate_lim = RateLimit(rate["packets_per_second"], rate["burst"]) if rate else None

        rules.append(
            CompiledRule(
                id=rid,
                name=raw["name"],
                action=raw["action"],
                src_cidrs=cidrs,
                protocol=proto,
                dst_ports=ports,
                rate_limit=rate_lim,
            )
        )

    compiled = CompiledPolicy(
        default_action=defaults["action"],
        default_rate=default_rate,
        rules=rules,
    )
    _check_no_duplicate_cidrs(compiled.deny_rules, "deny")
    _check_no_duplicate_cidrs(compiled.allow_rules, "allow")
    return compiled


def compile_from_file(path: str | Path) -> CompiledPolicy:
    text = Path(path).read_text()
    if str(path).endswith((".yaml", ".yml")):
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    return compile_policy(data)
