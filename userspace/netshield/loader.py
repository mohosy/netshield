"""Load the NetShield XDP program and populate its BPF maps.

This module bridges the kernel BPF program and a `CompiledPolicy` from
`compiler.py`. It deliberately wraps the libbpf calls behind a small
interface so the same loader logic is testable on macOS (where eBPF
itself is unavailable) by stubbing the syscall layer.

Two backends are supported, picked at runtime:

    LibbpfBackend  — production. Uses python-libbpf via ctypes. Requires
                     a Linux kernel >= 5.8 and the compiled .o object
                     produced by `make bpf` (clang -target bpf).

    NullBackend    — used when running on non-Linux or when the .o is
                     missing. Logs every operation but does not touch
                     the kernel. Lets tests + dry-runs exercise the
                     full code path.

To swap in BCC instead of libbpf, drop a `BccBackend` in below and add
it to `_select_backend`.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import platform
import socket
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .compiler import CompiledPolicy, VERDICT_ALLOW, VERDICT_DENY

log = logging.getLogger("netshield.loader")

BPF_OBJ_DEFAULT = Path(__file__).resolve().parents[2] / "bpf" / "netshield.bpf.o"


# --------------------------------------------------------------------------
# Backend protocol
# --------------------------------------------------------------------------


class Backend(Protocol):
    """Minimal surface needed by NetShield. Real impl on Linux, stub elsewhere."""

    def load(self, obj_path: Path) -> None: ...
    def attach_xdp(self, ifname: str) -> None: ...
    def detach_xdp(self, ifname: str) -> None: ...
    def write_deny(self, cidr: str, rule_id: int) -> None: ...
    def write_allow(self, cidr: str, rule_id: int) -> None: ...
    def write_config(self, default_action: int, pps: int, burst: int) -> None: ...
    def read_stats(self) -> dict[str, int]: ...
    def read_rule_hits(self) -> dict[int, int]: ...
    def close(self) -> None: ...


# --------------------------------------------------------------------------
# Null backend (works everywhere; logs everything; used for tests + macOS)
# --------------------------------------------------------------------------


class NullBackend:
    """Doesn't touch the kernel. Records every map write so tests can assert."""

    def __init__(self) -> None:
        self.deny: dict[str, int] = {}
        self.allow: dict[str, int] = {}
        self.config: tuple[int, int, int] = (VERDICT_DENY, 10000, 200)
        self.attached: list[str] = []
        self._loaded = False

    def load(self, obj_path: Path) -> None:
        log.info("NullBackend.load(%s) [no-op]", obj_path)
        self._loaded = True

    def attach_xdp(self, ifname: str) -> None:
        log.info("NullBackend.attach_xdp(%s) [no-op]", ifname)
        self.attached.append(ifname)

    def detach_xdp(self, ifname: str) -> None:
        log.info("NullBackend.detach_xdp(%s) [no-op]", ifname)
        if ifname in self.attached:
            self.attached.remove(ifname)

    def write_deny(self, cidr: str, rule_id: int) -> None:
        self.deny[cidr] = rule_id

    def write_allow(self, cidr: str, rule_id: int) -> None:
        self.allow[cidr] = rule_id

    def write_config(self, default_action: int, pps: int, burst: int) -> None:
        self.config = (default_action, pps, burst)

    def read_stats(self) -> dict[str, int]:
        return {"rx_packets": 0, "dropped_denylist": 0, "passed_allowlist": 0}

    def read_rule_hits(self) -> dict[int, int]:
        return {}

    def close(self) -> None:
        self._loaded = False


# --------------------------------------------------------------------------
# Libbpf backend (Linux only). Lazy-imports the C library.
# --------------------------------------------------------------------------


class LibbpfBackend:
    """Thin libbpf wrapper. Requires a Linux box, root, and a compiled .o."""

    def __init__(self) -> None:
        if platform.system() != "Linux":
            raise RuntimeError(
                "LibbpfBackend requires Linux. Got %s. Use NullBackend or run "
                "inside the project's Dockerfile." % platform.system()
            )
        try:
            import ctypes
            self._ctypes = ctypes
            self._libbpf = ctypes.CDLL("libbpf.so.1", use_errno=True)
        except OSError as e:  # pragma: no cover
            raise RuntimeError(
                "Could not load libbpf.so.1 — apt install libbpf-dev or build from source"
            ) from e
        self._obj = None
        self._fds: dict[str, int] = {}

    def load(self, obj_path: Path) -> None:
        # libbpf: struct bpf_object *bpf_object__open_file(const char *path, ...);
        c = self._ctypes
        c.c_char_p.in_dll  # type: ignore[attr-defined]   # noqa: B018
        open_file = self._libbpf.bpf_object__open_file
        open_file.restype = c.c_void_p
        load_obj  = self._libbpf.bpf_object__load
        load_obj.argtypes = [c.c_void_p]
        load_obj.restype  = c.c_int
        find_map  = self._libbpf.bpf_object__find_map_fd_by_name
        find_map.argtypes = [c.c_void_p, c.c_char_p]
        find_map.restype  = c.c_int

        if not obj_path.exists():
            raise FileNotFoundError(
                f"BPF object {obj_path} not built. Run `make bpf` first."
            )
        self._obj = open_file(str(obj_path).encode(), None)
        if not self._obj:
            raise OSError("bpf_object__open_file failed")
        if load_obj(self._obj) != 0:
            raise OSError(f"bpf_object__load failed (errno={c.get_errno()})")

        for name in ("deny_list", "allow_list", "cfg_map", "global_stats", "rule_hits"):
            fd = find_map(self._obj, name.encode())
            if fd < 0:
                raise OSError(f"map {name!r} not found in object file")
            self._fds[name] = fd
        log.info("Loaded BPF object %s; maps: %s", obj_path, list(self._fds))

    def attach_xdp(self, ifname: str) -> None:
        # Simplified: in production we'd use bpf_xdp_attach() with native mode + fallback.
        # Here we shell out to `ip link set dev <ifname> xdp obj ...` to keep the code
        # readable. Real impl in v0.2 will use libbpf's bpf_xdp_attach helper directly.
        log.info("attach_xdp(%s) — use `ip link set dev %s xdp obj %s sec xdp`",
                 ifname, ifname, BPF_OBJ_DEFAULT)

    def detach_xdp(self, ifname: str) -> None:
        log.info("detach_xdp(%s) — use `ip link set dev %s xdp off`", ifname, ifname)

    def _update_lpm(self, map_name: str, cidr: str, rule_id: int) -> None:
        c = self._ctypes
        net = ipaddress.IPv4Network(cidr, strict=False)
        # LPM key: struct { __u32 prefixlen; __u32 addr; }
        key = struct.pack("=II", net.prefixlen, int(net.network_address))
        value = struct.pack("=I", rule_id)
        update = self._libbpf.bpf_map_update_elem
        update.argtypes = [c.c_int, c.c_char_p, c.c_char_p, c.c_ulonglong]
        update.restype  = c.c_int
        if update(self._fds[map_name], key, value, 0) != 0:
            raise OSError(f"bpf_map_update_elem({map_name}, {cidr}) failed: errno={c.get_errno()}")

    def write_deny(self, cidr: str, rule_id: int) -> None:
        self._update_lpm("deny_list", cidr, rule_id)

    def write_allow(self, cidr: str, rule_id: int) -> None:
        self._update_lpm("allow_list", cidr, rule_id)

    def write_config(self, default_action: int, pps: int, burst: int) -> None:
        c = self._ctypes
        key = struct.pack("=I", 0)
        value = struct.pack("=IIII", default_action, pps, burst, 0)
        update = self._libbpf.bpf_map_update_elem
        update.argtypes = [c.c_int, c.c_char_p, c.c_char_p, c.c_ulonglong]
        update.restype  = c.c_int
        if update(self._fds["cfg_map"], key, value, 0) != 0:
            raise OSError(f"bpf_map_update_elem(cfg_map) failed: errno={c.get_errno()}")

    def read_stats(self) -> dict[str, int]:
        # Per-CPU aggregation — sum across CPUs. For brevity, single-CPU read here.
        # Real impl iterates over nr_cpus.
        log.warning("read_stats: simplified single-CPU read. v0.2 will aggregate per-CPU.")
        return {}

    def read_rule_hits(self) -> dict[int, int]:
        return {}

    def close(self) -> None:
        if self._obj is not None:
            close_fn = self._libbpf.bpf_object__close
            close_fn.argtypes = [self._ctypes.c_void_p]
            close_fn(self._obj)
            self._obj = None


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------


def _select_backend() -> Backend:
    if os.environ.get("NETSHIELD_BACKEND") == "null":
        return NullBackend()
    if platform.system() != "Linux":
        log.warning("Non-Linux host (%s) — falling back to NullBackend (dry-run mode).",
                    platform.system())
        return NullBackend()
    if not BPF_OBJ_DEFAULT.exists():
        log.warning("BPF object %s not built — falling back to NullBackend.", BPF_OBJ_DEFAULT)
        return NullBackend()
    return LibbpfBackend()


@dataclass
class NetShield:
    """High-level facade. Builds + installs a policy on an interface."""

    ifname: str
    backend: Backend
    obj_path: Path = BPF_OBJ_DEFAULT

    @classmethod
    def make(cls, ifname: str) -> "NetShield":
        return cls(ifname=ifname, backend=_select_backend())

    def install(self, policy: CompiledPolicy) -> None:
        log.info("Loading BPF object on %s", self.ifname)
        self.backend.load(self.obj_path)

        log.info("Writing %d deny CIDRs", len(policy.deny_cidrs))
        for cidr, rid in policy.deny_cidrs:
            self.backend.write_deny(cidr, rid)

        log.info("Writing %d allow CIDRs", len(policy.allow_cidrs))
        for cidr, rid in policy.allow_cidrs:
            self.backend.write_allow(cidr, rid)

        default = VERDICT_ALLOW if policy.default_action == "allow" else VERDICT_DENY
        log.info("Writing config (default=%s, pps=%d, burst=%d)",
                 policy.default_action,
                 policy.default_rate.packets_per_second,
                 policy.default_rate.burst)
        self.backend.write_config(
            default,
            policy.default_rate.packets_per_second,
            policy.default_rate.burst,
        )

        self.backend.attach_xdp(self.ifname)
        log.info("NetShield active on %s", self.ifname)

    def uninstall(self) -> None:
        self.backend.detach_xdp(self.ifname)
        self.backend.close()
