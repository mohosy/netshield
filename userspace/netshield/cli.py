"""NetShield CLI.

Subcommands:

    netshield compile <policy.yaml>      Validate + summarise a policy file.
    netshield show    <policy.yaml>      Print the compiled rule set (debug).
    netshield install --iface eth0 --policy policy.yaml
                                          Load BPF prog, write maps, attach XDP.
    netshield serve   --iface eth0 --policy policy.yaml [--port 9090]
                                          Install + run Prometheus exporter.
    netshield uninstall --iface eth0      Detach XDP from interface.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from . import __version__
from .compiler import compile_from_file, PolicyError
from .loader import NetShield


def _cmd_compile(args: argparse.Namespace) -> int:
    try:
        policy = compile_from_file(args.policy)
    except PolicyError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"ok: {len(policy.rules)} rules, "
          f"{len(policy.deny_cidrs)} deny CIDRs, "
          f"{len(policy.allow_cidrs)} allow CIDRs, "
          f"default={policy.default_action}")
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    policy = compile_from_file(args.policy)
    print(json.dumps(policy.as_dict(), indent=2))
    return 0


def _cmd_install(args: argparse.Namespace) -> int:
    policy = compile_from_file(args.policy)
    shield = NetShield.make(args.iface)
    shield.install(policy)
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    from .metrics import MetricsExporter
    policy = compile_from_file(args.policy)
    shield = NetShield.make(args.iface)
    shield.install(policy)
    exporter = MetricsExporter(shield, port=args.port, interval=args.interval)
    try:
        exporter.run()
    except KeyboardInterrupt:
        print("\nstopping", file=sys.stderr)
        shield.uninstall()
    return 0


def _cmd_uninstall(args: argparse.Namespace) -> int:
    shield = NetShield.make(args.iface)
    shield.uninstall()
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="netshield", description="eBPF/XDP stateful packet filter")
    p.add_argument("--version", action="version", version=f"netshield {__version__}")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    cc = sub.add_parser("compile", help="Validate + summarise a policy file")
    cc.add_argument("policy", type=Path)
    cc.set_defaults(func=_cmd_compile)

    sh = sub.add_parser("show", help="Print compiled rule set")
    sh.add_argument("policy", type=Path)
    sh.set_defaults(func=_cmd_show)

    ins = sub.add_parser("install", help="Load BPF prog and apply policy on an interface")
    ins.add_argument("--iface", required=True)
    ins.add_argument("--policy", required=True, type=Path)
    ins.set_defaults(func=_cmd_install)

    sv = sub.add_parser("serve", help="Install policy and run Prometheus exporter")
    sv.add_argument("--iface", required=True)
    sv.add_argument("--policy", required=True, type=Path)
    sv.add_argument("--port", type=int, default=9090)
    sv.add_argument("--interval", type=float, default=1.0)
    sv.set_defaults(func=_cmd_serve)

    un = sub.add_parser("uninstall", help="Detach XDP from interface")
    un.add_argument("--iface", required=True)
    un.set_defaults(func=_cmd_uninstall)

    args = p.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
