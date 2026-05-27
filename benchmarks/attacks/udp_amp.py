#!/usr/bin/env python3
"""UDP-amplification mitigation test.

Synthesises spoofed UDP request packets (small request -> large response in a
real reflector scenario, e.g. DNS / NTP / Memcached). We send the *request* side
to a target that's protected by NetShield, with policy rules that should
either rate-limit by source or deny outright.

This script does NOT generate real amplification — that requires a vulnerable
reflector and is illegal to point at the public internet. The harness exists
to validate NetShield's per-source rate limit + denylist do what the YAML says.

Requires scapy + root.
"""
from __future__ import annotations

import argparse
import random
import sys
import time

try:
    from scapy.all import IP, UDP, Raw, send, conf  # type: ignore
except ImportError:
    sys.exit("scapy required: pip install scapy")


def main() -> int:
    p = argparse.ArgumentParser(description="UDP-amp request-side test")
    p.add_argument("--target", default="127.0.0.1")
    p.add_argument("--port", type=int, default=53, help="usually 53 (DNS), 123 (NTP), 11211 (memcached)")
    p.add_argument("--rate", type=int, default=2000, help="packets/sec")
    p.add_argument("--duration", type=float, default=10.0, help="seconds")
    p.add_argument("--payload-size", type=int, default=64)
    args = p.parse_args()

    conf.verb = 0
    payload = bytes(random.getrandbits(8) for _ in range(args.payload_size))
    interval = 1.0 / args.rate

    print(f"sending {args.rate} pps UDP request packets to "
          f"{args.target}:{args.port} for {args.duration}s")
    start = time.monotonic()
    sent = 0
    while (time.monotonic() - start) < args.duration:
        src = f"192.0.2.{random.randint(1, 254)}"
        pkt = IP(src=src, dst=args.target) / UDP(sport=random.randint(1024, 65535),
                                                  dport=args.port) / Raw(load=payload)
        send(pkt)
        sent += 1
        time.sleep(interval)
    elapsed = time.monotonic() - start
    print(f"sent {sent} packets in {elapsed:.2f}s")
    print("→ verify drop counters: curl localhost:9090/metrics | grep -E 'dropped_(ratelimit|denylist)'")
    return 0


if __name__ == "__main__":
    sys.exit(main())
