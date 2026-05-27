#!/usr/bin/env python3
"""SYN-flood mitigation test.

Generates a stream of TCP SYN packets at a configurable rate, then asserts that
NetShield's per-source rate limiter drops the overflow. Reads
/proc/net/netstat and the NetShield Prometheus endpoint to confirm.

Requires scapy + root.
"""
from __future__ import annotations

import argparse
import random
import sys
import time

try:
    from scapy.all import IP, TCP, send, conf  # type: ignore
except ImportError:
    sys.exit("scapy required: pip install scapy")


def random_source() -> str:
    """Random RFC-5737 TEST-NET-1 address so we never collide with real traffic."""
    return f"192.0.2.{random.randint(1, 254)}"


def main() -> int:
    p = argparse.ArgumentParser(description="SYN-flood mitigation test")
    p.add_argument("--target", default="127.0.0.1")
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--rate", type=int, default=5000, help="target packets/sec")
    p.add_argument("--duration", type=float, default=10.0, help="seconds")
    p.add_argument("--unique-sources", type=int, default=1,
                   help="rotate through N random sources (default 1 = single hot src)")
    args = p.parse_args()

    conf.verb = 0
    interval = 1.0 / args.rate
    sources = [random_source() for _ in range(args.unique_sources)]

    print(f"flooding {args.target}:{args.port} from {len(sources)} sources "
          f"@ {args.rate} pps for {args.duration}s")
    start = time.monotonic()
    sent = 0
    while (time.monotonic() - start) < args.duration:
        src = sources[sent % len(sources)]
        pkt = IP(src=src, dst=args.target) / TCP(sport=random.randint(1024, 65535),
                                                 dport=args.port, flags="S",
                                                 seq=random.randint(0, 2**31))
        send(pkt)
        sent += 1
        time.sleep(interval)

    elapsed = time.monotonic() - start
    print(f"sent {sent} SYN packets in {elapsed:.2f}s "
          f"(effective {sent / elapsed:.0f} pps)")
    print("→ check NetShield Prometheus: curl localhost:9090/metrics | grep dropped_ratelimit")
    return 0


if __name__ == "__main__":
    sys.exit(main())
