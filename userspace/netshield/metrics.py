"""Prometheus metrics exporter for NetShield.

Polls the BPF stats + rule_hits maps every `interval` seconds and exposes
them at `/metrics` on the configured port. The interesting metrics for a
firewall live-debug:

    netshield_rx_packets_total
    netshield_dropped_total{reason="denylist|default|ratelimit|malformed"}
    netshield_passed_total{path="allowlist|conntrack"}
    netshield_protocol_packets_total{proto="tcp|udp|icmp|other"}
    netshield_tcp_flags_total{flag="syn|fin|rst"}
    netshield_rule_hits_total{rule_id="<n>"}

Run:
    netshield serve --interface eth0 --port 9090 --policy policy/example.yaml
"""
from __future__ import annotations

import logging
import time
from typing import Optional

try:
    from prometheus_client import Counter, Gauge, start_http_server, CollectorRegistry
except ImportError as e:  # pragma: no cover
    raise SystemExit("prometheus-client required: pip install prometheus-client") from e

from .loader import NetShield

log = logging.getLogger("netshield.metrics")


class MetricsExporter:
    """Periodically reads BPF maps and republishes them as Prometheus metrics."""

    def __init__(self, shield: NetShield, port: int = 9090, interval: float = 1.0):
        self.shield = shield
        self.port = port
        self.interval = interval
        self.registry = CollectorRegistry()

        self.rx_packets = Counter("netshield_rx_packets_total",
                                  "Packets seen by NetShield",
                                  registry=self.registry)
        self.rx_bytes = Counter("netshield_rx_bytes_total",
                                "Bytes seen by NetShield",
                                registry=self.registry)
        self.dropped = Counter("netshield_dropped_total",
                               "Packets dropped",
                               ["reason"],
                               registry=self.registry)
        self.passed = Counter("netshield_passed_total",
                              "Packets passed",
                              ["path"],
                              registry=self.registry)
        self.proto = Counter("netshield_protocol_packets_total",
                             "Packets per L4 protocol",
                             ["proto"],
                             registry=self.registry)
        self.tcp_flags = Counter("netshield_tcp_flags_total",
                                 "TCP packets per control flag",
                                 ["flag"],
                                 registry=self.registry)
        self.rule_hits = Counter("netshield_rule_hits_total",
                                 "Per-rule hit counter",
                                 ["rule_id"],
                                 registry=self.registry)
        self.last_scrape = Gauge("netshield_last_scrape_unix",
                                 "Unix timestamp of last successful BPF map scrape",
                                 registry=self.registry)
        # Track previous values so we only `inc()` by the delta (Prometheus
        # Counters are monotonic; BPF counters reset on detach).
        self._prev: dict[str, int] = {}

    # ------------------------------------------------------------------ #

    def _delta(self, key: str, current: int) -> int:
        prev = self._prev.get(key, 0)
        d = max(0, current - prev)
        self._prev[key] = current
        return d

    def _scrape_once(self) -> None:
        stats = self.shield.backend.read_stats()
        if not stats:
            return
        get = stats.get

        self.rx_packets.inc(self._delta("rx_packets", get("rx_packets", 0)))
        self.rx_bytes.inc(self._delta("rx_bytes", get("rx_bytes", 0)))

        for reason in ("denylist", "default", "ratelimit", "malformed"):
            key = f"dropped_{reason}"
            self.dropped.labels(reason=reason).inc(self._delta(key, get(key, 0)))

        for path in ("allowlist", "conntrack"):
            key = f"passed_{path}"
            self.passed.labels(path=path).inc(self._delta(key, get(key, 0)))

        for proto in ("tcp", "udp", "icmp", "other"):
            key = f"{proto}_packets"
            self.proto.labels(proto=proto).inc(self._delta(key, get(key, 0)))

        for flag in ("syn", "fin", "rst"):
            key = f"{flag}_packets"
            self.tcp_flags.labels(flag=flag).inc(self._delta(key, get(key, 0)))

        for rid, count in self.shield.backend.read_rule_hits().items():
            self.rule_hits.labels(rule_id=str(rid)).inc(self._delta(f"rule_{rid}", count))

        self.last_scrape.set(time.time())

    def run(self, stop_after: Optional[float] = None) -> None:
        start_http_server(self.port, registry=self.registry)
        log.info("Prometheus exporter on :%d (interval %.1fs)", self.port, self.interval)
        start = time.monotonic()
        while True:
            try:
                self._scrape_once()
            except Exception as e:    # noqa: BLE001
                log.exception("scrape failed: %s", e)
            if stop_after is not None and (time.monotonic() - start) >= stop_after:
                return
            time.sleep(self.interval)
