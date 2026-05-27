# NetShield — Architecture

## Two planes

```
┌─────────────────────────────────────────────────────────────┐
│                      USERSPACE                              │
│                                                             │
│   policy/example.yaml                                       │
│        │                                                    │
│        ▼                                                    │
│   netshield.compiler  ──┐                                   │
│        │                │                                   │
│        ▼                ▼                                   │
│   CompiledPolicy   schema.json                              │
│        │                                                    │
│        ▼                                                    │
│   netshield.loader  ──libbpf──►  BPF maps  (kernel-side)    │
│        │                                                    │
│        ▼                                                    │
│   netshield.metrics ──polls──►   BPF maps                   │
│        │                                                    │
│        ▼                                                    │
│   :9090/metrics  (Prometheus scrape)                        │
│                                                             │
├─────────────────────────────────────────────────────────────┤
│                      KERNEL  (XDP hook)                     │
│                                                             │
│   NIC ──► XDP program (bpf/netshield.bpf.c) ──► verdict     │
│                                                             │
│   Maps:                                                     │
│     deny_list      (LPM trie, CIDR-aware)                   │
│     allow_list     (LPM trie, CIDR-aware)                   │
│     conntrack      (LRU hash, 5-tuple)                      │
│     rate_limit     (LRU hash, src-ip token bucket)          │
│     rule_hits      (per-CPU array)                          │
│     global_stats   (per-CPU array)                          │
│     cfg_map        (single-entry array)                     │
└─────────────────────────────────────────────────────────────┘
```

## Packet pipeline (per packet, in-kernel)

```
            ┌──────────────┐
   ingress  │  XDP entry   │
   ────────►│  parse L2/L3 │
            └──────┬───────┘
                   │ malformed
                   ├────────────────► XDP_DROP  (dropped_malformed++)
                   │
                   ▼
            ┌──────────────────┐
            │ LPM lookup       │
            │   deny_list      │
            └──────┬───────────┘
                   │ hit
                   ├────────────────► XDP_DROP  (dropped_denylist++)
                   │
                   ▼ miss
            ┌──────────────────┐
            │ flow_key lookup  │
            │   conntrack      │
            └──────┬───────────┘
                   │ hit
                   ├────────────────► XDP_PASS  (passed_conntrack++)
                   │
                   ▼ miss
            ┌──────────────────┐
            │ LPM lookup       │
            │   allow_list     │
            └──────┬───────────┘
                   │ miss + default-deny
                   ├────────────────► XDP_DROP  (dropped_default++)
                   │
                   ▼ hit, or default-allow
            ┌──────────────────┐
            │ token bucket     │
            │   rate_limit     │
            └──────┬───────────┘
                   │ no tokens
                   ├────────────────► XDP_DROP  (dropped_ratelimit++)
                   │
                   ▼ ok
            ┌──────────────────┐
            │ insert flow into │
            │   conntrack      │
            └──────┬───────────┘
                   ▼
                 XDP_PASS  (passed_allowlist++)
```

## Why XDP and not TC / nftables / iptables

| Hook     | Where it runs                | Cost per packet                       |
|----------|------------------------------|---------------------------------------|
| XDP      | NIC driver, before sk_buff   | ~25–50 ns (drop) on stock x86 server  |
| TC       | After sk_buff alloc          | ~150–300 ns                           |
| netfilter (iptables/nftables) | After routing decision | ~300 ns + O(rules) for linear chains |

Dropping at XDP means the packet never allocates an sk_buff. On a 10 Gbps link
with small packets, that's the difference between sustaining line rate and
being CPU-bound at 2–3 Gbps.

LPM tries give us **O(W)** lookup where W is the address width (32 for IPv4) —
constant cost regardless of rule count. iptables linear chains are O(N).

## Data structures cheat sheet

- **LPM_TRIE** — longest-prefix match. Stores CIDRs at variable mask lengths.
  Lookup cost is bounded by IPv4 width (32). Used for deny + allow lists.

- **LRU_HASH** — bounded-size hash with least-recently-used eviction. Used for
  conntrack (65 k flows) and the rate-limiter token-bucket store (16 k buckets).
  When the table is full, the verifier guarantees eviction is O(1) amortised.

- **PERCPU_ARRAY** — one slot per online CPU, no atomics needed for writes.
  Used for hot counters (rx_packets, drops). Userspace reads sum across all CPUs.

## Stateful TCP tracking

The conntrack map remembers each 5-tuple. The TCP state byte is updated based on
control flags observed in the packet:

```
                     SYN
   FLOW_NEW ──────────────────► FLOW_SYN_SENT
                                       │ SYN+ACK
                                       ▼
                                FLOW_SYN_ACK_SEEN
                                       │ ACK
                                       ▼
                                FLOW_ESTABLISHED
                                       │ FIN
                                       ▼
                                FLOW_FIN_SEEN
                                       │ ACK (final)
                                       ▼
                                FLOW_CLOSED
```

This is intentionally simpler than netfilter conntrack — we don't track sequence
numbers, only flags. That gets us per-flow accounting without the verifier
complaints from large helper-call chains.

## What v0.2 will add

- IPv6 (struct lpm_v6_key + parallel maps).
- Real `bpf_xdp_attach()` call (current code shells out to `ip link`).
- Sequence-number-aware conntrack for stricter spoof rejection.
- AF_XDP redirect for slow-path inspection (sFlow-style sampling).
- Native libbpf skeletons (replace ctypes glue).
