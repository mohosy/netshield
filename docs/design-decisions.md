# NetShield — Design Decisions

Each decision is recorded with the alternatives considered and the reason the
chosen path wins. If you're an interviewer reading this: every claim has a
defensible "why I rejected the alternative" answer.

---

## DD-001 — XDP, not TC

**Decision:** XDP (NIC driver) as the attach point, not TC (egress / ingress
qdisc) or netfilter.

**Alternatives rejected:**

- **TC:** runs *after* sk_buff allocation. For a drop-heavy firewall under
  attack load (SYN flood), that allocation is the bottleneck. XDP avoids it
  entirely. TC wins for shaping (kernel queueing primitives are there) — but
  shaping isn't a firewall job.
- **nftables / iptables:** legacy fast-path. O(rules) linear scan. Cannot
  match per-flow state at XDP-level speeds.

**Cost:** XDP runs at NIC driver level, which means we don't see local-loopback
packets and we don't get full sk_buff metadata. For a perimeter filter, fine.
For internal east-west filtering, you'd want a complementary TC layer.

---

## DD-002 — LPM trie for IP matching

**Decision:** `BPF_MAP_TYPE_LPM_TRIE` for both allow and deny lists.

**Alternatives rejected:**

- **HASH:** O(1) lookup but requires exact /32 matches. Real firewall rules
  are CIDR-based (10.0.0.0/8). Pre-expanding /8 into 16 M /32 entries is
  pathological.
- **ARRAY (radix-style):** would have to roll our own. LPM_TRIE is in-kernel
  and verifier-friendly.

**Tradeoff:** LPM lookup is O(W) = O(32) for IPv4 — slower than O(1) hash for
single-host policies. Acceptable: 32 cache-friendly comparisons is ~10 ns on
modern hardware, dwarfed by the rest of the XDP pipeline.

---

## DD-003 — LRU hash for conntrack, not regular hash

**Decision:** `BPF_MAP_TYPE_LRU_HASH` for the flow table.

**Alternatives rejected:**

- **HASH:** fixed capacity, no eviction. Under DDoS with many unique flows,
  the table fills and new flows silently fail to install. The firewall starts
  behaving as "default deny" which is the wrong failure mode (it blocks
  legitimate traffic during attack).
- **PERCPU_HASH:** lower contention but per-CPU partition makes
  cross-CPU flow lookup miss — and packets for the same flow can land on
  different cores via RSS.

**Tradeoff:** LRU adds eviction cost on insert. Worth it for graceful
degradation.

---

## DD-004 — Token bucket in BPF, not policer

**Decision:** Implement token bucket inline in the BPF program with map-backed
state.

**Alternatives rejected:**

- **TC policer (`tc filter add ... action police`):** mature, kernel-side, but
  lives in TC — too late.
- **Send to userspace for rate decisions:** every packet round-trip to
  userspace destroys the latency budget.

**Tradeoff:** bookkeeping inside BPF eats a few ns per packet. We pay it once
per packet, not per drop.

---

## DD-005 — YAML policy, not DSL

**Decision:** YAML with a JSON Schema, compiled to map writes.

**Alternatives rejected:**

- **A custom DSL (Suricata-style rule syntax):** more compact for power users,
  but every operator has to learn it. YAML is universal and version-controllable.
- **Go-style structs from code:** ties policy changes to code deploys.
- **Direct map writes via bpftool:** unauditable; no validation; no diff.

**Tradeoff:** YAML has parsing footguns (`yes`/`no` -> bool, leading zeros,
sexagesimal). We mitigate via a strict JSON Schema and `yaml.safe_load`.

---

## DD-006 — Default deny

**Decision:** Out-of-the-box `defaults.action: deny`.

**Reason:** Firewall failure modes that admit too much are worse than failure
modes that admit too little. If you don't know what to allow, allow nothing.

---

## DD-007 — Per-CPU stats arrays

**Decision:** Counters live in `PERCPU_ARRAY` maps.

**Alternatives rejected:**

- **Plain `ARRAY` with atomic_add:** correct but adds a LOCK XADD per packet.
- **Single accumulator updated by userspace ringbuf consumer:** complex; lost
  events on consumer lag.

**Tradeoff:** userspace must sum across CPUs at scrape time. Cheap (CPU count
is small) and only happens once per Prometheus scrape interval.

---

## DD-008 — No payload inspection

**Decision:** Headers only (L2/L3/L4). No deep packet inspection.

**Reason:** XDP gets a contiguous buffer view, but jumping past the L4 header
into payload bytes triggers verifier complexity bound issues fast. NetShield
is intentionally a perimeter rate-limiter / ACL — not a WAF or IDS.

---

## DD-009 — Reject exact-duplicate CIDRs, allow overlap

**Decision:** The compiler refuses policies where two rules in the same list
contain the *same exact* CIDR. Overlap (`10.0.0.0/8` and `10.1.0.0/16`) is
allowed.

**Reason:** Two writes to the same LPM trie key clobber each other — the
second `bpf_map_update_elem` wins, silently. The first rule's `rule_id` is lost
and its hit-counter stays at zero. That's a real bug.

Overlap, by contrast, is resolved correctly by LPM longest-prefix-match: a
broader rule (`/8`) and a narrower one (`/16`) coexist, and traffic from the
narrower range hits the narrower rule. That's exactly the operator's intent
when they write tiered policies (e.g., "everyone gets rate-limited; corp gets
no rate limit").

**Alternative considered:** match-aware shadow detection that looked at
(CIDR ∩ protocol ∩ dst_ports). Rejected because the current v0.1 BPF program
only filters on src_ip CIDR — protocol and dst_ports are recorded in the YAML
but not enforced at the kernel level. A check against shadow rules in fields
the kernel doesn't actually inspect would be misleading.

**v0.2 scope:** when the BPF program gains port-aware matching, this check
will be revisited to flag rules whose `(CIDR, proto, ports)` triples coincide.

---

## DD-010 — Test surface that doesn't require Linux

**Decision:** The `NullBackend` stub means the entire userspace stack
(compiler, loader, metrics exporter) is unit-tested on any host, including
macOS CI runners. Only the BPF object itself requires Linux.

**Reason:** Iteration speed. The "load BPF, attach XDP, run iperf" cycle is a
30-second feedback loop on Linux; on macOS via Docker it's 2 minutes. Keeping
the policy logic OS-independent lets the user develop on their laptop and only
boot Linux for the integration test.
