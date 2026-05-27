/* SPDX-License-Identifier: GPL-2.0
 * NetShield — XDP stateful packet filter.
 *
 * Runs at the earliest possible Linux ingress point: the NIC driver, before
 * any sk_buff allocation. Verdicts:
 *   XDP_DROP     — packet never enters the kernel network stack
 *   XDP_PASS     — packet proceeds normally
 *   XDP_TX       — bounce back out the same iface (not used here)
 *   XDP_REDIRECT — punt to another iface or AF_XDP socket (not used here)
 *
 * Policy model (default-deny):
 *   1. Parse Ethernet -> IPv4 -> {TCP, UDP, ICMP}.   Malformed -> DROP.
 *   2. Look up src_ip in deny_list (LPM trie, CIDR-aware).   Hit -> DROP.
 *   3. Look up 5-tuple in conntrack.   Hit (established flow) -> PASS.
 *   4. Look up src_ip in allow_list.   Miss -> default action (deny).
 *   5. Apply per-src_ip token-bucket rate limit.   Empty bucket -> DROP.
 *   6. Insert flow into conntrack, PASS.
 *
 * All counters are per-CPU to eliminate cache-line contention.
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "netshield.h"

char LICENSE[] SEC("license") = "GPL";

/* ============================================================
 * Maps
 * ============================================================ */

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct lpm_v4_key);
    __type(value, __u32);                /* rule_id */
    __uint(max_entries, MAX_CIDR_RULES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} deny_list SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct lpm_v4_key);
    __type(value, __u32);                /* rule_id */
    __uint(max_entries, MAX_CIDR_RULES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} allow_list SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct flow_key);
    __type(value, struct flow_state);
    __uint(max_entries, MAX_FLOWS);
} conntrack SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u32);                  /* src_ip */
    __type(value, struct rate_bucket);
    __uint(max_entries, MAX_RATE_BUCKETS);
} rate_limit SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, MAX_RULES);
} rule_hits SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct stats);
    __uint(max_entries, 1);
} global_stats SEC(".maps");

/* Single-entry config map so the userspace can tune defaults without
 * recompiling. Key 0 = config struct. */
struct config {
    __u32 default_action;        /* VERDICT_ALLOW or VERDICT_DENY */
    __u32 rate_limit_default;    /* pps */
    __u32 rate_burst_default;
    __u32 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct config);
    __uint(max_entries, 1);
} cfg_map SEC(".maps");

/* ============================================================
 * Helpers
 * ============================================================ */

static __always_inline void bump_stat(__u64 *field, __u32 bytes)
{
    /* PERCPU_ARRAY values are CPU-local — no atomics needed. */
    if (field) {
        *field += 1;
        (void)bytes;
    }
}

static __always_inline struct stats *get_stats(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&global_stats, &zero);
}

static __always_inline struct config *get_cfg(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&cfg_map, &zero);
}

static __always_inline void hit_rule(__u32 rule_id)
{
    __u64 *v = bpf_map_lookup_elem(&rule_hits, &rule_id);
    if (v) *v += 1;
}

/* Token bucket: returns 1 if a packet is allowed, 0 if rate-limited. */
static __always_inline int rate_check(__u32 src_ip, __u64 now_ns,
                                      __u32 default_pps, __u32 default_burst)
{
    struct rate_bucket *b = bpf_map_lookup_elem(&rate_limit, &src_ip);
    if (!b) {
        struct rate_bucket fresh = {
            .tokens         = default_burst,
            .last_refill_ns = now_ns,
            .capacity       = default_burst,
            .refill_per_sec = default_pps,
        };
        bpf_map_update_elem(&rate_limit, &src_ip, &fresh, BPF_ANY);
        return 1;
    }
    __u64 elapsed_ns = now_ns - b->last_refill_ns;
    __u64 refill = (elapsed_ns * b->refill_per_sec) / 1000000000ULL;
    if (refill) {
        __u64 new_tokens = b->tokens + refill;
        if (new_tokens > b->capacity) new_tokens = b->capacity;
        b->tokens = new_tokens;
        b->last_refill_ns = now_ns;
    }
    if (b->tokens == 0) return 0;
    b->tokens -= 1;
    return 1;
}

/* ============================================================
 * Main XDP program
 * ============================================================ */

SEC("xdp")
int netshield_xdp(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct stats *st = get_stats();
    struct config *cfg = get_cfg();
    __u32 default_action = cfg ? cfg->default_action : VERDICT_DENY;
    __u32 default_pps    = cfg ? cfg->rate_limit_default : 10000;
    __u32 default_burst  = cfg ? cfg->rate_burst_default : 200;

    if (st) {
        st->rx_packets += 1;
        st->rx_bytes   += (data_end - data);
    }

    /* ----- L2: Ethernet ----- */
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        if (st) st->dropped_malformed += 1;
        return XDP_DROP;
    }
    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        /* IPv6 / ARP / etc. — pass through. NetShield is IPv4-only for now. */
        return XDP_PASS;
    }

    /* ----- L3: IPv4 ----- */
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) {
        if (st) st->dropped_malformed += 1;
        return XDP_DROP;
    }
    if (ip->ihl < 5) {
        if (st) st->dropped_malformed += 1;
        return XDP_DROP;
    }
    void *l4 = (void *)ip + (ip->ihl * 4);
    if (l4 > data_end) {
        if (st) st->dropped_malformed += 1;
        return XDP_DROP;
    }

    __u32 src_ip = ip->saddr;
    __u32 dst_ip = ip->daddr;
    __u16 src_port = 0, dst_port = 0;
    __u8 tcp_flags = 0;

    /* ----- L4: TCP / UDP / ICMP ----- */
    switch (ip->protocol) {
    case IPPROTO_TCP: {
        struct tcphdr *t = l4;
        if ((void *)(t + 1) > data_end) {
            if (st) st->dropped_malformed += 1;
            return XDP_DROP;
        }
        src_port = t->source;
        dst_port = t->dest;
        tcp_flags = ((__u8 *)t)[13];   /* the byte holding SYN/FIN/RST/ACK */
        if (st) {
            st->tcp_packets += 1;
            if (tcp_flags & 0x02) st->syn_packets += 1;
            if (tcp_flags & 0x01) st->fin_packets += 1;
            if (tcp_flags & 0x04) st->rst_packets += 1;
        }
        break;
    }
    case IPPROTO_UDP: {
        struct udphdr *u = l4;
        if ((void *)(u + 1) > data_end) {
            if (st) st->dropped_malformed += 1;
            return XDP_DROP;
        }
        src_port = u->source;
        dst_port = u->dest;
        if (st) st->udp_packets += 1;
        break;
    }
    case IPPROTO_ICMP:
        if (st) st->icmp_packets += 1;
        break;
    default:
        if (st) st->other_packets += 1;
        break;
    }

    /* ----- Stage 1: deny list (LPM trie / CIDR) ----- */
    struct lpm_v4_key k = { .prefixlen = 32, .addr = src_ip };
    __u32 *deny_rule = bpf_map_lookup_elem(&deny_list, &k);
    if (deny_rule) {
        hit_rule(*deny_rule);
        if (st) st->dropped_denylist += 1;
        return XDP_DROP;
    }

    /* ----- Stage 2: conntrack fast-path ----- */
    struct flow_key fk = {
        .src_ip   = src_ip,
        .dst_ip   = dst_ip,
        .src_port = src_port,
        .dst_port = dst_port,
        .proto    = ip->protocol,
    };
    struct flow_state *fs = bpf_map_lookup_elem(&conntrack, &fk);
    if (fs) {
        __u64 now = bpf_ktime_get_ns();
        fs->last_seen_ns = now;
        fs->packets     += 1;
        fs->bytes       += (data_end - data);
        if (ip->protocol == IPPROTO_TCP) {
            if (tcp_flags & 0x02) fs->state = FLOW_SYN_SENT;
            else if (tcp_flags & 0x12) fs->state = FLOW_SYN_ACK_SEEN;
            else if (tcp_flags & 0x10) {
                if (fs->state < FLOW_ESTABLISHED) fs->state = FLOW_ESTABLISHED;
            }
            if (tcp_flags & 0x01) fs->state = FLOW_FIN_SEEN;
            if (tcp_flags & 0x04) fs->state = FLOW_CLOSED;
        }
        if (st) st->passed_conntrack += 1;
        return XDP_PASS;
    }

    /* ----- Stage 3: allow list (LPM trie) ----- */
    __u32 *allow_rule = bpf_map_lookup_elem(&allow_list, &k);
    if (!allow_rule && default_action == VERDICT_DENY) {
        if (st) st->dropped_default += 1;
        return XDP_DROP;
    }

    /* ----- Stage 4: per-source rate limit ----- */
    __u64 now = bpf_ktime_get_ns();
    if (!rate_check(src_ip, now, default_pps, default_burst)) {
        if (st) st->dropped_ratelimit += 1;
        return XDP_DROP;
    }

    /* ----- Stage 5: new flow — install in conntrack and pass ----- */
    struct flow_state new_fs = {
        .first_seen_ns = now,
        .last_seen_ns  = now,
        .packets       = 1,
        .bytes         = (__u32)(data_end - data),
        .rule_id       = allow_rule ? *allow_rule : 0,
        .state         = (ip->protocol == IPPROTO_TCP && (tcp_flags & 0x02))
                         ? FLOW_SYN_SENT : FLOW_NEW,
        .direction     = 0,
    };
    bpf_map_update_elem(&conntrack, &fk, &new_fs, BPF_ANY);

    if (allow_rule) hit_rule(*allow_rule);
    if (st) st->passed_allowlist += 1;
    return XDP_PASS;
}
