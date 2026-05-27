/* SPDX-License-Identifier: GPL-2.0
 * NetShield — shared definitions between kernel BPF and userspace.
 *
 * Compiled into both:
 *   - bpf/netshield.bpf.c (kernel XDP program)
 *   - userspace loaders (via ctypes / cffi / Cython bindings)
 *
 * Keep this file dependency-free (no Linux-specific includes) so userspace
 * Python on macOS can ctypes-parse it during testing.
 */
#ifndef NETSHIELD_H
#define NETSHIELD_H

#include <linux/types.h>

/* ---- Verdicts ---------------------------------------------------------- */
/* Encoded in the rule_id high bits so a single hit-counter index gives us
 * both the rule and what the rule did. */
#define VERDICT_ALLOW       0
#define VERDICT_DENY        1
#define VERDICT_RATE_LIMIT  2

/* ---- Map capacities ---------------------------------------------------- */
#define MAX_CIDR_RULES      8192
#define MAX_FLOWS           65536
#define MAX_RATE_BUCKETS    16384
#define MAX_RULES           256

/* ---- LPM trie key (CIDR matching) -------------------------------------- */
struct lpm_v4_key {
    __u32 prefixlen;    /* 0–32, REQUIRED first field for LPM_TRIE */
    __u32 addr;         /* network byte order */
};

/* ---- Flow key (5-tuple) ------------------------------------------------ */
struct flow_key {
    __u32 src_ip;       /* network byte order */
    __u32 dst_ip;       /* network byte order */
    __u16 src_port;     /* network byte order */
    __u16 dst_port;     /* network byte order */
    __u8  proto;        /* IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP */
    __u8  _pad[3];      /* explicit pad — eBPF verifier hates uninit padding */
};

/* ---- Flow state -------------------------------------------------------- */
#define FLOW_NEW           0
#define FLOW_SYN_SENT      1
#define FLOW_SYN_ACK_SEEN  2
#define FLOW_ESTABLISHED   3
#define FLOW_FIN_SEEN      4
#define FLOW_CLOSED        5

struct flow_state {
    __u64 first_seen_ns;
    __u64 last_seen_ns;
    __u64 packets;
    __u64 bytes;
    __u32 rule_id;      /* which rule admitted this flow */
    __u8  state;        /* FLOW_* */
    __u8  direction;    /* 0 = inbound, 1 = outbound */
    __u8  _pad[2];
};

/* ---- Token bucket (rate limit, per src_ip) ----------------------------- */
struct rate_bucket {
    __u64 tokens;           /* fixed-point: 1 token == 1 packet */
    __u64 last_refill_ns;
    __u64 capacity;         /* burst size */
    __u64 refill_per_sec;   /* steady-state rate */
};

/* ---- Global stats (per-CPU array, key 0) ------------------------------- */
struct stats {
    __u64 rx_packets;
    __u64 rx_bytes;
    __u64 dropped_denylist;
    __u64 dropped_default;
    __u64 dropped_ratelimit;
    __u64 dropped_malformed;
    __u64 passed_allowlist;
    __u64 passed_conntrack;
    __u64 tcp_packets;
    __u64 udp_packets;
    __u64 icmp_packets;
    __u64 other_packets;
    __u64 syn_packets;
    __u64 fin_packets;
    __u64 rst_packets;
};

#endif /* NETSHIELD_H */
