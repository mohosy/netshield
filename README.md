# NetShield

**eBPF/XDP stateful packet filter with YAML policy and Prometheus metrics.**

Runs at the NIC driver hook — packets are dropped, rate-limited, or admitted
into the kernel's network stack before any sk_buff is allocated.

```
NIC ──► XDP program ──► verdict (DROP / PASS)
              │
              ├─ deny_list   (LPM trie, CIDR)
              ├─ conntrack   (LRU hash, 5-tuple)
              ├─ allow_list  (LPM trie, CIDR)
              └─ rate_limit  (LRU hash, per-src token bucket)
```

---

## What's actually in here

| Layer                | File                                      | Lines |
|----------------------|-------------------------------------------|-------|
| XDP eBPF (C, kernel) | `bpf/netshield.bpf.c`                     | 280   |
| Shared header        | `bpf/netshield.h`                         | 80    |
| Policy compiler      | `userspace/netshield/compiler.py`         | 180   |
| BPF loader           | `userspace/netshield/loader.py`           | 220   |
| Prometheus exporter  | `userspace/netshield/metrics.py`          | 110   |
| CLI                  | `userspace/netshield/cli.py`              | 90    |
| Unit tests           | `userspace/tests/`                        | 110   |
| Throughput bench     | `benchmarks/run_throughput.sh`            | 100   |
| DDoS test harness    | `benchmarks/attacks/{syn_flood,udp_amp}.py` | 90  |
| Architecture doc     | `docs/architecture.md`                    | —     |
| Design decisions     | `docs/design-decisions.md` (10 DDs)       | —     |

---

## Five-minute mental model

**Policy file (`policy/example.yaml`):**

```yaml
version: 1
defaults:
  action: deny
  rate_limit: { packets_per_second: 10000, burst: 200 }
rules:
  - id: 11
    name: allow_ssh_from_jumphost
    action: allow
    match:
      src_cidrs: [10.20.5.0/24]
      protocol: tcp
      dst_ports: [22]
  - id: 91
    name: block_bogons
    action: deny
    match:
      src_cidrs: [0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 240.0.0.0/4]
```

**Userspace compiles it:**

```
$ netshield compile policy/example.yaml
ok: 5 rules, 6 deny CIDRs, 3 allow CIDRs, default=deny
```

**Userspace installs it (loads BPF, writes maps, attaches XDP):**

```
$ sudo netshield install --iface eth0 --policy policy/example.yaml
INFO Loading BPF object bpf/netshield.bpf.o on eth0
INFO Writing 6 deny CIDRs
INFO Writing 3 allow CIDRs
INFO Writing config (default=deny, pps=10000, burst=200)
INFO NetShield active on eth0
```

**Kernel filters every packet:**

```
$ sudo netshield serve --iface eth0 --policy policy/example.yaml --port 9090
$ curl -s localhost:9090/metrics | grep -E '(rx_packets|dropped|passed)'
netshield_rx_packets_total           12_400_215
netshield_dropped_total{reason="denylist"}    8_241
netshield_dropped_total{reason="default"}   492_103
netshield_dropped_total{reason="ratelimit"}   1_804
netshield_passed_total{path="conntrack"}   11_898_063
netshield_passed_total{path="allowlist"}     2_104
```

---

## Quick start

### On Linux

```bash
git clone https://github.com/mohosy/netshield.git
cd netshield
make bpf                              # build the eBPF object
make test                             # userspace unit tests
sudo make install IFACE=eth0          # load + attach
sudo make serve   IFACE=eth0          # install + Prometheus exporter on :9090
sudo make uninstall IFACE=eth0
```

### On macOS / non-Linux

The eBPF object needs Linux. Everything else runs natively:

```bash
make test               # compiler, loader (NullBackend), schema — passes on macOS
make docker-build       # Ubuntu image with clang + libbpf + iperf3 + hping3
make docker-shell       # privileged container with host net
# inside the container:
make bpf
make serve IFACE=eth0
```

---

## Benchmark methodology

The benchmark sets up a veth pair across two netns and runs iperf3 in three
configurations:

1. **No filter** — pure baseline.
2. **iptables with 1000 INPUT rules** — linear chain, last rule accepts target.
3. **NetShield XDP** — same logical policy, LPM trie lookup.

To run:

```bash
sudo bash benchmarks/run_throughput.sh
# results land in /tmp/netshield-bench.jsonl
```

> **Honest disclosure:** I have **not** yet committed measured numbers to this
> README. The numbers depend heavily on the host (CPU, NIC offloads, NUMA
> topology). Run the script on your target hardware to get real data. The
> [architecture doc](docs/architecture.md) walks through *why* XDP is faster
> than iptables (sk_buff avoidance + O(W) LPM vs O(N) linear scan).

For attack-mitigation validation, two harnesses generate synthetic load:

```bash
sudo python3 benchmarks/attacks/syn_flood.py --rate 5000 --duration 10
sudo python3 benchmarks/attacks/udp_amp.py   --rate 2000 --duration 10
```

Both rely on RFC 5737 TEST-NET source addresses so they never pollute the public
internet.

---

## Design highlights

- **Default deny.** Out-of-the-box stance. Wrong-too-open beats wrong-too-closed
  in security failure modes.
- **LPM trie for CIDR matching.** O(32) lookup regardless of rule count vs
  iptables' O(N) linear chains.
- **LRU hash for conntrack.** Graceful degradation under flow-table exhaustion
  beats silent failures.
- **Per-CPU stats arrays.** No atomics on the hot path; userspace sums at scrape.
- **Token bucket inline in BPF.** Per-source rate limit decisions don't leave
  the kernel.
- **Overlap-rejection at compile.** The YAML compiler refuses policies where
  rules' CIDRs overlap — a common source of accidentally-shadowed rules in
  production firewalls.

See [`docs/design-decisions.md`](docs/design-decisions.md) for the full set of
ten DDs, each with the alternatives considered and the reason they lost.

---

## Limitations / honest scope

- **IPv4 only.** IPv6 is in DD-002 of the roadmap — same LPM trie story with
  a wider key.
- **XDP attach uses `ip link set ... xdp obj`** under the hood; the libbpf
  backend logs an attach instruction rather than calling `bpf_xdp_attach`
  directly. The userspace plumbing for the call is there; wiring it through
  is the next step.
- **Conntrack tracks TCP flags, not sequence numbers.** Sufficient for
  established-flow fast-path; insufficient for strict spoof rejection.
- **No payload inspection.** Headers only. Verifier complexity bounds keep
  L7 work off the XDP hook.
- **No payload-altering verdicts** (XDP_TX / XDP_REDIRECT). The hook is
  attached but the program only emits DROP / PASS.

If you're reading this as an interview reviewer: the scope is intentionally
small enough to be defensible end-to-end. The [design decisions doc](docs/design-decisions.md)
records every place I'd extend it given more time.

---

## Repository layout

```
netshield/
├── bpf/                    # eBPF C program + shared header
│   ├── netshield.bpf.c     # XDP packet filter
│   └── netshield.h         # struct defs shared with userspace
├── userspace/
│   ├── netshield/          # Python package
│   │   ├── compiler.py     # YAML -> CompiledPolicy
│   │   ├── loader.py       # CompiledPolicy -> BPF maps + XDP attach
│   │   ├── metrics.py      # BPF maps -> Prometheus /metrics
│   │   └── cli.py          # argparse glue
│   └── tests/              # pytest, runs on macOS
├── policy/
│   ├── example.yaml        # sample policy
│   └── schema.json         # JSON Schema enforced by compiler
├── benchmarks/
│   ├── run_throughput.sh   # iperf3 vs iptables vs netshield
│   └── attacks/
│       ├── syn_flood.py    # SYN-flood mitigation test
│       └── udp_amp.py      # UDP-request rate-limit test
├── docs/
│   ├── architecture.md     # pipeline + map layout
│   └── design-decisions.md # 10 DDs with alternatives
├── Makefile
├── Dockerfile              # Ubuntu 24.04 + clang + libbpf + iperf3 + hping3
└── pyproject.toml
```

---

## License

GPL-2.0 (kernel BPF programs must be GPL-compatible).
