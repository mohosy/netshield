"""NetShield — eBPF/XDP stateful packet filter.

This package contains the userspace plane:

    compiler   YAML policy file  ->  validated rule set
    loader     Compiled rule set ->  BPF maps populated, XDP attached
    metrics    BPF maps          ->  Prometheus metrics endpoint
    cli        Command-line entrypoint glue
"""
__version__ = "0.1.0"
