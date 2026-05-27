# Ubuntu image with the full eBPF + benchmarking toolchain.
# Used because macOS hosts can't run BPF natively; this gives a reproducible
# Linux env that bind-mounts the source so the host filesystem is the source
# of truth.
#
#   make docker-build
#   make docker-shell           # interactive
#   make docker-shell <cmd>     # one-shot

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    clang \
    llvm \
    libbpf-dev \
    linux-headers-generic \
    linux-tools-common \
    linux-tools-generic \
    bpftool \
    iproute2 \
    iputils-ping \
    iperf3 \
    hping3 \
    tcpdump \
    python3 \
    python3-pip \
    python3-venv \
    && rm -rf /var/lib/apt/lists/*

# Python deps — installed system-wide inside the container for simplicity.
COPY pyproject.toml /tmp/pyproject.toml
RUN pip3 install --break-system-packages \
    pyyaml \
    jsonschema \
    prometheus-client \
    pytest \
    scapy

WORKDIR /work
