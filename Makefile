# NetShield — top-level orchestration
#
# All targets are runnable inside the project's Docker image (Ubuntu 24.04 with
# clang, libbpf-dev, kernel headers, scapy, hping3). On a Linux host with the
# same deps installed natively, they work directly.

CC      ?= clang
BPF_CFLAGS = -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 \
             -I/usr/include/$(shell uname -m)-linux-gnu \
             -Ibpf

BPF_SRC  := bpf/netshield.bpf.c
BPF_OBJ  := bpf/netshield.bpf.o

IFACE   ?= eth0
POLICY  ?= policy/example.yaml

.PHONY: help bpf install uninstall serve test compile show clean docker-build docker-shell benchmark attack-syn attack-udp

help:                  ## Print available targets
	@awk 'BEGIN {FS = ":.*##"; printf "Targets:\n"} /^[a-zA-Z_-]+:.*?##/ {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

bpf: $(BPF_OBJ)        ## Compile the XDP eBPF program (Linux only)

$(BPF_OBJ): $(BPF_SRC) bpf/netshield.h
	@if [ "$$(uname)" != "Linux" ]; then \
		echo "error: BPF compilation requires Linux. Use 'make docker-build && make docker-shell'."; \
		exit 1; \
	fi
	$(CC) $(BPF_CFLAGS) -c $(BPF_SRC) -o $(BPF_OBJ)
	@echo "Built $(BPF_OBJ). Inspect with: llvm-objdump -S $(BPF_OBJ)"

compile:               ## Validate a YAML policy without loading it
	python3 -m netshield.cli compile $(POLICY)

show:                  ## Print the compiled policy as JSON
	python3 -m netshield.cli show $(POLICY)

install: bpf           ## Load BPF program and apply policy on $$IFACE
	sudo python3 -m netshield.cli install --iface $(IFACE) --policy $(POLICY)

uninstall:             ## Detach XDP from $$IFACE
	sudo python3 -m netshield.cli uninstall --iface $(IFACE)

serve: bpf             ## Install + run Prometheus exporter on :9090
	sudo python3 -m netshield.cli serve --iface $(IFACE) --policy $(POLICY) --port 9090

test:                  ## Run userspace unit tests (works on macOS too)
	cd userspace && PYTHONPATH=. pytest -q

benchmark:             ## Throughput comparison: no-filter vs iptables vs netshield
	sudo bash benchmarks/run_throughput.sh

attack-syn:            ## SYN-flood mitigation test (requires hping3)
	sudo python3 benchmarks/attacks/syn_flood.py --target 127.0.0.1

attack-udp:            ## UDP-amplification mitigation test
	sudo python3 benchmarks/attacks/udp_amp.py --target 127.0.0.1

docker-build:          ## Build the Ubuntu Docker image with full eBPF toolchain
	docker build -t netshield-dev .

docker-shell: docker-build  ## Drop into the dev container (privileged, host net)
	docker run --rm -it --privileged --network host \
		-v $(PWD):/work -w /work netshield-dev bash

clean:                 ## Remove build artifacts
	rm -f $(BPF_OBJ)
	find . -name __pycache__ -type d -exec rm -rf {} +
	find . -name '*.pyc' -delete
