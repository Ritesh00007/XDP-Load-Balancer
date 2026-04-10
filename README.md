# XDP Load Balancer

A high-performance Layer 4 (L4) load balancer built on Linux's eXpress Data Path (XDP) technology. Packet processing happens directly in the kernel driver layer — before the network stack — yielding near-wire-speed throughput with stateful connection tracking.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Features](#features)
- [Prerequisites](#prerequisites)
- [Building](#building)
- [Running](#running)
- [How It Works](#how-it-works)
- [Project Structure](#project-structure)
- [Limitations](#limitations)
- [Contributing](#contributing)
- [License](#license)

---

## Overview

Traditional load balancers operate in userspace, which means every packet traverses the full kernel network stack before being dispatched. XDP eliminates that overhead by hooking into the NIC driver layer via eBPF programs, allowing packet decisions (pass, drop, redirect, transmit) to be made at the earliest possible point.

This project implements a stateful L4 load balancer using:

- **Data plane** — an eBPF/XDP program written in C that performs connection tracking and DNAT.
- **Control plane** — a Go application that loads the BPF program, manages BPF maps, and registers backends.

---

## Architecture

```
                        ┌─────────────────────────────────────┐
                        │           Go Control Plane           │
                        │  - Loads & attaches XDP program      │
                        │  - Manages BPF maps                  │
                        │  - Registers backend servers         │
                        └──────────────┬──────────────────────┘
                                       │ BPF map updates
                        ┌──────────────▼──────────────────────┐
                        │         BPF Maps (Kernel)            │
                        │  backends[]      – backend pool      │
                        │  conntrack{}     – flow state        │
                        │  backend_count[] – active backends   │
                        └──────────────┬──────────────────────┘
                                       │
  NIC / loopback  ───► XDP Hook ───►  xdp_lb_prog()
                                       │
                       ┌───────────────▼──────────────────────┐
                       │           Packet Pipeline             │
                       │  1. Parse Ethernet / IP / TCP / UDP  │
                       │  2. Build flow key (5-tuple)          │
                       │  3. Lookup conntrack table            │
                       │     ├─ HIT  → use existing backend    │
                       │     └─ MISS → pick random backend     │
                       │                & store in conntrack   │
                       │  4. DNAT: rewrite dst IP + port       │
                       │  5. Recalculate IP checksum           │
                       │  6. XDP_TX — retransmit on same iface │
                       └──────────────────────────────────────┘
```

---

## Features

| Feature | Description |
|---|---|
| **Kernel-bypass processing** | XDP hook fires before the socket layer; no sk_buff allocation |
| **Stateful connection tracking** | 5-tuple flow key stored in a BPF hash map ensures session affinity |
| **Random backend selection** | New flows are distributed using `bpf_get_prandom_u32()` |
| **DNAT** | Destination IP and port rewritten in-place with checksum update |
| **Dynamic backend pool** | Up to 64 backends configurable at runtime via BPF array map |
| **TCP + UDP** | Both transport protocols supported |
| **Go control plane** | Uses the `cilium/ebpf` library — no CGo, no libbpf dependency at runtime |

---

## Prerequisites

| Dependency | Minimum Version | Purpose |
|---|---|---|
| Linux kernel | 5.9+ | XDP support + BTF |
| Go | 1.23+ | Build control plane |
| Clang / LLVM | 12+ | Compile BPF C to bytecode |
| libelf-dev | any | ELF object loading |
| libbpf-dev | 0.5+ | BPF helper headers |

Install on Debian/Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y clang llvm libelf-dev libbpf-dev linux-headers-$(uname -r)
```

Install Go (if not already present):

```bash
wget https://go.dev/dl/go1.23.0.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.23.0.linux-amd64.tar.gz
export PATH=$PATH:/usr/local/go/bin
```

---

## Building

### 1. Clone the repository

```bash
git clone https://github.com/Ritesh00007/XDP-Load-Balancer.git
cd XDP-Load-Balancer
```

### 2. Install Go toolchain dependencies

```bash
go mod download
go install github.com/cilium/ebpf/cmd/bpf2go@latest
export PATH=$PATH:$(go env GOPATH)/bin
```

### 3. Generate BPF bindings

`bpf2go` compiles the C data plane and generates Go bindings automatically:

```bash
go generate ./...
```

This produces `xdp_lb_bpf.go` and `xdp_lb_bpf.o`.

### 4. Build the binary

```bash
go build -o l4-lb .
```

---

## Running

> Root privileges are required to load BPF programs.

```bash
# Attach to loopback (testing)
sudo ./l4-lb lo

# Attach to a physical interface
sudo ./l4-lb eth0
```

On startup the program:
1. Attaches the XDP program to the specified interface.
2. Registers `127.0.0.1:8080` as the default backend.
3. Waits for `Ctrl+C` to gracefully detach.

To verify the load balancer is working, run a test server on the backend port:

```bash
# Terminal 1 — start a simple HTTP server
python3 -m http.server 8080

# Terminal 2 — start the load balancer
sudo ./l4-lb lo

# Terminal 3 — send traffic
curl http://127.0.0.1
```

---

## How It Works

### Data Plane (`bpf/xdp_lb.c`)

1. **Packet parsing** — walks Ethernet → IP → TCP/UDP headers with bounds checks required by the BPF verifier.
2. **Flow key** — builds a 5-tuple `{src_ip, dst_ip, src_port, dst_port, protocol}`.
3. **Connection tracking** — looks up the flow key in the `conntrack` hash map.
   - **Cache hit**: reuses the previously selected backend (session affinity).
   - **Cache miss**: picks a backend at random from the `backends` array and stores it.
4. **DNAT** — overwrites `iph->daddr` and the destination port field.
5. **Checksum** — recomputes the IP header checksum inline.
6. **`XDP_TX`** — retransmits the modified packet back out the same interface.

### Control Plane (`main.go`)

Uses `github.com/cilium/ebpf` to:
- Load the pre-compiled BPF object file embedded at build time.
- Attach it to the target interface via `link.AttachXDP`.
- Populate the `backends` and `backend_count` maps.
- Clean up (detach) on `SIGINT` / `SIGTERM`.

---

## Project Structure

```
.
├── bpf/
│   └── xdp_lb.c          # XDP/eBPF data plane (C)
├── pkg/
│   └── bpfutil/          # BPF utility helpers
├── main.go               # Go control plane entry point
├── xdp_lb_bpf.go         # Auto-generated BPF bindings (bpf2go)
├── xdp_lb_bpf.o          # Compiled BPF object
├── go.mod
└── go.sum
```

---

## Limitations

- **No reverse SNAT** — return packets are not rewritten; suitable for same-interface loopback testing or environments where the backend can route replies directly.
- **No health checking** — backends are assumed healthy; a failed backend stays in the pool until removed manually.
- **No persistence** — BPF maps are in-memory; backend configuration is lost on restart.
- **Single interface** — the program attaches to one interface at a time.
- **Experimental** — not intended for production use without further hardening.

---

## Contributing

Contributions, bug reports, and feature requests are welcome.

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature`
3. Commit your changes: `git commit -m "feat: add your feature"`
4. Push to your branch: `git push origin feature/your-feature`
5. Open a pull request

Please follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.

---

## License

This project is licensed under the **GNU General Public License v2.0** — the same license as the Linux kernel, as required when linking against kernel BPF helpers.

See [LICENSE](LICENSE) for the full text.
