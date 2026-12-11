<div align="center">

<img src="logos/ramshield-logo.svg" width="132" alt="RamShield Logo" />

# RamShield

**Autonomous Linux Kernel-Bypass (XDP/eBPF) DDoS Defense, Identity-Aware Mitigation & Deterministic Replay Engine in Rust**

[![CI](https://github.com/muratwaktas/ramshield/actions/workflows/ci.yml/badge.svg)](https://github.com/muratwaktas/ramshield/actions/workflows/ci.yml)
[![Zero Unwrap](https://github.com/muratwaktas/ramshield/actions/workflows/lint-no-unwrap.yml/badge.svg)](https://github.com/muratwaktas/ramshield/actions/workflows/lint-no-unwrap.yml)
![Rust](https://img.shields.io/badge/Rust-2024%20Edition-orange?logo=rust)
![Dataplane](https://img.shields.io/badge/Dataplane-eBPF%20%2F%20XDP-10b981)
![Security](https://img.shields.io/badge/Crypto-SipHash--2--4%20%2B%20HMAC--SHA256-3b82f6)
![License](https://img.shields.io/badge/License-MIT-slate)

*Sovereign, self-hosted ingress defense — zero cloud dependency, zero external threat-feed lock-in, lock-free kernel fast paths.*

[Architecture](#system-architecture) • [Core Innovations](#engineering-highlights) • [Workspace Crates](#workspace-architecture) • [CLI & API](#cli--dashboard-api) • [Quick Start](#quick-start)

</div>

---

## Why RamShield?

Traditional WAFs and cloud scrubbers either force traffic through third-party proxies, suffer catastrophic false positives behind **Carrier-Grade NAT (CGNAT)**, or collapse under slow-ramp/encrypted floods. **RamShield** pushes mitigation down to the Linux NIC driver (`XDP/eBPF`) while keeping behavioral intelligence, deterministic rule execution, and forensic replay local and auditable.

| Capability | Traditional Rate Limiter / WAF | RamShield Defense Engine |
| :--- | :--- | :--- |
| **Packet Drop Layer** | User-space socket (`recv` overhead) | **Linux eBPF/XDP** (`BLOCKIP` + `BLOCKCIDR` + `BLOCKJA4` maps) |
| **Encrypted Bot Handling** | Plain IP ban (breaks CGNAT users) | **`#![no_std]` JA4 TLS/QUIC Fingerprint + SipHash-2-4 Challenge Cookies** |
| **L7 Pattern Engine** | Backtracking Regex (ReDoS risk) | **Verified Bytecode VM + Linear $O(n)$ Aho-Corasick DFA + Gas Cap** |
| **Cluster Coordination** | Blind gossip (single rogue peer can ban `/0`) | **Byzantine Quorum (`k-of-N`) + Peer Trust Score & Quarantine** |
| **Pre-Attack Readiness** | Reactive after threshold breach | **Holt-Winters + Bayesian Yellow-Alert `PreArm` Mesh Signal** |
| **Post-Incident Analysis** | Text logs | **`.rscap` CRC32 Flight Recorder + Deterministic What-If Replay** |

---

## System Architecture

```mermaid
flowchart TB
    NIC["Ingress NIC Packets (IPv4 / IPv6 / TCP / UDP / TLS / QUIC)"] --> XDP["eBPF XDP Engine (ramshield-xdp-bpf)<br/>L3/L4 Maps · BLOCKJA4 · SipHash-2-4 Cookie Check"]
    XDP -->|Drop / XDP_DROP| Dropped["Line-Rate Kernel Drop"]
    XDP -->|Pass + Telemetry| Det["Detection & CGNAT Classifier<br/>EWMA · CUSUM · RFC6598 Seqlock SHM"]

    Det --> Forecaster["Bayesian Forecaster & Holt-Winters<br/>Yellow-Alert Pre-Arming (Atomic Cutoffs)"]
    Det --> RuleVM["Rule Bytecode VM (ramshield-rules)<br/>Aho-Corasick DFA · AST<=8 · Gas<=10k · ArcSwap"]

    Forecaster -->|PreArmSignal| Mesh["Byzantine Quorum Mesh (ramshield-mesh)<br/>HMAC-SHA256 Envelope · AWORSet CRDT · k-of-N Vote"]
    Mesh -->|Confirmed CIDR / JA4 / IP| Enforce["Atomic Enforcement Service<br/>WAL Append-Before-Mutate · TTL Scheduler"]
    RuleVM -->|Block / Score Decision| Enforce

    Enforce -->|Update Maps| XDP
    Enforce --> Recorder[".rscap Flight Recorder (ramshield-recorder)<br/>RFLR CRC32 Segments + What-If Simulator"]
    Chaos["Red-Team Chaos Lab (src/engine/chaos.rs)<br/>6 Safety-Gated Attack Vectors"] --> RuleVM
    Chaos --> Recorder
```

---

## Engineering Highlights

### 1. Identity-Aware XDP + JA4 TLS/QUIC + CGNAT SipHash-2-4 Cookies
- **Shared `#![no_std]` Core**: The TLS/QUIC ClientHello **JA4 extractor** and **RFC-verified SipHash-2-4** cookie primitives ([`ja4_core.rs`](crates/ramshield-xdp/ramshield-xdp-bpf/src/ja4_core.rs)) run identically inside the eBPF XDP kernel program and user-space [`ramshield-types`](crates/ramshield-types/src/ja4.rs) / [`ramshield-cgnat`](crates/ramshield-cgnat/src/shm.rs).
- **CGNAT Collateral Protection**: Instead of blackholing an entire mobile carrier `100.64.0.0/10` subnet when bots mix with legitimate subscribers, offending client fingerprints are isolated directly in the `BLOCKJA4` LRU map.
- **Durable Recovery**: JA4 bans persist to segmented WAL (`WalEntry::BlockJa4` / `WalEntry::UnblockJa4`) and reconstruct automatically on restart via `replay_wal_into_store`.

### 2. Byzantine-Resilient Quorum Mesh & Predictive Yellow-Alert Pre-Arming
- **Quorum Consensus ([`quorum.rs`](crates/ramshield-mesh/src/quorum.rs))**: Remote CIDR/JA4 enforcement proposals require *k-of-N* distinct authenticated peers inside a configurable sliding window.
- **Rogue Peer Isolation**: Peers injecting overly broad masks (`< /16` IPv4 or `< /32` IPv6) or exceeding proposal rate budgets lose trust reputation and enter automatic quarantine; cryptographic envelope checks (`env.node_id` binding) prevent source spoofing.
- **Yellow-Alert Pre-Arming**: Before hard block thresholds trip, [`Forecaster`](crates/ramshield-forecasting/src/forecaster.rs) broadcasts `MeshMessage::PreArm` across the cluster, atomically tightening peer `TrafficCounters` detection cutoffs during attack ramps.

### 3. Hot-Swappable Deterministic Rule Bytecode VM & Live Red-Team Chaos Lab
- **Static Verifier + Linear DFA ([`ramshield-rules`](crates/ramshield-rules/src/lib.rs))**: JSON policies are verified at compile time against strict bounds (`MAX_RULES = 256`, `MAX_AST_DEPTH = 8`, `MAX_PATTERNS = 1,024`, `MAX_GAS_BUDGET = 10,000`), compiled into flat VM opcodes + case-insensitive **Aho-Corasick** automata, and hot-swapped zero-downtime via `ArcSwap<CompiledPolicy>`.
- **Built-in HTTP WAF Gate ([`waf.rs`](src/engine/waf.rs))**: Enforces bounded HTTP/1 framing (`CL.TE` smuggling, oversized headers, chunk validation) before delegating payload inspection to the live VM policy.
- **Chaos Simulator ([`chaos.rs`](src/engine/chaos.rs))**: Exercises 6 isolated adversary vectors (`VolumetricSynFlood`, `SlowRampDrip`, `CgnatSharedInfraMix`, `HttpSmugglingAndSqli`, `Ja4BotnetRotation`, `ByzantineRoguePeer`, or `FullSuite`), returning a graded `ChaosScorecard` (`A+`–`F`) with per-vector microsecond latency.

### 4. Attack Flight Recorder (`.rscap`) & What-If Policy Replay
- **Crash-Safe Binary Capture ([`ramshield-recorder`](crates/ramshield-recorder/src/format.rs))**: Writes `"RFLR"` v1 capture segments with per-frame CRC32 checksums, torn-tail recovery (`corrupt_tail_bytes` reporting), automatic segment rotation, and retention pruning alongside an in-memory timeline ring buffer.
- **Deterministic `WhatIfSimulator` ([`replay.rs`](crates/ramshield-recorder/src/replay.rs))**: Replays captured attack frames side-by-side against baseline vs tuned candidate policies (`ip_rps_threshold`, `pre_arm_tighten_factor`, `block_ja4_on_flood`, `cgnat_strict_protection`), quantifying **Time-to-Detect delta (`ttd_delta_ms`)**, **new JA4 catches**, and **prevented CGNAT collateral**.

### 5. Air-Gapped Defense Console & Hardened Control Plane
- **Zero-CDN Web UI ([`index.html`](src/dashboard/static/index.html))**: Self-contained console featuring 6 operational views (**Threat Quarantine**, **Telemetry & Forecasting**, **System Diagnostics**, **JA4 & Quorum**, **Rule VM Studio**, **Recorder & Chaos Lab**).
- **Defense-in-Depth Control Plane**: Constant-time Argon2 dashboard login + CSRF same-origin enforcement on state-changing HTTP POSTs + replay-protected HMAC-SHA256 IPC authentication (`ReadOnly`, `Operator`, `Admin`, `Telemetry` roles).

---

## Workspace Architecture

| Crate | Responsibility |
| :--- | :--- |
| [`ramshield`](src/) | Core engine orchestration, IPC server, Web Dashboard, WAF gate, Chaos Lab, `ramshield-cli` |
| [`ramshield-xdp`](crates/ramshield-xdp/) / `ramshield-xdp-bpf` | Linux eBPF/XDP loader, `BLOCKIP`/`BLOCKCIDR`/`BLOCKJA4` maps, `#![no_std]` SipHash + JA4 |
| [`ramshield-enforcement`](crates/ramshield-enforcement/) | WAL-before-mutate executor, XDP reconciliation, TTL expiration scheduler, Mesh handler |
| [`ramshield-detection`](crates/ramshield-detection/) | Sharded EWMA + CUSUM anomaly detection, subnet scan mitigation |
| [`ramshield-forecasting`](crates/ramshield-forecasting/) | Holt-Winters time-series forecasting, Bayesian hypotheses, Pre-Arm trigger |
| [`ramshield-mesh`](crates/ramshield-mesh/) | HMAC TCP mesh transport, AWORSet CRDT, Byzantine `QuorumTracker` |
| [`ramshield-rules`](crates/ramshield-rules/) | Static AST/gas verifier, Aho-Corasick multi-pattern DFA, `ArcSwap` bytecode VM |
| [`ramshield-recorder`](crates/ramshield-recorder/) | `.rscap` CRC32 binary flight recorder & deterministic `WhatIfSimulator` |
| [`ramshield-cgnat`](crates/ramshield-cgnat/) | RFC6598 CGNAT classifier & cacheline-aligned seqlock SHM challenge ring |
| [`ramshield-storage`](crates/ramshield-storage/) / [`ramwal`](crates/ramwal/) | Lock-free concurrent state store & segmented CRC32 write-ahead log |
| [`ramshield-protocol`](crates/ramshield-protocol/) / [`ramshield-config`](crates/ramshield-config/) | Versioned JSON IPC wire protocol with replay cache & strict TOML/env config validator |
| [`ramshield-types`](crates/ramshield-types/) / `ramshield-metrics` / `ramshield-analytics` | Shared network/JA4 types, Prometheus/SSE exporters, HLL & Count-Min Sketch |

---

## CLI & Dashboard API

### `ramshield-cli` Operations

```bash
# Cluster & enforcement status
ramshield-cli status --json
ramshield-cli stats
ramshield-cli check 198.51.100.10
ramshield-cli block 198.51.100.10 --reason manual --ttl 300

# JA4 TLS/QUIC fingerprint enforcement
ramshield-cli ja4-block 112233445566778899aabbccddeeff00 --reason botnet_rotator --ttl 600
ramshield-cli ja4-unblock 112233445566778899aabbccddeeff00

# Byzantine quorum, Rule VM hot-swap, Chaos Lab & Flight Replay
ramshield-cli quorum-status
ramshield-cli rules-verify policy.json
ramshield-cli rules-reload policy.json
ramshield-cli chaos full
ramshield-cli replay
ramshield-cli timeline --limit 64
```

### Dashboard REST / SSE Endpoints

| Endpoint | Method | Purpose |
| :--- | :--- | :--- |
| `/healthz`, `/livez`, `/metrics` | `GET` | Health status, liveness probe, Prometheus metrics |
| `/api/snapshot`, `/api/stream` | `GET` | Full state JSON snapshot & 100ms live SSE telemetry stream |
| `/api/ja4/active`, `/api/ja4/block` | `GET` / `POST` | Inspect & enforce XDP JA4 fingerprint blocks |
| `/api/mesh/quorum` | `GET` | Byzantine peer trust scores, quarantine count & Pre-Arm state |
| `/api/rules`, `/api/rules/verify`, `/api/rules/activate` | `GET` / `POST` | Inspect, dry-run verify & atomic `ArcSwap` hot-swap policy |
| `/api/recorder/timeline`, `/api/recorder/replay` | `GET` / `POST` | `.rscap` flight timeline & deterministic What-If simulator |
| `/api/chaos/run` | `POST` | Execute safety-gated red-team verification scenarios |

---

## Quick Start

### Linux (Full XDP/eBPF + Mesh Build)

```bash
git clone https://github.com/muratwaktas/ramshield.git
cd ramshield
cargo build --release --locked --features "full,mesh"

cp config.baseline.toml config.toml
# Replace the public dev-only loopback HMAC key before non-loopback deployment!
RAMSHIELD_AUTONOMOUS__ENABLED=false \
RAMSHIELD_NATIVE_INGEST__ENABLED=false \
RAMSHIELD_SYNPROXY__ENABLED=false \
./target/release/ramshield --config config.toml --no-xdp
```

---

## Verification & Engineering Standards

- **Zero `.unwrap()` / `.expect()` in Production**: Enforced via CI (`.github/workflows/lint-no-unwrap.yml`).
- **Workspace Checks**:
  ```bash
  cargo check --workspace --locked --all-targets --all-features
  cargo test --workspace --locked --features "full,mesh"
  cargo fmt --all -- --check
  cargo clippy --workspace --locked --features "full,mesh" --all-targets -- -D warnings
  ```

---

## Documentation & Attribution

- Extended guides: [`docs/QUICKSTART.md`](docs/QUICKSTART.md) · [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) · [`docs/SECURITY_GATEWAY.md`](docs/SECURITY_GATEWAY.md) · [`docs/INVARIANTS.md`](docs/INVARIANTS.md)
- Upstream foundation: [grep999/ramshield](https://github.com/grep999/ramshield)
- **License**: [MIT](LICENSE)
