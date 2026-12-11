# RamShield — Self-Hosted Linux Ingress Defense in Rust

High-throughput, self-hosted DDoS & Layer-7 mitigation engine written in Rust — combining kernel-bypass **XDP/eBPF**, **JA4 TLS/QUIC fingerprinting**, **CGNAT-safe SipHash challenge cookies**, a **hot-swappable bytecode WAF VM**, **Byzantine-resilient mesh consensus**, and an **Attack Flight Recorder with deterministic What-If replay**.

> Forked & extended from [grep999/ramshield](https://github.com/grep999/ramshield) with full engineering extensions for identity-aware mitigation, Byzantine quorum resilience, live chaos testing, and policy simulation.

---

## Core Pipeline

```text
ingress packet / L7 proxy telemetry
  ├─► XDP/eBPF (L3/L4 + JA4 TLS/QUIC + SipHash-2-4 Challenge Cookies)
  ├─► Detection & Forecasting (EWMA + CUSUM + Holt-Winters + Yellow-Alert Pre-Arm)
  ├─► CGNAT Shield (shared carrier IP isolation vs per-JA4 bot eviction)
  ├─► Rule Bytecode VM (Aho-Corasick multi-pattern DFA + bounded gas + ArcSwap)
  ├─► Byzantine Quorum Mesh (k-of-N peer consensus + trust score / quarantine)
  └─► WAL + .rscap Flight Recorder ──► Deterministic What-If Policy Replay
```

---

## Key Capabilities Added & Hardened

### 1. Identity-Aware XDP + JA4 TLS/QUIC + CGNAT Challenge Cookies
- `#![no_std]` TLS/QUIC ClientHello **JA4 fingerprint** parser and **RFC SipHash-2-4** stateless cookie verifier shared across kernel XDP (`ramshield-xdp-bpf`), `ramshield-types`, and `ramshield-cgnat` SHM.
- Stops botnets rotating across IPs (including behind CGNAT `100.64.0.0/10`) by dropping offending JA4 signatures in `BLOCKJA4` without causing collateral bans for innocent CGNAT subscribers.
- Crash-durable via `WalEntry::BlockJa4` / `WalEntry::UnblockJa4` and `replay_wal_into_store`.

### 2. Byzantine-Resilient Quorum Mesh & Predictive Yellow-Alert Pre-Arming
- **Quorum Consensus (`ramshield-mesh::quorum`)**: Requires *k-of-N* distinct HMAC-authenticated peers before enforcing remote CIDR/JA4 blocks.
- **Byzantine Guard**: Automatically penalizes trust scores and quarantines rogue peers attempting overly broad prefix floods (`< /16` IPv4 / `< /32` IPv6) or proposal floods.
- **Yellow-Alert Pre-Arming**: `Forecaster` emits `PreArmSignal` over the mesh before hard thresholds trip, atomically tightening peer detection cutoffs via lock-free counters.

### 3. Hot-Swappable Deterministic Rule Bytecode VM & Red-Team Chaos Lab
- **`crates/ramshield-rules`**: JSON Rule DSL verified statically for AST depth (`<= 8`), rule count (`<= 256`), and worst-case gas budget (`<= 10,000`), compiled into linear bytecode + single-pass ASCII case-insensitive **Aho-Corasick** automata and swapped atomically via `ArcSwap<CompiledPolicy>`.
- **`src/engine/chaos.rs`**: Safety-gated adversary simulator (`VolumetricSynFlood`, `SlowRampDrip`, `CgnatSharedInfraMix`, `HttpSmugglingAndSqli`, `Ja4BotnetRotation`, `ByzantineRoguePeer`, `FullSuite`) producing live scorecards and feeding the flight recorder.

### 4. Attack Flight Recorder (`.rscap`) & What-If Policy Replay
- **`crates/ramshield-recorder`**: Bounded binary `.rscap` capture format (`"RFLR"` header + per-frame CRC32 + torn-tail recovery + size/retention rotation) alongside an in-memory ring buffer.
- **`WhatIfSimulator`**: Deterministically replays captured traffic streams side-by-side under baseline vs candidate policies to measure **TTD delta**, **new JA4 catches**, and **prevented CGNAT collateral**.

### 5. Air-Gapped Operations Console & HMAC-Signed CLI
- Self-hosted Web Console (`src/dashboard/static/index.html`, zero external CDN/font dependencies) with dedicated tabs for **Threat Quarantine**, **Telemetry & Forecasting**, **System Diagnostics**, **JA4 & Quorum**, **Rule VM Studio**, and **Recorder & Chaos Lab**.
- CSRF same-origin protection on state-mutating POST endpoints and full HMAC-SHA256 IPC auth in `ramshield-cli`.

---

## Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `ramshield` | Main daemon (`src/main.rs`), CLI (`src/cli.rs`), Web Dashboard, WAF, Chaos Lab |
| `ramshield-xdp` / `ramshield-xdp-bpf` | Linux eBPF/XDP packet & JA4 drop engine |
| `ramshield-enforcement` | Atomic WAL + XDP + Mesh CRDT + TTL expiration service |
| `ramshield-detection` | Per-IP / subnet EWMA & CUSUM anomaly detection |
| `ramshield-forecasting` | Holt-Winters + Bayesian hypothesis & predictive Pre-Arm engine |
| `ramshield-mesh` | Authenticated TCP gossip, AWORSet CRDT, Byzantine Quorum tracker |
| `ramshield-rules` | Verified Rule Bytecode VM + Aho-Corasick DFA + `ArcSwap` hot-swap |
| `ramshield-recorder` | `.rscap` CRC32 binary flight recorder & What-If replay simulator |
| `ramshield-cgnat` | CGNAT classification & lock-free seqlock SHM bridge |
| `ramshield-storage` / `ramwal` | Lock-free state store & crash-safe segmented WAL |
| `ramshield-protocol` / `ramshield-config` | HMAC-signed JSON IPC protocol & validated TOML configuration |
| `ramshield-types` / `ramshield-metrics` / `ramshield-analytics` | Shared primitives, Prometheus/SSE telemetry, HLL/CMS sketches |

---

## Quick Start

### Build & Run (Linux — full XDP/eBPF support)

```bash
cargo build --release --locked --features full
cp config.baseline.toml config.toml

RAMSHIELD_AUTONOMOUS__ENABLED=false \
RAMSHIELD_NATIVE_INGEST__ENABLED=false \
RAMSHIELD_SYNPROXY__ENABLED=false \
./target/release/ramshield --config config.toml --no-xdp
```

### CLI Operations (`ramshield-cli`)

```bash
ramshield-cli status
ramshield-cli stats
ramshield-cli check <ip>
ramshield-cli block <ip> --reason manual --ttl 300
ramshield-cli ja4-block <32-hex-ja4> --reason botnet --ttl 600
ramshield-cli ja4-unblock <32-hex-ja4>
ramshield-cli quorum-status
ramshield-cli rules-verify policy.json
ramshield-cli rules-reload policy.json
ramshield-cli chaos full
ramshield-cli replay
ramshield-cli timeline --limit 64
```

### Health & Observability

```bash
curl http://127.0.0.1:9999/healthz
curl http://127.0.0.1:9999/metrics
```

---

## Verification & CI

```bash
# Linux full workspace check (requires bpf-linker & bpfel-unknown-none for XDP)
cargo check --workspace --locked --all-targets --all-features
cargo test --workspace --locked --features full
cargo fmt --all -- --check
cargo clippy --workspace --locked --features full --all-targets -- -D warnings
```

- Production code enforces zero `.unwrap()` / `.expect()` (`.github/workflows/lint-no-unwrap.yml`).
- For detailed architecture & configuration reference, see [docs/QUICKSTART.md](docs/QUICKSTART.md), [docs/CONFIGURATION.md](docs/CONFIGURATION.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and [docs/SECURITY_GATEWAY.md](docs/SECURITY_GATEWAY.md).

## License

MIT
