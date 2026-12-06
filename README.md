# RelayGuard

SSRF-hardened webhook delivery gateway and monitoring console built with **Node.js 24, TypeScript, Express, SQLite (WAL), React, Vite, and Tailwind CSS**.

---

## Features

- **Egress SSRF & DNS-Rebinding Firewall (`server/src/security/ssrfGuard.ts`)**
  - Blocks IPv4 loopback (`127.0.0.0/8`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local / cloud IMDS (`169.254.0.0/16`), CGNAT (`100.64/10`), multicast, and reserved ranges.
  - Expands IPv6 addresses to block loopback (`::1`), ULA (`fc00::/7`), link-local (`fe80::/10`), zone IDs (`%eth0`), NAT64 (`64:ff9b::/96`), and IPv4-mapped IPv6 bypasses (`[::ffff:127.0.0.1]`, `[::ffff:7f00:1]`, `[::ffff:169.254.169.254]`).
  - Rejects non-HTTP schemes (`file://`, `gopher://`), embedded `user:pass@` credentials, decimal/hex IP literals, and DNS answers containing any private IP.
  - **Socket IP Pinning:** Passes a custom `lookup` callback to `http.request` / `https.request` pinned to the verified public IP (with TLS `servername` preserved for SNI) and disables automatic `3xx` redirects.
- **HMAC-SHA256 Signing & Key Rotation (`server/src/security/signer.ts`)**
  - Signs `"{timestamp}.{deliveryId}.{rawBody}"` with SHA-256 HMAC.
  - Verifies via `crypto.timingSafeEqual` with configurable replay tolerance (`SIGNATURE_TOLERANCE_SEC=300`).
  - `POST /api/endpoints/:id/rotate-secret` emits dual `v1=` signatures during the rotation grace window (`ROTATION_GRACE_SEC`).
- **Delivery Worker, Circuit Breakers & DLQ Replay (`server/src/engine/`)**
  - Transactional event fan-out with atomic `Idempotency-Key` deduplication.
  - Compare-and-set worker leases (`locked_until`) with stale-lease recovery.
  - Jittered exponential backoff retries feeding into Dead-Letter Queue (`dead_letter`) single and bulk replay endpoints.
  - Per-endpoint circuit breaker (`CLOSED` -> `OPEN` -> `HALF_OPEN` probe).
- **Observability & UI (`client/` + `/metrics`)**
  - Prometheus metrics at `GET /metrics` (`relayguard_deliveries_total`, `relayguard_ssrf_blocks_total`, `relayguard_delivery_latency_ms`, `relayguard_circuit_open_endpoints`).
  - 5-tab React dashboard covering Telemetry, Endpoints, Deliveries & DLQ, SSRF Firewall Analyzer, and HMAC Playground.

See [docs/architecture.md](./docs/architecture.md) for sequence diagrams and threat-model notes.

---

## Quick Start (Local)

Requires **Node.js 24+** (`node:sqlite` built-in — no external database or Docker daemon needed for local mode).

```bash
# 1. Install backend & frontend dependencies
npm run install:all

# 2. Launch Express engine (:4000) + React console (:5173)
npm run dev
```

Open `http://localhost:5173` — RelayGuard auto-seeds demo endpoints (`healthy`, `flaky`, `circuit-trip 503`) plus pre-logged SSRF attack intercepts so every feature works offline immediately.

### Tests, Build & Throughput Benchmark

```bash
npm run typecheck   # Strict TypeScript check on server & client
npm test            # Security (SSRF, HMAC), circuit breaker, & API integration tests
npm run build       # Compile TypeScript server & Vite production bundle
npm run bench       # Run local webhook dispatch throughput benchmark
```

### Docker

```bash
docker compose up --build
```

---

## Core API Endpoints

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Service health check & queue totals |
| `GET /metrics` | Prometheus metrics (`text/plain; version=0.0.4`) |
| `GET /api/overview` | Success rate, `p50`/`p95` latency, recent blocks & chart series |
| `GET / POST /api/endpoints` | Register/list webhook targets (SSRF pre-validated -> HTTP `422` on internal IPs) |
| `POST /api/endpoints/:id/rotate-secret` | Rotate signing key with zero-downtime grace window |
| `POST /api/endpoints/:id/circuit` | Manually set circuit state (`CLOSED` / `OPEN` / `HALF_OPEN`) |
| `POST /api/events` | Dispatch webhook event (honors `Idempotency-Key` header) |
| `GET /api/deliveries/:id` | Inspect full delivery attempt trace, pinned IP & signed headers |
| `POST /api/deliveries/:id/replay` | Re-queue single failed/DLQ delivery |
| `POST /api/deliveries/replay-dlq` | Bulk replay all `dead_letter` jobs |
| `POST /api/security/inspect-url` | Interactive SSRF egress analyzer |
| `POST /api/security/verify-signature` | Interactive constant-time HMAC & timestamp replay checker |
