# RelayGuard Architecture & Security Design

## 1. End-to-End Request Lifecycle

```mermaid
flowchart LR
  A["Producer App / POST /api/events"] --> B["Idempotency Check (UNIQUE Key)"]
  B --> C["Transactional Fan-Out (SQLite BEGIN IMMEDIATE)"]
  C --> D["Worker Lease Claim (locked_until CAS)"]
  D --> E{"Circuit Breaker"}
  E -- OPEN --> F["Schedule Jittered Retry / DLQ"]
  E -- CLOSED / HALF_OPEN --> G["SSRF Guard: URL + DNS A/AAAA + IPv4/IPv6 CIDR"]
  G -- Blocked --> H["Audit Security Block + Status = blocked_ssrf"]
  G -- Public IP Pinned --> I["HMAC-SHA256 Signer + Pinned Socket POST (No Redirects)"]
  I -- 2xx --> J["Mark Succeeded + Reset Circuit"]
  I -- 3xx Redirect --> K["Audit Redirect Target + Block"]
  I -- 4xx/5xx/Timeout --> L["Increment Failures + Retry Backoff -> DLQ"]
```

## 2. Why Naïve Webhook SSRF Checks Fail (And How RelayGuard Fixes Them)

1. **Decimal / Hex / Octal IPv4 Obfuscation (`http://2130706433/`, `http://0x7f000001/`):**
   Node's WHATWG `URL` parser normalizes these to `127.0.0.1`, which `classifyIp` rejects under `127.0.0.0/8`.
2. **IPv4-Mapped & NAT64 IPv6 Bypass (`http://[::ffff:169.254.169.254]/`, `http://[::ffff:7f00:1]/`, `64:ff9b::10.0.0.1`):**
   Naive `ip.startsWith('169.254.')` string checks miss IPv6-embedded IPv4 forms completely. `parseIpv6Hextets` expands compressed/dotted IPv6 into 8 canonical 16-bit hextets and runs full IPv4 CIDR validation against embedded tail octets.
3. **TOCTOU DNS Rebinding:**
   Validating a hostname with `dns.lookup()` and then calling `fetch(url)` performs **two** DNS lookups — a malicious resolver returning a short TTL (`0s`) can swap from a public IP during validation to `169.254.169.254` on the actual HTTP connect. RelayGuard eliminates this by passing a custom `lookup` callback to `http.request` / `https.request` pinned to the single verified public IP (with `servername` preserved for TLS SNI).
4. **302 Open Redirects to Cloud Metadata (`Location: http://169.254.169.254/...`):**
   `http.request` disables automatic redirects. Any `3xx` response with a `Location` header is intercepted, inspected against `resolveAndInspectTarget`, logged in `security_blocks` as `unsafe_redirect`, and never requested.

## 3. Atomic Delivery Leasing & Crash Safety

- Each pending/retrying delivery has a `locked_until` column.
- The worker executes an atomic conditional update:
  `UPDATE deliveries SET status = 'delivering', locked_until = ? WHERE id = ? AND status IN ('pending', 'retrying') AND (locked_until IS NULL OR locked_until <= ?)`
- Before each batch, `reclaimExpiredLeases()` returns stale `delivering` rows (from an abrupt worker crash) back to `retrying`.

## 4. Zero-Downtime HMAC Secret Rotation

1. `POST /api/endpoints/:id/rotate-secret` generates a new `whsec_...` `signing_secret` and moves the old key to `secondary_secret` with `secret_rotated_at`.
2. Within the configurable grace window (`ROTATION_GRACE_SEC`, default `86400s`), `X-RelayGuard-Signature` emits both `v1=<new_hmac> v1=<old_hmac>`.
3. Receivers verify against any matching `v1=` digest via `crypto.timingSafeEqual` alongside a ±300s timestamp window against replay attacks.
