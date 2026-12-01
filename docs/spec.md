# Technical Specification — Reliable Webhook Delivery Service

## 1. Overview

The **Reliable Webhook Delivery Service** is a fault-tolerant, at-least-once webhook dispatch platform built with Python, FastAPI, PostgreSQL, Redis, SQLAlchemy, Alembic, `httpx`, and Jinja2. It accepts domain events via an idempotent ingestion API, fans them out to matching registered webhook endpoints, signs payloads using HMAC-SHA256, dispatches HTTP requests through background workers with lease-based crash recovery, retries transient failures using Redis-backed exponential backoff with jitter, isolates persistently failing endpoints with a circuit breaker, routes exhausted deliveries to a Dead-Letter Queue (DLQ) with replay support, and provides a server-rendered Jinja2 observability dashboard.

---

## 2. Technology Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| Web API & Dashboard | FastAPI + Jinja2 | REST API endpoints, validation, HTML observability dashboard |
| Sample Receiver | FastAPI | Standalone target webhook consumer verifying HMAC signatures & timestamps |
| Primary Database | PostgreSQL 16 | Durable source of truth for endpoints, events, deliveries, and attempts |
| ORM & Migrations | SQLAlchemy 2.x (async) + Alembic | Typed models, async queries, schema versioning |
| Queue & Scheduler | Redis 7 | Ready queue (`LIST`), delayed retry queue (`ZSET`), DLQ index |
| HTTP Client | `httpx` (`AsyncClient`) | Non-blocking outbound webhook delivery with strict timeout & no auto-redirect |
| Signing | Python `hmac` + `hashlib` | HMAC-SHA256 request signing & constant-time verification |
| Config | `pydantic-settings` + `.env` | Environment-driven configuration, zero hardcoded secrets |
| Testing | `pytest` + `pytest-asyncio` | Unit tests and real PostgreSQL/Redis integration tests |
| Containers & CI | Docker Compose + GitHub Actions | Local multi-service stack and automated CI pipeline |

---

## 3. Data Model (PostgreSQL)

### 3.1 `webhook_endpoints`
Stores registered destination URLs and their delivery/circuit-breaker state.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK, default `uuid4` | Unique endpoint identifier |
| `name` | `VARCHAR(120)` | NOT NULL | Human-friendly label (e.g., "Billing Service") |
| `url` | `VARCHAR(2048)` | NOT NULL | Destination HTTPS/HTTP URL (SSRF-validated) |
| `secret` | `VARCHAR(128)` | NOT NULL | Per-endpoint HMAC signing secret (32-byte hex) |
| `subscribed_events` | `JSONB` | NOT NULL, default `["*"]` | List of event types (e.g., `["order.created"]` or `["*"]`) |
| `is_active` | `BOOLEAN` | NOT NULL, default `true` | Admin enable/disable flag |
| `circuit_state` | `VARCHAR(16)` | NOT NULL, default `'closed'` | `'closed'`, `'open'`, or `'half_open'` |
| `consecutive_failures` | `INTEGER` | NOT NULL, default `0` | Consecutive retryable/target failures |
| `circuit_opened_at` | `TIMESTAMPTZ` | NULL | Timestamp when circuit transitioned to `'open'` |
| `circuit_probe_delivery_id` | `UUID` | NULL | Delivery ID holding the active `'half_open'` probe slot |
| `disabled_reason` | `VARCHAR(255)` | NULL | Reason if disabled automatically or manually |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | Creation timestamp |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | Last update timestamp |

### 3.2 `events`
Stores ingested events and enforces idempotency.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK, default `uuid4` | Unique event identifier |
| `event_type` | `VARCHAR(120)` | NOT NULL, indexed | Domain event name (e.g., `invoice.paid`) |
| `idempotency_key` | `VARCHAR(255)` | NOT NULL, UNIQUE | Caller-provided deduplication key |
| `payload` | `JSONB` | NOT NULL | Arbitrary JSON payload object |
| `payload_hash` | `VARCHAR(64)` | NOT NULL | SHA-256 hash of canonical `(event_type, payload)` for conflict detection |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | Ingestion timestamp |

### 3.3 `deliveries`
Tracks the delivery lifecycle of one event to one endpoint (1-to-1 per `(event_id, endpoint_id)`).

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK, default `uuid4` | Unique delivery identifier |
| `event_id` | `UUID` | FK -> `events.id` (`CASCADE`), NOT NULL | Source event |
| `endpoint_id` | `UUID` | FK -> `webhook_endpoints.id` (`CASCADE`), NOT NULL | Target endpoint |
| `status` | `VARCHAR(20)` | NOT NULL, indexed, default `'pending'` | `'pending'`, `'processing'`, `'delivered'`, `'retrying'`, `'dead_letter'` |
| `attempt_count` | `INTEGER` | NOT NULL, default `0` | Number of attempts executed so far |
| `max_attempts` | `INTEGER` | NOT NULL, default `5` | Max allowed attempts before DLQ |
| `next_retry_at` | `TIMESTAMPTZ` | NULL, indexed | Scheduled timestamp for next attempt |
| `lease_owner` | `VARCHAR(128)` | NULL | Worker instance ID currently holding lease |
| `lease_expires_at` | `TIMESTAMPTZ` | NULL, indexed | Lease expiration timestamp for crash recovery |
| `last_error` | `TEXT` | NULL | Most recent failure summary |
| `delivered_at` | `TIMESTAMPTZ` | NULL | Timestamp when delivery succeeded |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | Creation timestamp |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | Last update timestamp |

Unique constraint: `UNIQUE (event_id, endpoint_id)`.

### 3.4 `delivery_attempts`
Immutable audit log of every HTTP dispatch attempt.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK, default `uuid4` | Unique attempt identifier |
| `delivery_id` | `UUID` | FK -> `deliveries.id` (`CASCADE`), NOT NULL, indexed | Parent delivery |
| `attempt_number` | `INTEGER` | NOT NULL | 1-based attempt sequence number |
| `status` | `VARCHAR(24)` | NOT NULL | `'success'`, `'failed'`, `'timeout'`, `'ssrf_blocked'`, `'circuit_open'` |
| `http_status_code` | `INTEGER` | NULL | HTTP status returned by target (if any) |
| `response_body` | `TEXT` | NULL | Truncated response body (max 2048 chars) |
| `error_message` | `TEXT` | NULL | Transport/validation/circuit error detail |
| `duration_ms` | `INTEGER` | NULL | Request duration in milliseconds |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | Timestamp of attempt |

---

## 4. API Specification

Base prefix for JSON API: `/api/v1`

### 4.1 Health Check
- `GET /health`: Checks PostgreSQL and Redis connectivity; returns `200 OK` when healthy or `503 Service Unavailable` when degraded.

### 4.2 Webhook Endpoints
- `POST /api/v1/endpoints`
  - Body: `{ "name": str, "url": HttpUrl, "subscribed_events": list[str] = ["*"], "is_active": bool = true }`
  - Validates URL against SSRF rules.
  - Generates a cryptographically random 64-char hex `secret` (`secrets.token_hex(32)`).
  - Returns `201 Created` with endpoint details including `secret` (shown on creation; masked in list views, with a secret rotation endpoint if desired).
- `GET /api/v1/endpoints`
  - Lists endpoints with pagination (`limit`, `offset`), masking `secret` (e.g., `whsec_****<last4>`).
- `GET /api/v1/endpoints/{endpoint_id}`
  - Returns single endpoint details (`404` if not found).
- `PATCH /api/v1/endpoints/{endpoint_id}`
  - Updates `name`, `url` (re-validated against SSRF rules), `subscribed_events`, or `is_active`.
- `DELETE /api/v1/endpoints/{endpoint_id}`
  - Deletes endpoint and cascades deliveries/attempts (`204 No Content`).
- `POST /api/v1/endpoints/{endpoint_id}/reset-circuit`
  - Manually resets `circuit_state = 'closed'`, `consecutive_failures = 0`, `circuit_opened_at = NULL`, `disabled_reason = NULL`.
- `POST /api/v1/endpoints/{endpoint_id}/rotate-secret`
  - Generates a new signing secret and returns it once (`200 OK`).

### 4.3 Event Ingestion (Idempotent)
- `POST /api/v1/events`
  - Header: `Idempotency-Key` (optional if provided in JSON body `idempotency_key`; at least one is required, if both are present they must match).
  - Body: `{ "event_type": str, "payload": dict, "idempotency_key": Optional[str] }`
  - Behavior:
    1. Compute canonical `payload_hash = sha256(canonical_json(event_type, payload))`.
    2. Check if `events.idempotency_key` already exists (handling race conditions via `INSERT ... ON CONFLICT` / IntegrityError catch).
    3. If existing and `payload_hash` matches -> return `200 OK` with `{ "event_id": ..., "deduplicated": true, "deliveries_created": 0 }`.
    4. If existing and `payload_hash` differs -> return `409 Conflict`.
    5. If new -> insert `Event`, find matching active endpoints (`is_active == True` and `subscribed_events` contains `"*"` or `event_type`).
    6. Create a `Delivery` row for each matching endpoint:
       - If endpoint `circuit_state == 'open'` and cooldown has not elapsed, still create the `Delivery` with status `'dead_letter'` and `last_error = 'Circuit breaker is open'` (so the operator has visibility and can replay once fixed), OR enqueue `'pending'` if closed/half-open/cooldown-elapsed.
    7. Commit DB transaction, then `LPUSH` each `'pending'` `delivery_id` onto Redis `webhook:queue:ready`.
    8. Return `202 Accepted` with `{ "event_id": ..., "deduplicated": false, "deliveries_created": N, "delivery_ids": [...] }`.

### 4.4 Deliveries & Dead-Letter Queue (DLQ)
- `GET /api/v1/deliveries`
  - Query filters: `status`, `endpoint_id`, `event_id`, `limit`, `offset`.
- `GET /api/v1/deliveries/{delivery_id}`
  - Returns delivery metadata plus ordered list of `delivery_attempts`.
- `GET /api/v1/dlq`
  - Lists deliveries where `status = 'dead_letter'`.
- `POST /api/v1/dlq/{delivery_id}/replay`
  - Validates delivery is in `'dead_letter'` state (`409` otherwise).
  - Resets `status = 'pending'`, `next_retry_at = NULL`, `lease_owner = NULL`, `lease_expires_at = NULL`, `last_error = NULL`, and grants fresh attempts (`attempt_count = 0`).
  - If endpoint's circuit is `'open'`, resets it to `'half_open'` (or requires active endpoint) so the replay can actually execute.
  - Enqueues `delivery_id` to Redis `webhook:queue:ready`.
- `POST /api/v1/dlq/replay-batch`
  - Replays up to `limit` (default 50) dead-lettered deliveries, optionally filtered by `endpoint_id`.

---

## 5. SSRF Prevention Rules

SSRF validation runs in `app/security/ssrf.py` **both** on endpoint create/update and immediately before every worker HTTP request (mitigating DNS rebinding):

1. **Scheme check**: Only `https` (and `http` only if `ALLOW_INSECURE_HTTP=true` in config for local/Docker dev). Reject `file`, `ftp`, `gopher`, `data`, etc.
2. **Credential check**: Reject URLs containing `username` or `password` (`http://user:pass@host`).
3. **Hostname & port check**: Must have a non-empty hostname; disallow invalid ports.
4. **IP & DNS resolution**:
   - Parse literal IP addresses (including IPv4, IPv6, IPv4-mapped IPv6 `::ffff:127.0.0.1`).
   - Resolve hostname via `socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)`.
   - Reject if resolution fails or returns empty.
   - Check **every** resolved IP against blocked networks (`ipaddress.ip_address`):
     - `is_loopback` (`127.0.0.0/8`, `::1`)
     - `is_private` (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`)
     - `is_link_local` (`169.254.0.0/16`, `fe80::/10` — blocks AWS/GCP/Azure metadata `169.254.169.254`)
     - `is_multicast`, `is_reserved`, `is_unspecified` (`0.0.0.0/8`, `::`)
     - CGNAT `100.64.0.0/10`
5. **Local/Docker dev allowlist**:
   - In production (`SSRF_ALLOW_PRIVATE_NETWORKS=false`, `SSRF_ALLOWED_HOSTS=""`), all private/loopback/link-local targets are blocked.
   - For local Docker Compose / test runs, specific hostnames (e.g., `SSRF_ALLOWED_HOSTS=sample-receiver`) may be explicitly allowlisted in `.env` without disabling general private-IP SSRF checks for other hosts.
6. **Redirect protection**:
   - `httpx.AsyncClient(follow_redirects=False)`. Any `3xx` redirect is treated as a failed delivery rather than blindly following into an internal network.

---

## 6. HMAC-SHA256 Signing & Sample Receiver Verification

### 6.1 Signing Format (Sender)
1. Serialize JSON payload deterministically as UTF-8 bytes (`body_bytes`).
2. Capture current Unix epoch timestamp in seconds: `ts = str(int(time.time()))`.
3. Construct signing input: `signed_payload = f"{ts}.".encode("utf-8") + body_bytes`.
4. Compute signature: `sig = hmac.new(endpoint.secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()`.
5. Attach headers:
   - `Content-Type: application/json`
   - `X-Webhook-Id: <delivery_id>`
   - `X-Webhook-Event: <event_type>`
   - `X-Webhook-Timestamp: <ts>`
   - `X-Webhook-Signature: t=<ts>,v1=<sig>`

### 6.2 Sample Receiver (`receiver/`)
- Exposes `POST /webhook` (and test helper endpoints `GET /received`, `DELETE /received`).
- Optional query parameter `?mode=ok|fail|slow` to simulate healthy, 500 error, or timeout behavior during manual/automated testing.
- Verification rules:
  1. Require `X-Webhook-Timestamp` and `X-Webhook-Signature` headers (`401 Unauthorized` if missing or malformed).
  2. Parse `t=<ts>,v1=<sig>` and confirm `t` matches `X-Webhook-Timestamp`.
  3. Reject stale or far-future timestamps: `abs(now - int(t)) > RECEIVER_TIMESTAMP_TOLERANCE_SECONDS` (default `300` seconds) -> `401 Unauthorized` ("Timestamp outside tolerance window").
  4. Recompute expected HMAC-SHA256 over `f"{t}.".encode("utf-8") + raw_request_body` using configured secret.
  5. Compare using `hmac.compare_digest(expected_sig, received_sig)` -> `401 Unauthorized` if mismatch.
  6. On success, store verified event in bounded in-memory ring buffer and return `200 OK`.

---

## 7. Queues, Retries, Circuit Breaker & Worker Leases

### 7.1 Redis Data Structures
- `webhook:queue:ready` (`LIST`): `LPUSH` to enqueue, `BRPOP` (timeout 2s) to consume.
- `webhook:queue:retry` (`ZSET`): Member = `delivery_id`, Score = `next_retry_at` Unix timestamp.
- `webhook:queue:dlq` (`LIST`): Mirrors dead-lettered `delivery_id`s for quick inspection alongside Postgres `status='dead_letter'`.

### 7.2 Atomic Retry Promotion (Lua Script)
Every `RETRY_POLL_INTERVAL_SECONDS` (default 1s), the worker scheduler runs an atomic Lua script:
- `ZRANGEBYSCORE webhook:queue:retry -inf <now> LIMIT 0 50`
- Removes returned IDs from `ZSET` and `LPUSH`es them to `webhook:queue:ready`.

### 7.3 Exponential Backoff with Jitter
For failed attempt `n` (1-indexed, where `n < max_attempts`):
```python
raw_delay = min(max_delay, base_delay * (2 ** (n - 1)))
# Equal jitter: keeps at least 50% of exponential spacing while spreading spikes
delay_seconds = raw_delay * random.uniform(0.5, 1.0)
```
Defaults: `BACKOFF_BASE_SECONDS=5`, `BACKOFF_MAX_SECONDS=300`, `MAX_DELIVERY_ATTEMPTS=5`.

### 7.4 Retryable vs Non-Retryable Outcomes
- **Success**: HTTP `200 <= status < 300`.
- **Retryable failure**: Network/DNS error, timeout, HTTP `408`, `429`, `5xx`, or `3xx` (unexpected redirect).
- **Non-retryable failure**: SSRF block at delivery time, or client `4xx` (other than `408`/`429`) -> transitions straight to `'dead_letter'` (or configurable).

### 7.5 Circuit Breaker State Machine (Per Endpoint)
Stored in `webhook_endpoints` and guarded by `SELECT ... FOR UPDATE` row locking:
- `closed`: Normal operation (`is_active = true`). On delivery failure (network error, timeout, `408`, `429`, `5xx`, or non-retryable `4xx`/SSRF), increment `consecutive_failures`. When `consecutive_failures >= CIRCUIT_FAILURE_THRESHOLD` (default `20`):
  - `is_active = false`
  - `circuit_state = 'open'`
  - `circuit_opened_at = now`
  - `circuit_probe_delivery_id = NULL`
  - `disabled_reason = 'Circuit breaker opened after <N> consecutive failures: ...'`
- `open`: Deliveries are blocked from sending HTTP requests while cooldown is active.
  - Once `now - circuit_opened_at >= CIRCUIT_RECOVERY_TIMEOUT_SECONDS` (default `60s`), new events, replays, or arriving queued deliveries are eligible to probe: under a `FOR UPDATE` row lock, the first worker transitions `open` -> `half_open` and reserves `circuit_probe_delivery_id = delivery.id` for **one** controlled probe request.
  - Before timeout elapses, any queued deliveries for an `open` endpoint are marked `'failed'` with a `'circuit_open'` attempt record and pushed to DLQ.
  - Manually disabled endpoints (`is_active = false`, `circuit_state = 'closed'`, `circuit_opened_at = NULL`) never auto-recover.
- `half_open`: Only the delivery matching `circuit_probe_delivery_id` executes an HTTP probe; concurrent workers seeing an active in-flight probe defer their deliveries (`'retrying'` with a short 1s delay) without consuming an attempt. (If a probe worker crashes and its lease expires, `recover_expired_leases` clears `circuit_probe_delivery_id`.)
  - Probe success (`2xx`) -> `is_active = true`, `circuit_state = 'closed'`, `consecutive_failures = 0`, `circuit_opened_at = NULL`, `circuit_probe_delivery_id = NULL`, `disabled_reason = NULL`.
  - Probe failure -> `is_active = false`, `circuit_state = 'open'`, `circuit_opened_at = now` (restarts recovery timeout), `circuit_probe_delivery_id = NULL`.

### 7.6 Worker Crash Recovery (Leases)
1. When a worker pops `delivery_id` from `webhook:queue:ready`, it runs an atomic SQL `UPDATE`:
   ```sql
   UPDATE deliveries
   SET status = 'processing',
       lease_owner = :worker_id,
       lease_expires_at = :now + :lease_ttl
   WHERE id = :delivery_id
     AND status IN ('pending', 'retrying')
     AND (lease_expires_at IS NULL OR lease_expires_at < :now)
   RETURNING *;
   ```
2. If 0 rows are returned (another worker owns the lease, or delivery is already delivered/dead-lettered), the worker skips it.
3. Upon completing the attempt, the worker clears `lease_owner = NULL, lease_expires_at = NULL` and updates `status` (`'delivered'`, `'retrying'`, or `'dead_letter'`).
4. **Lease Reaper Loop**: Runs every `LEASE_REAPER_INTERVAL_SECONDS` (default 10s). Queries deliveries where `status = 'processing' AND lease_expires_at < now()`:
   - If `attempt_count >= max_attempts` -> transition to `'dead_letter'`, clear lease, record `'Lease expired after max attempts'`.
   - Else -> transition to `'retrying'`, clear lease, and `LPUSH` `delivery_id` back to `webhook:queue:ready` (also an orphan safety check for old `'pending'`/`'retrying'` rows whose `next_retry_at <= now` in case Redis restarted).

---

## 8. Jinja2 Dashboard Views

- `GET /` (redirects or renders Overview): Summary cards (Total Endpoints, Open Circuits, Pending/Retrying, Delivered, Dead Letters) + recent deliveries table.
- `GET /dashboard/endpoints`: Table of endpoints, circuit state badge, active/disabled status, form to create an endpoint, buttons to toggle active, reset circuit, or delete.
- `GET /dashboard/deliveries`: Filterable deliveries table (`status`, `endpoint_id`), showing attempt count and timestamps.
- `GET /dashboard/deliveries/{delivery_id}`: Detailed view with event payload JSON, delivery status, and full attempt history table (attempt #, status, HTTP code, duration ms, error/response snippet) + Replay button for dead-letter deliveries.
- `GET /dashboard/dlq`: Dead-letter queue table with per-row Replay button and Batch Replay action.

---

## 9. Configuration & Secrets (`.env.example`)

All configuration is loaded via `pydantic-settings` from environment variables / `.env`:
- `DATABASE_URL`
- `REDIS_URL`
- `APP_ENV` (`development` | `production` | `test`)
- `ALLOW_INSECURE_HTTP` (`true` for local dev, `false` in production)
- `SSRF_ALLOW_PRIVATE_NETWORKS` (`false`)
- `SSRF_ALLOWED_HOSTS` (e.g., `sample-receiver` in Docker Compose)
- `WORKER_LEASE_TTL_SECONDS` (`30`)
- `LEASE_REAPER_INTERVAL_SECONDS` (`10`)
- `RETRY_POLL_INTERVAL_SECONDS` (`1`)
- `HTTP_TIMEOUT_SECONDS` (`5.0`)
- `MAX_DELIVERY_ATTEMPTS` (`5`)
- `BACKOFF_BASE_SECONDS` (`5`)
- `BACKOFF_MAX_SECONDS` (`300`)
- `CIRCUIT_FAILURE_THRESHOLD` (`5`)
- `CIRCUIT_RECOVERY_TIMEOUT_SECONDS` (`60`)
- `RECEIVER_WEBHOOK_SECRET` (used by `sample-receiver`, set via `.env` / test fixtures, never hardcoded)
- `RECEIVER_TIMESTAMP_TOLERANCE_SECONDS` (`300`)
