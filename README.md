# Reliable Webhook Delivery Service

A fault-tolerant, at-least-once webhook delivery platform built with Python, FastAPI, PostgreSQL 16, Redis 7, SQLAlchemy 2.0 (async), Alembic, `httpx`, Cryptography (Fernet), and Jinja2.

---

## Project Overview

The service ingests domain events via an idempotent REST API, fans them out to active matching webhook endpoints, encrypts endpoint signing secrets at rest, dispatches signed HTTP `POST` requests asynchronously through background workers with lease-based crash recovery, retries transient failures using a Redis sorted-set scheduler with configurable backoff and jitter, isolates persistently failing endpoints via a circuit breaker, routes permanently failed or exhausted deliveries to a Dead-Letter Queue (DLQ) with auditable single and bulk replay, and provides a server-rendered Jinja2 observability dashboard.

---

## Architecture Diagram

```mermaid
flowchart LR
    Client["Producer"] -->|POST /api/v1/events| API["FastAPI API & Dashboard"]
    Operator["Operator Browser"] -->|GET/POST /dashboard/*| API

    API -->|Persist Events, Deliveries, Outbox| PG[("PostgreSQL 16")]
    API -->|LPUSH delivery_id| ReadyQ["Redis LIST (webhook:queue:ready)"]

    subgraph Background["Background Services"]
        Worker["Delivery Worker (--mode consumer)"]
        Scheduler["Retry Scheduler (--mode scheduler)"]
        Reaper["Lease Recovery (--mode reaper)"]
    end

    ReadyQ -->|BRPOP| Worker
    RetryQ["Redis ZSET (webhook:queue:retry)"] -->|Atomic Lua ZRANGEBYSCORE -> LPUSH| Scheduler
    Scheduler -->|LPUSH| ReadyQ
    Reaper -->|Recover Expired Leases & Flush Outbox| PG
    Reaper -->|LPUSH| ReadyQ

    Worker -->|Claim Lease, Record Attempts, Circuit State| PG
    Worker -->|ZADD Retry| RetryQ
    Worker -->|Push Exhausted/Permanent Failures| DLQ["Redis LIST (webhook:queue:dlq)"]
    Worker -->|SSRF Check + IP Pinning + HMAC-SHA256 POST| Receiver["Target Webhook / Sample Receiver"]
```

---

## Installation (Local Development)

### Prerequisites
- Python 3.11+ (tested on Python 3.12 and 3.14)
- Docker & Docker Compose (for PostgreSQL 16 and Redis 7, or full stack)

### Setup Steps

1. **Create `.env` from `.env.example`**:
   ```bash
   cp .env.example .env
   ```
   Generate a valid Fernet encryption key for `SECRET_ENCRYPTION_KEY`:
   ```bash
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```
   Set `SECRET_ENCRYPTION_KEY`, `POSTGRES_PASSWORD`, and `RECEIVER_WEBHOOK_SECRET` in `.env`.

2. **Start PostgreSQL and Redis**:
   ```bash
   docker compose up -d postgres redis
   ```

3. **Create a virtual environment and install dependencies**:
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # Linux/macOS:
   # source .venv/bin/activate

   pip install -e ".[dev]"
   ```

4. **Run Alembic database migrations**:
   ```bash
   alembic upgrade head
   ```

5. **Run the services locally**:
   ```bash
   # API & Dashboard (port 8000)
   uvicorn app.main:app --reload

   # Combined background worker (consumer + retry scheduler + lease reaper)
   python -m worker.worker

   # Optional standalone Sample Receiver (port 8001)
   uvicorn receiver.sample_receiver:app --port 8001 --reload
   ```
   The worker CLI also supports `--mode all|consumer|scheduler|reaper` (`all` is the default).

---

## Environment Variables

All settings are loaded via `pydantic-settings` in [app/config.py](app/config.py) from environment variables and `.env`:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `APP_ENV` | `development` | Environment name (`development`, `test`, `production`) |
| `APP_NAME` | `Reliable Webhook Delivery Service` | FastAPI application title |
| `API_HOST` | `127.0.0.1` | API bind host (set to `0.0.0.0` in Docker) |
| `API_PORT` | `8000` | API listen port |
| `LOG_LEVEL` | `INFO` | Worker logging level |
| `POSTGRES_USER` | `webhook_user` | PostgreSQL user (used by Docker Compose) |
| `POSTGRES_PASSWORD` | `change_me_in_env` | PostgreSQL password (used by Docker Compose) |
| `POSTGRES_DB` | `webhook_service` | PostgreSQL database name |
| `POSTGRES_HOST` | `localhost` | PostgreSQL host for local runs |
| `POSTGRES_PORT` | `5432` | PostgreSQL port |
| `DATABASE_URL` | `postgresql+asyncpg://...` | Async SQLAlchemy PostgreSQL connection URL |
| `REDIS_HOST` | `localhost` | Redis host |
| `REDIS_PORT` | `6379` | Redis port |
| `REDIS_DB` | `0` | Redis database index |
| `REDIS_URL` | `redis://localhost:6379/0` | Async Redis connection URL |
| `DEV_MODE` | `false` | Allows loopback/private IPs when `true` (cloud metadata remains blocked) |
| `ALLOW_INSECURE_HTTP` | `true` | Allows `http://` webhook URLs (`false` enforces `https://` only) |
| `SSRF_ALLOW_PRIVATE_NETWORKS` | `false` | Allows private network targets when `true` (metadata remains blocked) |
| `SSRF_ALLOWED_HOSTS` | `""` | Comma-separated allowlisted hostnames (e.g., `sample-receiver` in Docker) |
| `SECRET_ENCRYPTION_KEY` | `""` | **Required** 32-byte URL-safe base64 Fernet key for encrypting endpoint secrets |
| `MAX_EVENT_PAYLOAD_BYTES` | `262144` | Max serialized JSON payload size in bytes (minimum `1024`) |
| `HTTP_TIMEOUT_SECONDS` | `10.0` | Per-attempt outbound HTTP request timeout |
| `MAX_DELIVERY_ATTEMPTS` | `6` | Maximum delivery attempts before marking `failed` / DLQ |
| `RETRY_SCHEDULE_SECONDS` | `60,300,1800,7200,21600` | Per-attempt base retry delays in seconds |
| `RETRY_JITTER_RATIO` | `0.2` | Symmetric fractional jitter (`+/-20%` around base delay) |
| `RETRY_AFTER_MAX_SECONDS` | `3600` | Upper cap for `429 Retry-After` header honor |
| `BACKOFF_BASE_SECONDS` | `60` | Base delay when no explicit schedule or fallback applies |
| `BACKOFF_MULTIPLIER` | `2.0` | Exponential growth factor when falling back past schedule |
| `BACKOFF_MAX_SECONDS` | `21600` | Maximum exponential backoff base delay |
| `WORKER_LEASE_TTL_SECONDS` | `30` | Lease duration held by a worker processing a delivery |
| `LEASE_REAPER_INTERVAL_SECONDS` | `10` | Interval for expired lease recovery and outbox flush |
| `RETRY_POLL_INTERVAL_SECONDS` | `1.0` | Interval for promoting due retries from Redis ZSET to ready LIST |
| `CIRCUIT_FAILURE_THRESHOLD` | `20` | Consecutive delivery failures before opening endpoint circuit |
| `CIRCUIT_RECOVERY_TIMEOUT_SECONDS` | `60` | Cooldown seconds before an `open` circuit transitions to `half_open` for a probe |
| `RECEIVER_PORT` | `8001` | Sample receiver listen port |
| `RECEIVER_WEBHOOK_SECRET` | `""` | Signing secret verified by `receiver/sample_receiver.py` |
| `RECEIVER_TIMESTAMP_TOLERANCE_SECONDS` | `300` | Allowed +/- timestamp skew for sample receiver verification |
| `DASHBOARD_USERNAME` | `""` | Optional HTTP Basic Auth username for `/dashboard` |
| `DASHBOARD_PASSWORD` | `""` | Optional HTTP Basic Auth password (must be set together with username; required in `production`) |
| `DASHBOARD_CSRF_SECRET` | `""` | HMAC key for dashboard CSRF tokens (ephemeral random secret generated if unset) |

---

## Docker Setup

The [docker-compose.yml](docker-compose.yml) stack runs all services using the non-root `appuser` (`uid 10001`) defined in [Dockerfile](Dockerfile):

- `postgres`: PostgreSQL 16 Alpine with persistent volume `postgres_data` and `pg_isready` health check.
- `redis`: Redis 7 Alpine (`--appendonly yes`) with persistent volume `redis_data` and `redis-cli ping` health check.
- `migrate`: One-shot Alembic migration runner (`alembic upgrade head`) gated on `postgres` health.
- `api`: FastAPI REST API and Jinja2 dashboard on port `8000` with `/health` health check.
- `worker`: Background delivery consumer (`python -m worker.worker --mode consumer`) with heartbeat health check.
- `retry-scheduler`: Delayed retry promoter (`python -m worker.worker --mode scheduler`) with heartbeat health check.
- `lease-recovery`: Lease expiration reaper and outbox relay (`python -m worker.worker --mode reaper`) with heartbeat health check.
- `sample-receiver`: Standalone HMAC-verifying webhook receiver on port `8001` with `/health` health check.

Start the entire stack:

```bash
cp .env.example .env
# Edit .env and set a generated Fernet key for SECRET_ENCRYPTION_KEY
docker compose up --build -d
docker compose ps
```

All long-running services configure `stop_grace_period: 15s` and respond to `SIGTERM` for graceful shutdown (draining current work and closing DB/Redis connections).

---

## API Endpoints

### Health
- `GET /health` — Overall readiness check for API, PostgreSQL, and Redis (`200` or `503`).
- `GET /health/live` — API liveness probe.
- `GET /health/db` — PostgreSQL readiness probe.
- `GET /health/redis` — Redis readiness probe.

### Webhook Endpoints (`/api/v1/endpoints`)
- `POST /api/v1/endpoints` — Register an endpoint (SSRF-validated; returns generated `secret` once on `201 Created`).
- `GET /api/v1/endpoints` — Paginated list (`limit`, `offset`), masking secrets (`secret_hint`).
- `GET /api/v1/endpoints/{endpoint_id}` — Fetch single endpoint metadata.
- `PATCH /api/v1/endpoints/{endpoint_id}` — Update `name`, `url` (re-validated), `subscribed_events`, or `is_active`.
- `DELETE /api/v1/endpoints/{endpoint_id}` — Delete endpoint and cascade deliveries/attempts (`204 No Content`).
- `POST /api/v1/endpoints/{endpoint_id}/rotate-secret` — Rotate signing secret and return the new secret once.
- `POST /api/v1/endpoints/{endpoint_id}/enable` (alias: `/reset-circuit`) — Re-enable endpoint and reset circuit breaker (`circuit_state = 'closed'`, `consecutive_failures = 0`).

### Event Ingestion
- `POST /api/v1/events` (alias: `POST /events`) — Ingest a domain event, persist deliveries + transactional outbox, and queue to Redis (`202 Accepted` for new events, `200 OK` for deduplicated idempotent replays, `409 Conflict` if key reused with different `event_type`/`payload`, `422` if `Idempotency-Key` header and body `idempotency_key` mismatch or payload exceeds `MAX_EVENT_PAYLOAD_BYTES`).

### Deliveries & Dead-Letter Queue (`/api/v1`)
- `GET /api/v1/deliveries` — List deliveries with optional `status`, `endpoint_id`, `event_id`, `limit`, `offset`.
- `GET /api/v1/deliveries/{delivery_id}` — Detailed delivery metadata, event payload, ordered `attempts`, and `replays` audit history.
- `GET /api/v1/dlq` — List `failed` / `dead_letter` deliveries (`endpoint_id`, `limit`, `offset`).
- `POST /api/v1/dlq/{delivery_id}/replay` (alias: `POST /api/v1/deliveries/{delivery_id}/replay`) — Replay a single failed delivery (`409 Conflict` if not failed or endpoint disabled).
- `POST /api/v1/dlq/replay-batch` (alias: `POST /api/v1/dlq/replay`) — Bulk replay eligible failed deliveries (skipping disabled endpoints).

### Sample Receiver (port `8001`)
- `GET /health` — Receiver health check.
- `POST /webhook?mode=ok|fail|slow&delay=2.0` — Verifies HMAC signature & timestamp window, deduplicates by `X-Webhook-ID`, and optionally simulates `500` errors or slow responses.
- `GET /received` — Inspect verified events ring buffer (max 100 entries) and duplicate counters.
- `DELETE /received` — Clear receiver in-memory state.

---

## Endpoint Registration & Event Submission Examples

### Register an Endpoint

```bash
curl -s -X POST http://localhost:8000/api/v1/endpoints \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Local Sample Receiver",
    "url": "http://sample-receiver:8001/webhook",
    "subscribed_events": ["order.created", "invoice.paid"],
    "is_active": true
  }'
```

Copy the returned `secret` (e.g., `whsec_...`) — it is only returned on creation and secret rotation. If testing with `sample-receiver`, set `RECEIVER_WEBHOOK_SECRET` to that value and restart `sample-receiver`.

### Submit an Event

```bash
curl -s -X POST http://localhost:8000/api/v1/events \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: order-1001-created" \
  -d '{
    "event_type": "order.created",
    "payload": {
      "order_id": 1001,
      "amount": 49.99,
      "currency": "USD"
    }
  }'
```

---

## HMAC Verification Example

Every outgoing webhook request carries:
- `Content-Type: application/json`
- `X-Webhook-ID`: Delivery UUID
- `X-Webhook-Event`: Event type (e.g., `order.created`)
- `X-Webhook-Timestamp`: Unix epoch seconds when signed
- `X-Webhook-Signature`: `t=<timestamp>,v1=<hex_hmac_sha256>`

The signature is computed over `<timestamp>.<exact_raw_request_body>`:

```python
import hashlib
import hmac
import time


def verify_signature(
    secret: str,
    raw_body: bytes,
    timestamp_header: str,
    signature_header: str,
    tolerance_seconds: int = 300,
) -> bool:
    ts = int(timestamp_header)
    now = int(time.time())

    # 1. Reject stale or far-future timestamps (replay protection)
    if abs(now - ts) > tolerance_seconds:
        return False

    # 2. Extract t and v1 from "t=<ts>,v1=<sig>"
    parts = dict(item.split("=", 1) for item in signature_header.split(",") if "=" in item)
    if "t" in parts and int(parts["t"]) != ts:
        return False
    received_sig = parts.get("v1", "").lower()

    # 3. Compute expected HMAC-SHA256 over "<timestamp>.<raw_body>"
    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()

    # 4. Constant-time comparison
    return hmac.compare_digest(expected_sig, received_sig)
```

---

## Reliability Mechanics

### Retry Schedule
- Default `MAX_DELIVERY_ATTEMPTS = 6` (1 initial attempt + up to 5 retries).
- Default `RETRY_SCHEDULE_SECONDS = 60,300,1800,7200,21600` (1m, 5m, 30m, 2h, 6h) with `RETRY_JITTER_RATIO = 0.2` (`+/-20%` spread). If configured with fewer entries than attempts, delays fall back to exponential backoff (`backoff_base * multiplier ** overflow`, capped at `BACKOFF_MAX_SECONDS`).
- **Retryable outcomes**: HTTP `408`, `429` (honoring numeric or HTTP-date `Retry-After` up to `RETRY_AFTER_MAX_SECONDS=3600`), `5xx`, timeouts, and `httpx.RequestError` transport failures.
- **Non-retryable outcomes**: Other `4xx` responses, `3xx` redirects (blocked by SSRF policy), SSRF validation blocks at delivery time, or disabled endpoints transition directly to `failed` / DLQ.
- **Circuit Breaker**: Tracks `consecutive_failures` per endpoint under a PostgreSQL `FOR UPDATE` row lock:
  - `closed` -> `open`: Reaching `CIRCUIT_FAILURE_THRESHOLD` (`20`) sets `is_active = false`, `circuit_state = 'open'`, `circuit_opened_at`, and `disabled_reason`.
  - `open` -> `half_open`: Once `CIRCUIT_RECOVERY_TIMEOUT_SECONDS` (`60s`) elapses, new events or replayed/retrying deliveries are eligible again, and the next worker atomically reserves `circuit_probe_delivery_id` for **one** controlled probe request while concurrent deliveries defer (`deferred_half_open`, re-queued after 1s).
  - `half_open` -> `closed` / `open`: A `2xx` probe closes the circuit (`is_active = true`, `consecutive_failures = 0`, clears `circuit_opened_at` and `disabled_reason`); a failed probe reopens the circuit (`circuit_state = 'open'`, `is_active = false`) and restarts `circuit_opened_at`.
  - Manual controls (`PATCH` `is_active`, `/enable`, `/reset-circuit`, dashboard toggle) remain active; manually disabled endpoints (`circuit_state = 'closed'`, `is_active = false`) never auto-recover.

### Delivery Guarantees
- **At-least-once delivery**: Events, deliveries, and `OutboxMessage` rows commit in a single PostgreSQL transaction before pushing to Redis (`webhook:queue:ready`). If Redis is temporarily unreachable, pending outbox rows are relayed automatically by the `lease-recovery` / `reaper` loop (`OutboxService.flush_pending`).
- Because crashes after HTTP transmission but before DB commit can cause redelivery, receivers should deduplicate using `X-Webhook-ID` (demonstrated in `receiver/sample_receiver.py`).

### Idempotency
- Callers may pass `Idempotency-Key` in the HTTP header, `idempotency_key` in the JSON body, or both (if both are provided, they must match or the API returns `422`).
- PostgreSQL enforces uniqueness (`UNIQUE (idempotency_key)`) with `INSERT ... ON CONFLICT DO NOTHING` for race safety.
- Canonical SHA-256 `payload_hash` over `(event_type, payload)` distinguishes safe retries (`200 OK`, `deduplicated: true`) from conflicting reuse (`409 Conflict`). When omitted, `idempotency_key` is stored as `NULL` (allowing multiple events without a key).

### Dead-Letter Queue & Replay
- **Dead-Letter Queue & Replay**: Failed deliveries are marked `status = 'failed'` with `dead_lettered_at` in PostgreSQL and mirrored to Redis `webhook:queue:dlq`.
- Single (`/api/v1/dlq/{id}/replay`) and bulk (`/api/v1/dlq/replay-batch`) replay record an immutable `DeliveryReplay` audit row, preserve all prior `DeliveryAttempt` rows, reset `status = 'pending'`, grant `additional_attempts` (default `MAX_DELIVERY_ATTEMPTS`), and enqueue via the outbox. Replaying deliveries for manually disabled endpoints or open circuits before cooldown is rejected (`409` on single replay, skipped on bulk replay).

### Crash Recovery
- Workers acquire an atomic PostgreSQL lease (`status = 'in_progress'`, `lease_owner`, `lease_expires_at = now + 30s`).
- Finalizing an attempt requires an active, un-expired lease matching `lease_owner` (`_lock_active_lease`), fencing out stale zombie workers.
- `recover_expired_leases` (`worker/recovery.py`) queries expired `in_progress` rows with `FOR UPDATE SKIP LOCKED`, records a `timeout` `DeliveryAttempt`, and either moves exhausted deliveries to `failed` + DLQ or transitions them to `retrying` and requeues via `OutboxMessage`.

---

## Dashboard Usage

Open `http://localhost:8000/` (or `/dashboard`) in a browser:
- **Overview** (`/` / `/dashboard`): Endpoint, event, delivery status metrics, and recent deliveries table.
- **Endpoints** (`/dashboard/endpoints`): Register endpoints, inspect `secret_hint` and failure counters (plaintext secrets are never shown), enable/disable endpoints, and delete endpoints.
- **Deliveries** (`/dashboard/deliveries`): Filter deliveries by status (`pending`, `in_progress`, `succeeded`, `retrying`, `failed`, `dead_letter`).
- **Delivery Detail** (`/dashboard/deliveries/{delivery_id}`): View event payload JSON, attempt timeline, replay audit history, and trigger single-delivery replay.
- **Dead-Letter Queue** (`/dashboard/dlq`): Inspect failed deliveries and trigger single or bulk replay.

All state-changing dashboard `POST` forms require an HMAC-signed double-submit `csrf_token` (`webhook_csrf` `HttpOnly` cookie + hidden form field). When `DASHBOARD_USERNAME` and `DASHBOARD_PASSWORD` are set, HTTP Basic Auth is enforced; in `APP_ENV=production`, blank credentials are blocked (`403 Forbidden`).

---

## Tests & Security Scans

Run the complete test suite, linter, security scanners, and load test locally (with PostgreSQL and Redis running):

```bash
# Linter
ruff check app worker receiver tests scripts

# Unit + real PostgreSQL/Redis integration tests (159 tests)
pytest -v

# Security static analysis and dependency vulnerability audit
bandit -r app worker receiver scripts -f txt
pip-audit

# ~1,000-event load test against PostgreSQL, Redis, and live HTTP receiver
python scripts/load_test.py
```

Automated CI runs in [.github/workflows/ci.yml](.github/workflows/ci.yml) on every push and pull request to `main`/`master`: starting PostgreSQL 16 and Redis 7, installing dependencies, running `alembic upgrade head`, `ruff`, `pytest`, `bandit`, `pip-audit`, and building the Docker image.

---

## Security Notes

- **SSRF & DNS Rebinding Protection** ([app/security/ssrf.py](app/security/ssrf.py)): Validates URLs on registration, update, and immediately prior to every outbound request; blocks non-HTTP(S) schemes (and plain `http://` when `ALLOW_INSECURE_HTTP=false`), embedded credentials, localhost aliases, private/loopback/link-local/CGNAT/NAT64/multicast/reserved/unspecified IPs, cloud metadata hostnames and IPs (even in `DEV_MODE=true`), and HTTP 3xx redirects (`follow_redirects=False`); pins connections directly to the vetted IP with matching `Host` header and TLS `sni_hostname`.
- **Encryption at Rest**: Endpoint secrets are Fernet-encrypted (`AES-128-CBC` + `HMAC-SHA256`) using `SECRET_ENCRYPTION_KEY`.
- **XSS & CSRF**: Jinja2 autoescaping is enabled; all dashboard mutations validate HMAC-signed double-submit CSRF tokens.
- **Container Hardening**: Application containers run as non-root `appuser` (`uid 10001`), exclude `.env`/`.venv`/tests via `.dockerignore`, and run no `curl` binary inside the image.
- **Bandit `B311` Note**: Bandit reports 1 Low finding (`B311`) for `random.random()` in [app/services/retry_policy.py](app/services/retry_policy.py), which is intentionally used solely for non-cryptographic retry backoff jitter.

---

## Limitations

- **Single-process in-memory sample receiver**: `receiver/sample_receiver.py` stores `seen_webhook_ids` and the last 100 `received_events` in process memory and is intended only as a local/test target, not a production consumer.
- **Dashboard auth**: Dashboard access control uses optional HTTP Basic Auth rather than multi-user RBAC or OAuth/OIDC.
- **Per-request HTTP client**: `send_ssrf_safe_request` creates a fresh `httpx.AsyncClient` per delivery attempt to guarantee strict IP pinning and redirect isolation, trading persistent HTTP connection pooling for SSRF defense-in-depth (~34 deliveries/sec observed in the 10-worker localhost 1,000-event load test).
- **Windows signal handling**: On Windows (`ProactorEventLoop`), `loop.add_signal_handler` is unsupported (`NotImplementedError` is caught); `SIGTERM` graceful shutdown works on Linux/Docker containers.
