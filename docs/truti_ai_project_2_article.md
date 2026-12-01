# Building Reliable Webhooks: Retries, Signatures and Idempotency

![Building Reliable Webhooks — Retries, HMAC Signatures, and Idempotency](../article-assets/cover-image.png)
*Article cover: Building Reliable Webhooks with retries, HMAC-SHA256 signatures, and idempotent event ingestion.*

**GitHub Repository:** [https://github.com/HariniMurali04/reliable-webhook-delivery-service](https://github.com/HariniMurali04/reliable-webhook-delivery-service)

---

## 1. Introduction: Why Webhooks Fail More Often Than People Expect

Imagine a customer completes a payment on your platform, and you need to notify their billing server right away. Instead of forcing their server to poll your API every few seconds, you send an HTTP `POST` callback as soon as the event happens. That callback is a **webhook**.

Sending an HTTP request sounds simple on paper, yet production webhooks fail in messy ways:

- **Receivers restart or go down.** A two-minute deploy on a customer's server turns a synchronous HTTP call into a lost event.
- **Networks stall and time out.** Waiting ten seconds for a slow third-party endpoint inside a checkout request degrades your own API's latency.
- **Workers crash mid-flight.** A process can dispatch an HTTP request and die before saving the outcome in the database.
- **Broken endpoints cause retry storms.** Retrying a dead server immediately wastes worker capacity and triggers synchronized traffic spikes ("thundering herds") when it recovers.
- **Untrusted URLs and forged payloads.** Letting users register arbitrary URLs opens **Server-Side Request Forgery (SSRF)** attacks against internal infrastructure, while unsigned requests leave receivers unable to verify the sender.

For my TrutiAI Internship Project 2, I built a **Reliable Webhook Delivery Service** with FastAPI, PostgreSQL 16, Redis 7, SQLAlchemy 2.0, `httpx`, and Jinja2 to handle these failures as a durable, observable state machine.

---

## 2. The Design: Events, Endpoints, Deliveries, and Attempts

The core design decision was decoupling **event ingestion** from **webhook delivery**. When an external application sends an event to `POST /api/v1/events` (or `POST /events`), the API never calls customer URLs synchronously. It validates the payload, commits database state, queues delivery IDs in Redis, and returns `202 Accepted`.

PostgreSQL stores the lifecycle across four core tables (`app/db/models.py`) plus two audit/reliability tables:

1. **`webhook_endpoints` (`WebhookEndpoint`)**: Stores destination URLs, `subscribed_events` filters (`["*"]` or specific names), Fernet-encrypted secrets (`encrypted_secret`), masked hints (`secret_hint`, e.g., `whsec_****1234`), active flags, and circuit-breaker metadata (`circuit_state`, `consecutive_failures`, `circuit_opened_at`, `circuit_probe_delivery_id`).
2. **`events` (`Event`)**: Stores each domain event (`event_type`, JSONB `payload`, nullable unique `idempotency_key`, and canonical SHA-256 `payload_hash`).
3. **`deliveries` (`Delivery`)**: Tracks one event to one endpoint (`UNIQUE (event_id, endpoint_id)`), including `status` (`pending`, `in_progress`, `succeeded`, `retrying`, `failed`, `dead_letter`), `attempt_count`, `max_attempts`, `next_retry_at`, and worker lease fields (`lease_owner`, `lease_expires_at`).
4. **`delivery_attempts` (`DeliveryAttempt`)**: Immutable audit log of each dispatch attempt—`attempt_number`, `status` (`success`, `failed`, `timeout`, `ssrf_blocked`, `circuit_open`), `http_status_code`, truncated `response_body` (max 2,048 chars), `error_message`, and `duration_ms`.

Two supporting tables close the durability gaps: `outbox_messages` (`OutboxMessage`) ensures committed deliveries reach Redis even after temporary Redis outages, and `delivery_replays` (`DeliveryReplay`) records every operator replay.

![Reliable Webhook Delivery Service — System Architecture](../article-assets/webhook-architecture.png)
*System architecture: FastAPI ingestion and PostgreSQL outbox feed Redis queues, background workers with 30-second leases, HMAC-SHA256 signing + SSRF IP pinning, retry scheduling, circuit-breaker isolation, DLQ replay, and a Jinja2 dashboard.*

PostgreSQL is the source of truth; Redis is the fast queuing layer. If Redis restarts, committed deliveries remain intact in PostgreSQL.

---

## 3. At-Least-Once Delivery and Idempotency

True **exactly-once delivery** across two independent machines over an unreliable network is a myth (a practical consequence of the **Two Generals' Problem**). If a worker sends a webhook, the receiver processes it and returns `200 OK`, and the worker crashes before committing to PostgreSQL, the sender sees an unknown outcome and must retry. That guarantee is **at-least-once delivery**: events arrive one or more times, and both sender and receiver use **idempotency** (safe repeatability) to avoid duplicate side effects.

### Idempotent Ingestion and Transactional Outbox

Callers can provide `Idempotency-Key` in the HTTP header or `idempotency_key` in the JSON body (mismatches return `422`). In `app/services/event_service.py`, `EventService.ingest_event` hashes `(event_type, payload)` into `payload_hash` and runs PostgreSQL `INSERT ... ON CONFLICT DO NOTHING`:

```python
insert_stmt = (
    pg_insert(Event)
    .values(
        id=event_id,
        event_type=data.event_type,
        idempotency_key=effective_key,
        payload=data.payload,
        payload_hash=payload_hash,
    )
    .on_conflict_do_nothing(index_elements=[Event.idempotency_key])
    .returning(Event.id)
)
inserted_id = (await self._session.execute(insert_stmt)).scalar_one_or_none()
if inserted_id is None:
    await self._session.rollback()
    existing = await self._load_existing_event(effective_key)
    if existing.payload_hash != payload_hash:
        raise IdempotencyConflictError(...)
```

Under concurrent duplicate requests, one caller commits and returns `202 Accepted`; duplicates return `200 OK` (`deduplicated: true`, zero new deliveries). Reusing a key with a different payload raises `409 Conflict`.

Inside that same transaction, `EventService` writes `OutboxMessage` rows before committing. Only after commit does `OutboxService` push delivery IDs to Redis (`webhook:queue:ready`). On the receiver side, every request carries `X-Webhook-ID` (`delivery_id`), which `receiver/sample_receiver.py` uses to deduplicate redeliveries in memory (`seen_webhook_ids`).

---

## 4. Signing Requests and Preventing Replay Attacks

Because webhook URLs are reachable over HTTP, receivers need cryptographic proof of **authenticity** (who sent the payload and that it wasn't altered) and **freshness** (that an attacker isn't replaying an old captured request).

Upon registration (`POST /api/v1/endpoints`), `app/security/secrets.py` generates a `whsec_...` secret with `secrets.token_urlsafe(32)`, encrypts it at rest using Fernet (`AES` + `HMAC`), and returns the plaintext secret once. Subsequent API reads and dashboard pages only expose `secret_hint`.

Before sending a request, `app/security/signing.py` computes an **HMAC-SHA256** digest over `<timestamp>.<raw_body>`:

```python
def compute_signature(secret: str, timestamp: int | str, raw_body: bytes) -> str:
    """Compute hex HMAC-SHA256 over `<timestamp>.<raw_body>` using UTF-8 encoding."""
    if not secret:
        raise ValueError("Signing secret must not be empty.")
    ts_prefix = f"{timestamp}.".encode()
    signed_payload = ts_prefix + raw_body
    return hmac.new(
        secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()
```

Signing the exact raw UTF-8 body bytes ensures whitespace differences never cause false rejections. Following the industry-standard timestamped signature scheme popularized by Stripe (`t=<ts>,v1=<digest>`), outgoing headers include `X-Webhook-Timestamp` and `X-Webhook-Signature`. Embedding the timestamp directly into the signed payload binds the signature to the exact moment it was issued, so an attacker cannot reuse an old digest with a forged current timestamp.

In `receiver/sample_receiver.py`, `verify_webhook_signature` rejects invalid requests with `401 Unauthorized` by confirming `t` matches `X-Webhook-Timestamp`, enforcing `abs(now - ts) <= 300` seconds (replay protection), and comparing digests in constant time via `hmac.compare_digest` to prevent timing attacks.

---

## 5. Retries, Jitter, Circuit Breaker, and the Dead-Letter Queue

When a target responds with `503 Service Unavailable` or times out, retrying immediately compounds the outage. If hundreds of failed deliveries retry at the exact same second, they overwhelm the recovering receiver.

### Exponential Backoff, Jitter, and Redis Promotion

`app/services/retry_policy.py` classifies `408`, `429`, `5xx`, timeouts, and `httpx.RequestError` as retryable. By default (`MAX_DELIVERY_ATTEMPTS = 6`), retries follow `60s, 300s, 1800s, 7200s, 21600s` (with exponential fallback if configured with fewer steps) and symmetric **jitter** (`RETRY_JITTER_RATIO = 0.2`, spreading delays across `+/-20%` of base delay):

```python
factor = (1.0 - jitter_ratio) + (2.0 * jitter_ratio * sample)
return max(0.0, base_delay * factor)
```

For `429 Too Many Requests`, `parse_retry_after` honors numeric or HTTP-date `Retry-After` headers capped at `RETRY_AFTER_MAX_SECONDS = 3600`. Retries live in a Redis sorted set (`webhook:queue:retry`, scored by `next_retry_at`). The retry scheduler (`worker/worker.py --mode scheduler`) runs an atomic Lua script (`_PROMOTE_DUE_RETRIES_LUA`) every second to move due deliveries back to `webhook:queue:ready` without duplicates.

### Permanent Failures, Dead-Letter Queue, and Circuit Breaker

Permanent `4xx` responses (other than `408`/`429`), blocked `3xx` redirects, delivery-time SSRF rejections, or exhausting 6 attempts move deliveries to `status = 'failed'` (`dead_lettered_at` set) and mirror IDs to Redis `webhook:queue:dlq`. Operators can inspect the Dead-Letter Queue (`GET /api/v1/dlq` or `/dashboard/dlq`) and trigger auditable single or bulk replays (`DeliveryReplay`). Replaying increments `max_attempts` rather than resetting `attempt_count`, preserving every historical `DeliveryAttempt` row so debugging trails stay complete.

To isolate persistently broken targets, `app/services/circuit_breaker.py` tracks `consecutive_failures` under a PostgreSQL `FOR UPDATE` row lock. At **20 consecutive failures**, the circuit opens (`circuit_state = 'open'`, `is_active = False`, `circuit_opened_at = now`), blocking deliveries while cooldown is active. After `CIRCUIT_RECOVERY_TIMEOUT_SECONDS` (60s), the first worker to acquire the endpoint lock transitions `open` -> `half_open` and reserves `circuit_probe_delivery_id` for **one** controlled probe while concurrent workers defer (`deferred_half_open`, +1s) without consuming attempts. A `2xx` probe closes the circuit and resets failures; a failed probe reopens the circuit and restarts the 60s timeout.

---

## 6. Surviving Crashes: Worker Leases and Recovery

Redis `BRPOP` removes an item from `webhook:queue:ready` immediately. If a worker crashes (`SIGKILL` or OOM) mid-request, that delivery would vanish without a database lease.

Before any outbound HTTP call, `WebhookWorker._acquire_lease` atomically claims a 30-second **lease** in PostgreSQL:

```python
stmt = (
    update(Delivery)
    .where(
        Delivery.id == delivery_id,
        Delivery.status.in_(
            [DeliveryStatus.PENDING.value, DeliveryStatus.RETRYING.value]
        ),
        or_(
            Delivery.lease_expires_at.is_(None),
            Delivery.lease_expires_at < now,
        ),
    )
    .values(
        status=DeliveryStatus.IN_PROGRESS.value,
        lease_owner=self._worker_id,
        lease_expires_at=lease_expires_at,
        updated_at=now,
    )
    .returning(Delivery.id)
)
```

Two mechanisms handle crashes and stalls safely:
1. **Lease Reaper (`worker/recovery.py`, `--mode reaper`)**: Every 10 seconds, `recover_expired_leases` finds `in_progress` rows past `lease_expires_at` using `FOR UPDATE SKIP LOCKED`, records a `timeout` attempt, clears any stale `circuit_probe_delivery_id`, and requeues via `OutboxMessage` (or moves exhausted deliveries to DLQ).
2. **Fenced Completion (`_lock_active_lease`)**: A returning worker commits only if `lease_owner` still matches and `lease_expires_at >= now`. If a stalled "zombie" worker wakes up after its lease was reaped, it discards its stale result.

---

## 7. Security: SSRF, DNS Rebinding, and Dashboard Protection

Accepting user-supplied callback URLs invites **SSRF** attacks—tricking workers into calling internal services or cloud metadata endpoints (`169.254.169.254`). `app/security/ssrf.py` validates destinations at registration, update, and immediately before every worker HTTP request:

- **Schemes & Credentials**: Allows only `https` (and `http` only when `ALLOW_INSECURE_HTTP=true`), blocking `file://`, `ftp://`, `gopher://`, and embedded `user:pass@` credentials.
- **IP & DNS Filtering**: Parses standard and encoded IPv4 (integer/hex/octal/shorthand), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), and NAT64 (`64:ff9b::/96`), resolves all `getaddrinfo` records, and rejects loopback, private, link-local, CGNAT, multicast, reserved, and cloud metadata targets (blocked even when `DEV_MODE=true`). Docker hostnames like `sample-receiver` can be allowlisted explicitly via `SSRF_ALLOWED_HOSTS`.
- **DNS Rebinding & Redirect Guards**: Re-resolves right before connecting, connects directly to the vetted IP (`_build_pinned_url`) with the original `Host` header and TLS `sni_hostname`, and disables redirects (`follow_redirects=False`, `max_redirects=0`).

The Jinja2 observability dashboard (`/`, `/dashboard/endpoints`, `/dashboard/deliveries`, `/dashboard/dlq`) enables autoescaping against XSS, enforces HMAC-signed double-submit CSRF tokens (`app/dashboard/csrf.py`) on every state-changing form, and supports HTTP Basic Auth (blocking unauthenticated access in `APP_ENV=production`).

> **Screenshot Placeholder 1 — Observability Dashboard:**  
> *Capture and insert a browser screenshot of `/dashboard/deliveries/{id}` or `/dashboard` showing endpoint status, event payload, attempt timeline, and replay controls.*  
> *Caption: Server-rendered Jinja2 dashboard showing delivery history and DLQ replay controls without exposing secrets.*

---

## 8. Testing, Real Errors Encountered, and What Was Learned

The test suite combines unit tests with real PostgreSQL 16 and Redis 7 integration tests (`164 passed, 0 failed, 0 skipped, 0 warnings` in `pytest`):

- **Unit tests (`tests/unit/`)**: Verify HMAC signing and +/-300s timestamp windows, backoff and jitter bounds, idempotency hashing, SSRF bypasses and DNS rebinding mocks, circuit-breaker transitions, Fernet encryption, and CSRF tokens.
- **Flaky receiver & crash recovery tests**: `tests/integration/test_phase10_audit.py` runs a real `uvicorn` receiver returning `500` twice before succeeding on the third attempt (`[500, 500, 200]`). `tests/integration/test_lease_recovery.py` spawns a worker subprocess that sends one HTTP request and crashes via `os._exit(137)` before committing; a healthy `python -m worker.worker` subprocess reaps the expired lease, redelivers, and confirms `sample_receiver` deduplicates via `X-Webhook-ID`.
- **1,000-event load test**: `scripts/load_test.py` (`ingest_concurrency=20`, `worker_concurrency=10`, live `uvicorn` receiver) ingested 1,000 events in `10.898s` (`91.76 events/sec`) and delivered `1,000 / 1,000` in `29.101s` (`34.36 deliveries/sec`, median HTTP duration `43.0 ms`, `p95 = 66 ms`, `0` failures, `0` duplicates).
- **Containers, CI & Security Scans**: `docker-compose.yml` starts `postgres`, `redis`, `migrate`, `api`, `worker`, `retry-scheduler`, `lease-recovery`, and `sample-receiver` as non-root `appuser` (`uid 10001`). `.github/workflows/ci.yml` defines PostgreSQL/Redis services, `alembic upgrade head`, `ruff`, `pytest`, `bandit` (`0` High/Medium, `1` Low `B311` for non-cryptographic jitter), `pip-audit` (`0` vulnerabilities), and `docker build`.

### Real Problems Solved

1. **Unwired config flags**: An audit revealed `ALLOW_INSECURE_HTTP` wasn't wired into `ssrf.py`, and `SSRF_ALLOWED_HOSTS` only applied when `DEV_MODE=true`. Wiring both into `EndpointService` and `WebhookWorker` closed the gap.
2. **Queue drain ordering in concurrency tests**: Calling `worker_2.run_once()` in the concurrent `half_open` test returned `'not_claimed'` because `BRPOP` popped the already-delivered `d1` still queued ahead of deferred `d2`.
3. **Docker `localhost` vs service DNS**: `.env` uses `localhost` for host tests, requiring explicit `postgres:5432` and `redis:6379` overrides in `docker-compose.yml`.
4. **Accidental `.history/` commit**: A final `git ls-files` audit caught VS Code Local History `.env` snapshots committed earlier, underscoring why `git ls-files` and `.gitignore` checks belong in every pre-push review.

> **Screenshot Placeholder 2 — Automated Tests & CI Pipeline:**  
> *Capture and insert a screenshot of `pytest -v`, `ruff check`, `bandit`, and `pip-audit` passing (or the GitHub Actions CI run once pushed).*  
> *Caption: Full verification output showing 164 passing tests, Ruff lint pass, pip-audit clean, and Bandit scan results.*

---

## 9. Conclusion and Next Steps

Building this service reinforced that reliable webhooks are mostly about failure engineering: decoupling ingestion with a transactional outbox, signing raw bytes with replay windows, pinning vetted IPs against DNS rebinding, and bounding failures with leases, jittered retries, circuit breakers, and DLQ replay.

Looking ahead, honest v2 improvements include:
- **Pooled HTTP clients with IP pinning**: Replacing per-request `httpx.AsyncClient` creation with a custom `httpcore` backend pinning vetted IPs would preserve SSRF safety while improving throughput.
- **Persistent receiver & dashboard RBAC**: Moving `sample_receiver.py` beyond in-memory state (for test use) and adding OIDC/RBAC to the dashboard.
- **Metrics & tracing**: Exporting Prometheus histograms and OpenTelemetry spans for queue depth and delivery latency.

Intern Code: INT-WT9J-GR4B
