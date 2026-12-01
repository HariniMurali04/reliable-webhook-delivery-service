# Phased Implementation Plan & Requirement Checklist

## 1. Requirements Checklist

| # | Core Requirement | Target Phase | Status | Verification Criteria |
| :-: | :--- | :---: | :---: | :--- |
| 1 | Webhook endpoint management (create, list, update, delete) | Phase 2 | Completed | CRUD API + DB persistence + integration tests |
| 2 | Secure URL validation to prevent SSRF | Phase 2 | Completed | Unit tests (loopback, private, link-local, schemes, DNS) + API/worker enforcement |
| 3 | Event ingestion with idempotency | Phase 3 | Completed | Duplicate key returns 200 without duplicate deliveries; mismatch returns 409; concurrent & outbox tested |
| 4 | Background delivery workers | Phase 5 | Completed | Separate `worker/worker.py` process consumes Redis queue and dispatches signed HTTP POSTs |
| 5 | HMAC-SHA256 request signing | Phase 4 | Completed | `X-Webhook-Signature` (`t=...,v1=...`) + `X-Webhook-Timestamp` unit & e2e tests |
| 6 | Sample receiver verifying signatures & rejecting old timestamps | Phase 4 | Completed | Standalone receiver returns 200 on valid signature, 401 on bad/stale sig |
| 7 | Delivery attempts with status tracking | Phase 5 | Completed | `delivery_attempts` rows record status, HTTP code, latency, error, truncated body |
| 8 | Exponential backoff with jitter | Phase 6 | Completed | Pure `calculate_retry_delay`, configurable schedule/jitter, unit & integration tests |
| 9 | Redis-based ready queue and scheduled retry queue | Phase 6 | Completed | `LIST` ready queue + `ZSET` retry queue + atomic Lua dedup & promotion verified |
| 10 | Dead-letter queue and replay functionality | Phase 7 | Completed | Exhausted/failed deliveries enter DLQ; single & bulk auditable replay preserving history |
| 11 | Circuit breaker to disable repeatedly failing endpoints | Phase 7 | Completed | 20 consecutive failures disable endpoint with reason/timestamp; success resets; `/enable` reactivates |
| 12 | Worker crash recovery using leases | Phase 8 | Completed | Expired `in_progress` leases reaped, zombie writes fenced, receiver deduplicates via `X-Webhook-ID` |
| 13 | Jinja2 dashboard showing endpoints, deliveries and attempts | Phase 9 | Completed | Overview, endpoints, deliveries + status filter, detail/attempts, DLQ replay, CSRF, XSS escape, Basic Auth |
| 14 | Comprehensive automated tests | Phases 1–10 | In Progress (Phase 1–9 tests passing: 144/144) | Unit + real PostgreSQL/Redis integration tests all passing |
| 15 | Docker Compose and GitHub Actions CI | Phases 1 & 8 | In Progress (Phase 1 Postgres & Redis Compose services running) | `docker-compose.yml` stack starts cleanly; `.github/workflows/ci.yml` passes |
| 16 | Complete README with architecture diagrams, setup instructions & limitations | Phases 1 & 8 | In Progress (Phase 1 README created) | Accurate docs verified against actual files and commands |

---

## 2. Phased Implementation Plan

### Phase 1: Project Foundation, Configuration & Database Migrations (Completed)
- Initialized `pyproject.toml`, `.gitignore`, `.env.example`, `Dockerfile`, and `docker-compose.yml` (PostgreSQL 16 & Redis 7).
- Implemented `app/config.py` using `pydantic-settings`.
- Implemented `app/db/session.py` and `app/db/models.py` (`WebhookEndpoint`, `Event`, `Delivery`, `DeliveryAttempt`).
- Configured async Alembic (`alembic.ini`, `alembic/env.py`) and generated initial migration `8f90fc2f6871_initial_schema.py`.
- Implemented `app/queue/redis_queue.py`, `app/main.py`, and `app/api/health.py` (`/health`, `/health/live`, `/health/db`, `/health/redis`).
- Verified `alembic downgrade base` / `upgrade head`, live Uvicorn `/health` check, `ruff check`, and 9/9 integration tests in `pytest`.

### Phase 2: SSRF Protection & Webhook Endpoint Management (Completed)
- Added `cryptography` dependency and migrated `webhook_endpoints` via Alembic migration `6219f464deab_encrypt_endpoint_secrets.py` (`encrypted_secret`, `secret_hint`).
- Implemented `app/security/secrets.py` (`generate_webhook_secret`, `build_secret_hint`, `SecretCipher` using Fernet AES+HMAC encryption at rest).
- Implemented `app/security/ssrf.py` (protocol restriction, credential blocking, localhost/alias/encoded-IP blocking, IPv4/IPv6 private/loopback/link-local/CGNAT/reserved/metadata blocking, DNS resolution checks, connection-time validation + IP pinning, redirect blocking/validation, and `DEV_MODE` support).
- Implemented `app/schemas/endpoint.py`, `app/services/endpoint_service.py`, and `app/api/endpoints.py` (`POST`, `GET` list/detail, `PATCH`, `DELETE`, `rotate-secret`, `reset-circuit`).
- Verified with `ruff check` (`All checks passed!`) and `pytest -v` (`90 passed`).

### Phase 3: Event Ingestion, Idempotency & Transactional Outbox (Completed)
- Added `OutboxMessage` model (`outbox_messages`) and made `events.idempotency_key` nullable (keeping PostgreSQL `UNIQUE`) via Alembic migration `c83bdbca305d_add_outbox_and_nullable_idempotency_key.py`.
- Implemented `app/queue/redis_queue.py` ready-queue batch enqueue/pop helpers.
- Implemented `app/schemas/event.py`, `app/services/outbox_service.py` (transactional outbox publisher & `FOR UPDATE SKIP LOCKED` relay), `app/services/event_service.py` (`ON CONFLICT DO NOTHING` + payload hash check), and `app/api/events.py` (`POST /events` and `POST /api/v1/events`).
- Verified with `ruff check` (`All checks passed!`) and `pytest -v` (`96 passed`).

### Phase 4A: HMAC-SHA256 Signing & Sample Receiver (Completed)
- Implemented `app/security/signing.py` (`compute_signature`, `build_webhook_headers`, `verify_webhook_signature` with constant-time `hmac.compare_digest` and +/-300s timestamp tolerance).
- Implemented `receiver/sample_receiver.py` as a standalone FastAPI app verifying raw body signatures & timestamp bounds, with `/health`, `/webhook` (`mode=ok|fail|slow`), and `/received` endpoints.
- Added standalone signature verification example and receiver run instructions to `README.md`.
- Verified with `ruff check` and `pytest -v` (`105 passed`).

### Phase 5: Background Delivery Worker (Completed)
- Updated `DeliveryStatus` (`pending`, `in_progress`, `succeeded`, `retrying`, `failed`, `dead_letter`) via Alembic migration `9c5f243e383f_update_delivery_status_check_constraint.py`, and defaulted `http_timeout_seconds` to `10.0`.
- Implemented `app/services/retry_policy.py` (status classification for 2xx/408/429/5xx/4xx, `Retry-After` seconds & HTTP-date parsing, exponential backoff with jitter, safe NUL-free response body truncation).
- Implemented separate worker process `worker/worker.py` (`WebhookWorker` + `run_worker` CLI `python -m worker.worker`) with atomic DB lease acquisition preventing concurrent processing, connection-time SSRF validation, HMAC header generation, `httpx` delivery, `DeliveryAttempt` persistence, and Redis `ZSET` retry scheduling.
- Verified with `ruff check` (`All checks passed!`) and `pytest -v` (`120 passed`, including live subprocess worker delivery to `receiver/sample_receiver.py`).

### Phase 6: Retry Scheduling with Exponential Backoff, Jitter & Redis Scheduler (Completed)
- Implemented pure `calculate_retry_delay()` in `app/services/retry_policy.py` supporting configurable retry schedule (`[60, 300, 1800, 7200, 21600]` default), exponential backoff fallback, configurable `jitter_ratio` (default `0.2`), `max_attempts=6`, and bounded `Retry-After` (`retry_after_max_seconds=3600`).
- Implemented atomic Redis Lua scripts in `app/queue/redis_queue.py` for duplicate-safe retry scheduling (`_SCHEDULE_RETRY_LUA` per `(delivery_id, attempt_number)`) and atomic promotion (`_PROMOTE_DUE_RETRIES_LUA` with `LPOS` duplicate guard).
- Integrated `promote_due_retries` and concurrent `_scheduler_loop` into `worker/worker.py`.
- Verified with `ruff check` (`All checks passed!`) and `pytest -v` (`127 passed`).

### Phase 7: Dead-Letter Queue & Circuit Breaker (Completed)
- Added `Delivery.dead_lettered_at` and immutable `DeliveryReplay` (`delivery_replays`) audit model via Alembic migration `743cf8edf117_add_dead_letter_timestamp_and_delivery_.py`.
- Implemented `app/services/circuit_breaker.py` (`record_endpoint_failure` tripping & disabling endpoint at threshold 20 with reason/timestamp, `record_endpoint_success` resetting consecutive failures, `reactivate_endpoint`).
- Implemented idempotent Redis DLQ helpers in `app/queue/redis_queue.py` (`push_to_dlq`, `remove_from_dlq`, `dlq_length`, `list_dlq_ids`) and updated `worker/worker.py` to update circuit breaker atomically (`FOR UPDATE`) and push failed deliveries to DLQ.
- Implemented `app/schemas/delivery.py`, `app/services/delivery_service.py`, `app/api/deliveries.py` (`GET /api/v1/deliveries`, `GET /api/v1/deliveries/{id}`, `GET /api/v1/dlq`, `POST /api/v1/dlq/{id}/replay`, `POST /api/v1/dlq/replay-batch`), and `POST /api/v1/endpoints/{id}/enable`.
- Verified with `ruff check` (`All checks passed!`) and `pytest -v` (`135 passed`).

### Phase 8: Worker Crash Recovery Using Leases (Completed)
- Implemented `worker/recovery.py` (`recover_expired_leases` using `FOR UPDATE SKIP LOCKED`) to reap expired `in_progress` leases, record timeout attempts, mark exhausted crashes as `failed` + DLQ, or requeue via `OutboxMessage`.
- Implemented fenced lease completion (`_lock_active_lease` verifying `status='in_progress'`, `lease_owner == self._worker_id`, and `lease_expires_at >= now`) in `worker/worker.py` plus concurrent `_reaper_loop()` in `run_worker()`.
- Added `X-Webhook-ID` deduplication to `receiver/sample_receiver.py` demonstrating safe at-least-once delivery semantics.
- Verified with `ruff check` (`All checks passed!`) and `pytest -v` (`138 passed`, including real OS subprocess crash recovery & zombie-worker fencing integration tests in `tests/integration/test_lease_recovery.py`).

### Phase 9: Jinja2 Observability Dashboard (Completed)
- Implemented `app/dashboard/csrf.py` (HMAC-signed double-submit CSRF tokens) and `app/dashboard/routes.py` (optional HTTP Basic Auth via `DASHBOARD_USERNAME`/`DASHBOARD_PASSWORD`, production guard, auto-escaped Jinja2 templates).
- Built `app/static/styles.css` and templates `base.html`, `overview.html`, `endpoints.html`, `deliveries.html`, `delivery_detail.html`, and `dlq.html` covering metrics, endpoint CRUD/enable/disable (never exposing secrets), status-filtered deliveries, attempt timelines, and single/bulk replay with status banners.
- Verified with `ruff check` (`All checks passed!`) and `pytest -v` (`144 passed`, including CSRF, XSS escaping, auth, and replay tests in `tests/unit/test_csrf.py` and `tests/integration/test_dashboard.py`).

### Phase 10: Containerization, CI/CD, Full Verification & Documentation
- Create `Dockerfile`, `docker-compose.yml` (`postgres`, `redis`, `api`, `worker`, `sample-receiver`), and `.github/workflows/ci.yml`.
- Write comprehensive `README.md` with architecture diagrams, setup instructions, API curl walkthrough, and known limitations.
- Run full test suite, linter, migrations, and Docker Compose verification.
