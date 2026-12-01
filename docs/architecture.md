# System Architecture — Reliable Webhook Delivery Service

## 1. Proposed Folder Structure

```text
reliable-webhook-delivery-service/
├── .github/
│   └── workflows/
│       └── ci.yml                 # Automated lint, migration check, and pytest with Postgres & Redis
├── alembic/
│   ├── versions/                  # Database schema migrations
│   └── env.py                     # Async Alembic configuration
├── app/
│   ├── __init__.py
│   ├── main.py                    # FastAPI app entrypoint, lifespan, router & template mounting
│   ├── config.py                  # pydantic-settings configuration loaded from .env
│   ├── db/
│   │   ├── __init__.py
│   │   ├── session.py             # Async SQLAlchemy engine & session factory
│   │   └── models.py              # ORM models: WebhookEndpoint, Event, Delivery, DeliveryAttempt
│   ├── schemas/
│   │   ├── __init__.py
│   │   ├── endpoint.py            # Pydantic request/response models for endpoints
│   │   ├── event.py               # Event ingestion & idempotency response schemas
│   │   └── delivery.py            # Delivery, attempt, and DLQ schemas
│   ├── security/
│   │   ├── __init__.py
│   │   ├── ssrf.py                # URL validation, DNS resolution, private/metadata IP blocking
│   │   └── signing.py             # HMAC-SHA256 payload signing & verification helpers
│   ├── queue/
│   │   ├── __init__.py
│   │   └── redis_queue.py         # Redis ready list, ZSET retry scheduler (Lua), DLQ helpers
│   ├── services/
│   │   ├── __init__.py
│   │   ├── endpoint_service.py    # Endpoint CRUD, secret generation/rotation, circuit reset
│   │   ├── event_service.py       # Idempotent event ingestion & delivery fan-out
│   │   ├── delivery_service.py    # Delivery queries, DLQ listing & replay logic
│   │   ├── circuit_breaker.py     # Per-endpoint circuit breaker transitions
│   │   └── retry_policy.py        # Exponential backoff with jitter & status classification
│   ├── api/
│   │   ├── __init__.py
│   │   ├── health.py              # GET /health (DB + Redis checks)
│   │   ├── endpoints.py           # /api/v1/endpoints routes
│   │   ├── events.py              # /api/v1/events routes
│   │   └── deliveries.py          # /api/v1/deliveries & /api/v1/dlq routes
│   ├── dashboard/
│   │   ├── __init__.py
│   │   └── routes.py              # Jinja2 HTML dashboard routes & form actions
│   ├── templates/                 # Jinja2 HTML templates + base layout
│   │   ├── base.html
│   │   ├── overview.html
│   │   ├── endpoints.html
│   │   ├── deliveries.html
│   │   ├── delivery_detail.html
│   │   └── dlq.html
│   ├── static/
│   │   └── styles.css             # Clean dashboard styling
│   └── worker/
│       ├── __init__.py
│       ├── main.py                # Worker runner: consumer, retry promoter, lease reaper
│       ├── processor.py           # Single delivery execution (lease -> SSRF -> sign -> HTTP -> record)
│       └── recovery.py            # Lease expiration reaper & orphan recovery
├── receiver/
│   ├── __init__.py
│   └── main.py                    # Standalone Sample Webhook Receiver (HMAC + timestamp verification)
├── tests/
│   ├── conftest.py                # Real Postgres & Redis fixtures, async client, test receiver
│   ├── unit/
│   │   ├── test_ssrf.py
│   │   ├── test_signing.py
│   │   ├── test_retry_policy.py
│   │   └── test_circuit_breaker.py
│   └── integration/
│       ├── test_endpoints_api.py
│       ├── test_events_idempotency.py
│       ├── test_worker_delivery.py
│       ├── test_retries_and_dlq.py
│       ├── test_circuit_breaker_flow.py
│       ├── test_lease_recovery.py
│       └── test_dashboard.py
├── docs/
│   ├── spec.md
│   ├── architecture.md
│   └── implementation_plan.md
├── .env.example
├── .gitignore
├── alembic.ini
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
└── README.md
```

---

## 2. High-Level System Architecture

```mermaid
flowchart LR
    Client["Producer / Caller"] -->|POST /api/v1/events| API["FastAPI Service (API + Jinja2 Dashboard)"]
    Operator["Operator Browser"] -->|GET /dashboard/*| API

    API -->|Persist Events, Endpoints, Deliveries| PG[("PostgreSQL 16")]
    API -->|LPUSH delivery_id| ReadyQ["Redis LIST (webhook:queue:ready)"]

    subgraph WorkerProcess["Background Worker Process"]
        Consumer["Delivery Consumer (BRPOP)"]
        Promoter["Retry Promoter (Lua ZRANGEBYSCORE)"]
        Reaper["Lease Reaper (Expired Leases)"]
    end

    ReadyQ -->|BRPOP| Consumer
    RetryQ["Redis ZSET (webhook:queue:retry)"] -->|Promote due IDs| Promoter
    Promoter -->|LPUSH| ReadyQ

    Consumer -->|Acquire Lease, Record Attempts, Circuit State| PG
    Consumer -->|Schedule Retry ZADD| RetryQ
    Consumer -->|Dead-Letter Mirror| DLQ["Redis LIST (webhook:queue:dlq)"]
    Reaper -->|Recover Stuck Processing Rows| PG
    Reaper -->|Re-enqueue| ReadyQ

    Consumer -->|SSRF Check + Signed HTTP POST| Target["Target Webhook Endpoint / Sample Receiver"]
```

---

## 3. Event Ingestion & Delivery Lifecycle Flow

```mermaid
flowchart TD
    A["POST /api/v1/events + Idempotency-Key"] --> B{"Idempotency-Key exists in DB?"}
    B -->|Yes, same payload hash| C["Return 200 OK (deduplicated: true)"]
    B -->|Yes, different payload hash| D["Return 409 Conflict"]
    B -->|No| E["Insert Event + Create Delivery rows for matching active endpoints"]
    E --> F["Commit DB Transaction"]
    F --> G["LPUSH pending delivery_ids to Redis Ready Queue"]
    G --> H["Return 202 Accepted"]

    G --> I["Worker BRPOP delivery_id"]
    I --> J{"Acquire DB Lease (status=processing)"}
    J -->|Already leased or finished| K["Skip"]
    J -->|Lease acquired| L{"Endpoint active & Circuit closed/half-open?"}
    L -->|Circuit Open| M["Record circuit_open attempt -> Move to Dead-Letter"]
    L -->|Allowed| N{"SSRF Validation (DNS + IP check)"}
    N -->|Blocked| O["Record ssrf_blocked attempt -> Move to Dead-Letter"]
    N -->|Safe| P["Sign body with HMAC-SHA256 + Timestamp -> POST via httpx"]
    P --> Q{"HTTP 2xx?"}
    Q -->|Yes| R["Mark Delivered, reset circuit failures"]
    Q -->|No, Retryable & attempts < max| S["Compute Exponential Backoff + Jitter -> ZADD Retry Queue"]
    Q -->|No, Max attempts reached or 4xx| T["Mark Dead-Letter + Push to DLQ"]
```

---

## 4. Lease-Based Worker Crash Recovery Sequence

```mermaid
sequenceDiagram
    participant Q as Redis Ready Queue
    participant W1 as Worker 1 (Crashes)
    participant DB as PostgreSQL
    participant R as Lease Reaper
    participant W2 as Worker 2 (Healthy)

    Q->>W1: BRPOP delivery_id
    W1->>DB: UPDATE deliveries SET status='processing', lease_owner='w1', lease_expires_at=now+30s
    DB-->>W1: 1 row updated (lease granted)
    Note over W1: Worker 1 crashes (SIGKILL / OOM) before HTTP completes
    Note over DB: 30 seconds pass; lease_expires_at < now()

    R->>DB: SELECT/UPDATE deliveries WHERE status='processing' AND lease_expires_at < now()
    DB-->>R: Returns stuck delivery_id
    R->>DB: Set status='retrying', lease_owner=NULL, lease_expires_at=NULL
    R->>Q: LPUSH delivery_id
    Q->>W2: BRPOP delivery_id
    W2->>DB: Acquire new lease (lease_owner='w2')
    W2->>W2: Deliver webhook & mark 'delivered'
```

---

## 5. Important Architectural Decisions (Explained Simply)

1. **PostgreSQL as Source of Truth, Redis as Fast Transport**
   - *Why?* Redis is super fast for popping jobs and sorting scheduled retries by timestamp, while PostgreSQL guarantees durability on disk. If Redis loses data or restarts, PostgreSQL still knows every `pending` or `retrying` delivery so nothing is silently lost.

2. **Idempotency Keys + Payload Hash Check**
   - *Why?* Network glitches often cause producers to retry sending the same event. An `Idempotency-Key` ensures we only create webhook deliveries once. Hashing the payload protects against a client accidentally reusing an old key for a totally different event (`409 Conflict`).

3. **SSRF Validation at Registration AND Delivery Time**
   - *Why?* Attackers might register a domain that initially points to a public IP, then switch DNS to `127.0.0.1` or `169.254.169.254` right before delivery (DNS rebinding), or return a `302` redirect to an internal service. Re-validating DNS right before `httpx` sends the request and disabling redirects blocks both tricks.

4. **HMAC-SHA256 with Timestamp (`t=<ts>,v1=<sig>`)**
   - *Why?* Signing `timestamp + "." + body` proves two things to the receiver: (1) the message truly came from our service (nobody tampered with it), and (2) the message is fresh (rejecting timestamps older than 5 minutes prevents replay attacks where an attacker resends a captured request).

5. **Exponential Backoff with Jitter**
   - *Why?* If a receiver goes down for 30 seconds, hammering it every second makes recovery harder. Waiting `5s, 10s, 20s, 40s...` gives it breathing room, and adding randomness (*jitter*) prevents 1,000 failed deliveries from retrying at the exact same millisecond ("thundering herd").

6. **Per-Endpoint Circuit Breaker**
   - *Why?* If one customer's server is completely dead for hours, retrying thousands of webhooks wastes worker capacity. Opening the circuit temporarily stops sending traffic to that endpoint, then periodically lets one test request through (`half_open`) to see if it recovered.

7. **Leases for Crash Recovery**
   - *Why?* Unlike `BRPOP` alone (where popping a message removes it from Redis forever), acquiring a time-limited *lease* in PostgreSQL means if a worker crashes mid-HTTP call, the Lease Reaper notices the expired lease and puts the job back in the queue for another worker.
