# Technical Article Image Placement Guide

This guide documents the two visual assets created for the TrutiAI technical article on **Reliable Webhook Delivery Service** (`article-assets/`).

---

## 1. Article Cover Image

- **File:** `article-assets/cover-image.png`
- **Dimensions:** `1200 x 630` px (PNG, 1.91:1 Open Graph / article header ratio)
- **Visual Summary:** Dark navy background with purple, cyan, and emerald-green gradient accents; title **"BUILDING RELIABLE WEBHOOKS"** and subtitle **"Retries | HMAC Signatures | Idempotency"**; vector motifs showing an API node, event pulse waveforms, a padlock cryptographic shield, circular retry arrows, and queue pipeline segments.

### Recommended Placement
- **Top of the Article (Hero / Cover Banner & Open Graph Thumbnail):** Place immediately above or below the article H1 title as the primary hero banner, and configure it as the article's social/OG preview thumbnail (`og:image` / `twitter:image`, which uses `1200 x 630`).

### Suggested Markdown & Alt Text
```markdown
![Building Reliable Webhooks — Retries, HMAC Signatures, and Idempotency](../article-assets/cover-image.png)
```

---

## 2. System Architecture Infographic

- **File:** `article-assets/webhook-architecture.png`
- **Dimensions:** `1200 x 630` px (PNG)
- **Visual Summary:** Three-zone system architecture diagram detailing the actual implemented flow:
  1. **Ingestion & Persistence:** `External App` -> `FastAPI Ingestion API` (`EventService`) <-> `Idempotency Check` (`SHA-256 payload_hash`, `200/409`) -> `PostgreSQL 16 Storage` (`events`, `deliveries`, `outbox_messages`, `endpoints`) -> `OutboxService (LPUSH)` -> `Redis Ready Queue` (`webhook:queue:ready`).
  2. **Queueing, Worker & Crash Recovery:** `WebhookWorker` (`worker/worker.py --mode consumer`, `BRPOP`) <-> `PostgreSQL Lease (30s) & DeliveryAttempt`, alongside `Lease Recovery` (`--mode reaper`, `FOR UPDATE SKIP LOCKED`) reaping expired leases and requeuing into Redis.
  3. **Signing, Delivery & Isolation:** `HMAC-SHA256 & SSRF` (`X-Webhook-Signature: t=...,v1=...`, DNS check + IP pinning, no redirects) -> `External Receiver` (`receiver/sample_receiver.py`), returning `2xx / 4xx / 5xx` to record `DeliveryAttempt` rows; transient failures route to `Retry Scheduler (ZSET)` (`--mode scheduler`, backoff + +/-20% jitter, Lua `ZRANGEBYSCORE -> LPUSH`), 20 consecutive failures trip `Circuit Breaker`, and permanent/exhausted failures route to `Dead-Letter Queue` (`status='failed'`, `webhook:queue:dlq`) with replay via API or the Jinja2 `Monitoring Dashboard` (`/dashboard/*`).

### Recommended Placement
- **End of the "System Architecture" / "How It Works" Section (right before deep-dive sections):** Place immediately after introducing the high-level problem statement and technology stack (FastAPI, PostgreSQL 16, Redis 7), before diving into code-level sections on Idempotency, SSRF/HMAC Security, Retries/DLQ/Circuit Breaker, and Lease Crash Recovery. Readers can use it as a visual map while reading each subsequent section.

### Suggested Markdown & Caption
```markdown
![Reliable Webhook Delivery Service System Architecture](../article-assets/webhook-architecture.png)
*End-to-end delivery lifecycle: idempotent FastAPI ingestion, transactional outbox, Redis queues, 30s PostgreSQL worker leases with crash recovery, HMAC-SHA256 + SSRF IP pinning, retry scheduling, circuit breaker isolation, DLQ replay, and Jinja2 dashboard.*
```
