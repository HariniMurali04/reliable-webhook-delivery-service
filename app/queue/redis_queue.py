"""Redis queue operations for ready deliveries, delayed retries, and DLQ."""

import time
from collections.abc import Sequence

from redis.asyncio import Redis

READY_QUEUE_KEY = "webhook:queue:ready"
RETRY_QUEUE_KEY = "webhook:queue:retry"
DLQ_KEY = "webhook:queue:dlq"
RETRY_DEDUP_PREFIX = "webhook:retry:dedup"

_SCHEDULE_RETRY_LUA = """
local dedup_key = KEYS[1]
local retry_zset = KEYS[2]
local delivery_id = ARGV[1]
local score = tonumber(ARGV[2])
local dedup_ttl = tonumber(ARGV[3])

if redis.call('EXISTS', dedup_key) == 1 then
    return 0
end

redis.call('SET', dedup_key, '1', 'EX', dedup_ttl)
redis.call('ZADD', retry_zset, score, delivery_id)
return 1
"""

_PROMOTE_DUE_RETRIES_LUA = """
local retry_zset = KEYS[1]
local ready_list = KEYS[2]
local now_epoch = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])

local due = redis.call('ZRANGEBYSCORE', retry_zset, '-inf', now_epoch, 'LIMIT', 0, limit)
local promoted = {}

for _, delivery_id in ipairs(due) do
    redis.call('ZREM', retry_zset, delivery_id)
    if not redis.call('LPOS', ready_list, delivery_id) then
        redis.call('LPUSH', ready_list, delivery_id)
        table.insert(promoted, delivery_id)
    end
end

return promoted
"""


def create_redis_client(redis_url: str | None = None) -> Redis:
    """Create an async Redis client."""
    from app.config import get_settings

    url = redis_url or get_settings().redis_url
    return Redis.from_url(url, decode_responses=True)


async def check_redis_health(redis_client: Redis) -> bool:
    """Return True if Redis responds to PING."""
    try:
        return bool(await redis_client.ping())
    except Exception:
        return False


async def enqueue_ready_delivery(redis_client: Redis, delivery_id: str) -> int:
    """Push a single delivery ID onto the ready queue."""
    return int(await redis_client.lpush(READY_QUEUE_KEY, delivery_id))


async def enqueue_ready_batch(
    redis_client: Redis,
    delivery_ids: Sequence[str],
    *,
    queue_name: str = READY_QUEUE_KEY,
) -> int:
    """Push multiple delivery IDs onto the ready queue in a single Redis call."""
    if not delivery_ids:
        return 0
    return int(await redis_client.lpush(queue_name, *delivery_ids))


async def pop_ready_delivery(redis_client: Redis, *, timeout: int = 2) -> str | None:
    """Blocking FIFO pop (BRPOP paired with LPUSH) from the ready queue."""
    result = await redis_client.brpop(READY_QUEUE_KEY, timeout=timeout)
    if result is None:
        return None
    _, delivery_id = result
    return str(delivery_id)


async def ready_queue_length(redis_client: Redis) -> int:
    """Return current number of queued items in the ready queue."""
    return int(await redis_client.llen(READY_QUEUE_KEY))


async def schedule_retry_delivery(
    redis_client: Redis,
    delivery_id: str,
    run_at_epoch: float,
    *,
    attempt_number: int | None = None,
    dedup_ttl_seconds: int = 86400,
) -> bool:
    """Schedule a retry in Redis sorted set once per (delivery_id, attempt_number)."""
    if attempt_number is None:
        await redis_client.zadd(RETRY_QUEUE_KEY, {delivery_id: run_at_epoch})
        return True

    dedup_key = f"{RETRY_DEDUP_PREFIX}:{delivery_id}:{attempt_number}"
    ttl = max(60, int(dedup_ttl_seconds))
    result = await redis_client.eval(
        _SCHEDULE_RETRY_LUA,
        2,
        dedup_key,
        RETRY_QUEUE_KEY,
        delivery_id,
        str(run_at_epoch),
        str(ttl),
    )
    return bool(int(result))


async def promote_due_retries(
    redis_client: Redis,
    *,
    now_epoch: float | None = None,
    batch_size: int = 50,
) -> list[str]:
    """Atomically move due deliveries from the retry ZSET into the ready queue."""
    now_ts = time.time() if now_epoch is None else float(now_epoch)
    promoted = await redis_client.eval(
        _PROMOTE_DUE_RETRIES_LUA,
        2,
        RETRY_QUEUE_KEY,
        READY_QUEUE_KEY,
        str(now_ts),
        str(batch_size),
    )
    return [str(item) for item in promoted]


async def scheduled_retry_count(redis_client: Redis) -> int:
    """Return number of deliveries currently waiting in the retry ZSET."""
    return int(await redis_client.zcard(RETRY_QUEUE_KEY))


async def push_to_dlq(redis_client: Redis, delivery_id: str) -> int:
    """Idempotently push a failed delivery ID onto the Redis dead-letter queue."""
    pipe = redis_client.pipeline()
    pipe.lrem(DLQ_KEY, 0, delivery_id)
    pipe.lpush(DLQ_KEY, delivery_id)
    results = await pipe.execute()
    return int(results[1])


async def remove_from_dlq(redis_client: Redis, delivery_id: str) -> int:
    """Remove a replayed delivery ID from the Redis dead-letter queue."""
    return int(await redis_client.lrem(DLQ_KEY, 0, delivery_id))


async def dlq_length(redis_client: Redis) -> int:
    """Return current number of delivery IDs in the Redis dead-letter queue."""
    return int(await redis_client.llen(DLQ_KEY))


async def list_dlq_ids(
    redis_client: Redis, *, start: int = 0, stop: int = -1
) -> list[str]:
    """Return delivery IDs currently stored in the Redis dead-letter queue."""
    return [str(item) for item in await redis_client.lrange(DLQ_KEY, start, stop)]
