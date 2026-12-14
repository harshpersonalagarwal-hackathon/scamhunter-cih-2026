import asyncio
import contextlib
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from uuid import UUID

from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from scamhunter.models import CheckRecord


class EventNotifier:
    """In-process wakeup signal for SSE streams when Redis pub/sub is unavailable."""

    def __init__(self) -> None:
        self._waiters: dict[str, set[asyncio.Event]] = {}

    def subscribe(self, check_id: str) -> asyncio.Event:
        event = asyncio.Event()
        self._waiters.setdefault(check_id, set()).add(event)
        return event

    def unsubscribe(self, check_id: str, event: asyncio.Event) -> None:
        waiters = self._waiters.get(check_id)
        if not waiters:
            return
        waiters.discard(event)
        if not waiters:
            self._waiters.pop(check_id, None)

    def notify(self, check_id: str) -> None:
        for event in list(self._waiters.get(check_id, ())):
            event.set()


def channel_name(check_id: UUID | str) -> str:
    return f"check_events:{check_id}"


async def append_check_event(
    session: AsyncSession,
    check: CheckRecord,
    step: str,
    status: str,
    summary: str,
    notifier: EventNotifier | None = None,
    redis_client: Redis | None = None,
) -> dict[str, object]:
    events = list(check.events or [])
    seq = len(events) + 1
    payload: dict[str, object] = {
        "seq": seq,
        "step": step,
        "status": status,
        "summary": summary,
        "timestamp": datetime.now(UTC).isoformat(),
    }
    events.append(payload)
    check.events = events
    await session.commit()

    if redis_client is not None:
        with contextlib.suppress(RedisError, OSError):
            await redis_client.publish(channel_name(check.id), json.dumps(payload))

    if notifier is not None:
        notifier.notify(str(check.id))
    return payload


async def stream_check_events(
    check_id: UUID,
    session_factory: async_sessionmaker[AsyncSession],
    notifier: EventNotifier,
    redis_client: Redis | None = None,
    after_seq: int = 0,
    poll_interval: float = 0.25,
) -> AsyncIterator[dict[str, str]]:
    last_seq = after_seq
    pubsub = None
    if redis_client is not None:
        try:
            pubsub = redis_client.pubsub()
            await pubsub.subscribe(channel_name(check_id))
        except (RedisError, OSError):
            pubsub = None

    waiter = notifier.subscribe(str(check_id))
    try:
        while True:
            async with session_factory() as session:
                result = await session.execute(
                    select(CheckRecord).where(CheckRecord.id == check_id)
                )
                check = result.scalar_one_or_none()

            if check is None:
                return

            for evt in check.events or []:
                seq = int(str(evt.get("seq", 0)))
                if seq > last_seq:
                    last_seq = seq
                    event_name = "done" if evt.get("step") == "done" else "step"
                    yield {
                        "id": str(seq),
                        "event": event_name,
                        "data": json.dumps(evt),
                    }
                    if event_name == "done":
                        return

            if check.status in ("done", "failed"):
                return

            waiter.clear()
            if pubsub is not None:
                try:
                    msg = await pubsub.get_message(
                        ignore_subscribe_messages=True,
                        timeout=poll_interval,
                    )
                    if msg is not None:
                        continue
                except (RedisError, OSError):
                    pubsub = None
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(waiter.wait(), timeout=poll_interval)
    finally:
        notifier.unsubscribe(str(check_id), waiter)
        if pubsub is not None:
            with contextlib.suppress(RedisError, OSError):
                await pubsub.unsubscribe(channel_name(check_id))
                await pubsub.aclose()
