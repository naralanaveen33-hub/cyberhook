"""In-process async pub/sub.

Deliberately two methods wide so it can be swapped for Redis Streams or NATS
without touching a single producer. Durability is the database's job, not the
bus's: persistence subscribers write before fan-out, and the WebSocket layer
replays from Postgres on reconnect.
"""
from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from collections.abc import Awaitable, Callable

from app.events.types import Event, EventType

log = logging.getLogger(__name__)

Handler = Callable[[Event], Awaitable[None]]


class EventBus:
    def __init__(self) -> None:
        self._handlers: dict[EventType, list[Handler]] = defaultdict(list)
        self._wildcard: list[Handler] = []
        self._tasks: set[asyncio.Task] = set()

    def subscribe(self, event_type: EventType | None, handler: Handler) -> None:
        """`None` subscribes to every event (used by persistence and WS fan-out)."""
        (self._wildcard if event_type is None else self._handlers[event_type]).append(handler)

    async def publish(self, event: Event) -> None:
        handlers = [*self._handlers.get(event.type, []), *self._wildcard]
        if not handlers:
            return
        log.debug("event published", extra={"event_type": event.type.value, "handlers": len(handlers)})
        for handler in handlers:
            task = asyncio.create_task(self._run(handler, event))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def publish_sync(self, event: Event) -> None:
        """Await every handler. Used in tests and where ordering must be observable."""
        for handler in [*self._handlers.get(event.type, []), *self._wildcard]:
            await self._run(handler, event)

    @staticmethod
    async def _run(handler: Handler, event: Event) -> None:
        # A failing subscriber is isolated: it is logged and never fails the publisher.
        try:
            await handler(event)
        except Exception:
            log.exception(
                "event handler failed",
                extra={"event_type": event.type.value, "handler": getattr(handler, "__qualname__", "?")},
            )

    async def drain(self, timeout: float = 5.0) -> None:
        """Await in-flight handlers. Called on shutdown so nothing is lost mid-write."""
        if self._tasks:
            await asyncio.wait(set(self._tasks), timeout=timeout)

    def reset(self) -> None:
        self._handlers.clear()
        self._wildcard.clear()


bus = EventBus()
