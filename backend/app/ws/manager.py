"""WebSocket connection manager.

Durability is the database's job: every event that matters is written before
fan-out, so a dropped frame is recoverable through the resume cursor. This layer
therefore stays simple — bounded per-connection queues, and an explicit
`resync_required` instead of unbounded buffering.
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from fastapi import WebSocket

from app.db.enums import UserRole
from app.events.types import CHANNELS

log = logging.getLogger(__name__)

QUEUE_SIZE = 100
#: Channels an ordinary viewer may not subscribe to.
ANALYST_CHANNELS = {"agent"}


@dataclass(eq=False)  # identity semantics: connections live in a set
class Connection:
    socket: WebSocket
    user_id: uuid.UUID
    role: UserRole
    channels: set[str] = field(default_factory=set)
    queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=QUEUE_SIZE))
    alive: bool = True

    def may_subscribe(self, channel: str) -> bool:
        if channel not in CHANNELS:
            return False
        if channel in ANALYST_CHANNELS:
            return UserRole(self.role).rank >= UserRole.ANALYST.rank
        return True


class ConnectionManager:
    def __init__(self) -> None:
        self._connections: set[Connection] = set()
        self._seq: dict[str, int] = {c: 0 for c in CHANNELS}

    async def connect(self, socket: WebSocket, user_id: uuid.UUID, role: UserRole) -> Connection:
        await socket.accept()
        conn = Connection(socket=socket, user_id=user_id, role=role)
        self._connections.add(conn)
        log.info("ws connected", extra={"user_id": str(user_id), "total": len(self._connections)})
        return conn

    def disconnect(self, conn: Connection) -> None:
        conn.alive = False
        self._connections.discard(conn)
        log.info("ws disconnected", extra={"total": len(self._connections)})

    def next_seq(self, channel: str) -> int:
        self._seq[channel] = self._seq.get(channel, 0) + 1
        return self._seq[channel]

    async def broadcast(self, channel: str, event: str, data: dict,
                        correlation_id: uuid.UUID | None = None) -> None:
        if channel not in CHANNELS:
            return
        frame = {
            "channel": channel,
            "event": event,
            "seq": self.next_seq(channel),
            "ts": datetime.now(timezone.utc).isoformat(),
            "correlation_id": str(correlation_id) if correlation_id else None,
            "data": data,
        }
        for conn in list(self._connections):
            if channel not in conn.channels or not conn.alive:
                continue
            try:
                conn.queue.put_nowait(frame)
            except asyncio.QueueFull:
                # Never buffer without limit: tell the client to refetch instead.
                _drain(conn.queue)
                try:
                    conn.queue.put_nowait({
                        "channel": channel, "event": "resync_required",
                        "seq": frame["seq"], "ts": frame["ts"],
                        "data": {"reason": "client too slow; refetch via REST"},
                    })
                except asyncio.QueueFull:
                    pass

    async def send_direct(self, conn: Connection, payload: dict) -> None:
        try:
            await conn.socket.send_json(payload)
        except Exception:
            conn.alive = False

    @property
    def stats(self) -> dict:
        return {
            "connections": len(self._connections),
            "by_channel": {
                c: sum(1 for x in self._connections if c in x.channels) for c in CHANNELS
            },
            "sequences": dict(self._seq),
        }


def _drain(queue: asyncio.Queue) -> None:
    while not queue.empty():
        try:
            queue.get_nowait()
        except asyncio.QueueEmpty:
            break


manager = ConnectionManager()
