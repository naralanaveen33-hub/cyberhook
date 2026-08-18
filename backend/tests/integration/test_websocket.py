"""WebSocket channel auth, subscription and fan-out."""
import asyncio
import uuid

import pytest

from app.db.enums import UserRole
from app.events.types import CHANNELS
from app.ws.manager import Connection, ConnectionManager

pytestmark = pytest.mark.asyncio


class FakeSocket:
    def __init__(self):
        self.sent: list[dict] = []

    async def send_json(self, payload):
        self.sent.append(payload)


def make_connection(role=UserRole.VIEWER, channels=("alerts",)):
    conn = Connection(socket=FakeSocket(), user_id=uuid.uuid4(), role=role)
    conn.channels = set(channels)
    return conn


class TestChannelAuthorisation:
    def test_viewer_may_subscribe_to_general_channels(self):
        conn = make_connection(UserRole.VIEWER)
        for channel in ("alerts", "network", "incidents", "scans", "threats", "system"):
            assert conn.may_subscribe(channel), channel

    def test_viewer_may_not_subscribe_to_the_agent_channel(self):
        assert make_connection(UserRole.VIEWER).may_subscribe("agent") is False

    def test_analyst_may_subscribe_to_the_agent_channel(self):
        assert make_connection(UserRole.ANALYST).may_subscribe("agent") is True

    def test_unknown_channel_is_refused(self):
        assert make_connection(UserRole.ADMIN).may_subscribe("../../etc/passwd") is False
        assert make_connection(UserRole.ADMIN).may_subscribe("nonexistent") is False


class TestFanOut:
    async def test_frame_reaches_only_subscribers(self):
        manager = ConnectionManager()
        subscribed = make_connection(channels=("alerts",))
        other = make_connection(channels=("network",))
        manager._connections = {subscribed, other}  # noqa: SLF001

        await manager.broadcast("alerts", "ALERT_RAISED", {"title": "x"})
        assert subscribed.queue.qsize() == 1
        assert other.queue.qsize() == 0

    async def test_frame_shape_is_stable(self):
        manager = ConnectionManager()
        conn = make_connection(channels=("incidents",))
        manager._connections = {conn}  # noqa: SLF001
        correlation = uuid.uuid4()

        await manager.broadcast("incidents", "INCIDENT_CREATED", {"reference": "INC-1"},
                                correlation_id=correlation)
        frame = conn.queue.get_nowait()
        assert set(frame) == {"channel", "event", "seq", "ts", "correlation_id", "data"}
        assert frame["channel"] == "incidents"
        assert frame["event"] == "INCIDENT_CREATED"
        assert frame["correlation_id"] == str(correlation)

    async def test_sequence_numbers_increment_per_channel(self):
        manager = ConnectionManager()
        conn = make_connection(channels=("alerts", "network"))
        manager._connections = {conn}  # noqa: SLF001

        await manager.broadcast("alerts", "A", {})
        await manager.broadcast("network", "B", {})
        await manager.broadcast("alerts", "C", {})
        frames = [conn.queue.get_nowait() for _ in range(3)]
        assert [f["seq"] for f in frames] == [1, 1, 2]

    async def test_unknown_channel_is_dropped(self):
        manager = ConnectionManager()
        conn = make_connection(channels=("alerts",))
        manager._connections = {conn}  # noqa: SLF001
        await manager.broadcast("not-a-channel", "X", {})
        assert conn.queue.qsize() == 0

    async def test_slow_client_gets_a_resync_instead_of_unbounded_buffering(self):
        manager = ConnectionManager()
        conn = make_connection(channels=("network",))
        manager._connections = {conn}  # noqa: SLF001

        for i in range(conn.queue.maxsize + 5):
            await manager.broadcast("network", "TRAFFIC_ANOMALY", {"n": i})

        frames = []
        while not conn.queue.empty():
            frames.append(conn.queue.get_nowait())

        # The contract: the queue is bounded, the client is told to refetch, and
        # delivery resumes live afterwards rather than stalling.
        assert len(frames) <= conn.queue.maxsize
        assert any(f["event"] == "resync_required" for f in frames)
        marker = next(i for i, f in enumerate(frames) if f["event"] == "resync_required")
        assert frames[marker]["data"]["reason"]
        assert all(f["channel"] == "network" for f in frames)


class TestEventChannelMap:
    def test_every_mapped_channel_is_a_real_channel(self):
        from app.events.types import EVENT_CHANNEL

        for event, channel in EVENT_CHANNEL.items():
            assert channel in CHANNELS, f"{event} maps to unknown channel {channel}"

    def test_audit_events_never_reach_a_browser(self):
        from app.events.types import EVENT_CHANNEL, EventType

        assert EventType.AUDIT_LOGGED not in EVENT_CHANNEL
