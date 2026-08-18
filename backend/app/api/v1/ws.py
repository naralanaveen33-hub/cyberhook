"""WebSocket endpoint: authenticated subscribe / resume / heartbeat."""
from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect
from sqlalchemy import desc, select

from app.core.errors import Unauthenticated
from app.core.security import decode_token
from app.db.enums import UserRole
from app.db.session import SessionLocal
from app.events.types import CHANNELS
from app.ws.manager import Connection, manager

log = logging.getLogger(__name__)
router = APIRouter()

HEARTBEAT_SECONDS = 20
PONG_GRACE_SECONDS = 10
REPLAY_LIMIT = 50


@router.websocket("/ws")
async def websocket_endpoint(socket: WebSocket, token: str = Query(...)):
    try:
        payload = decode_token(token, "access")
        user_id = uuid.UUID(payload["sub"])
        role = UserRole(payload.get("role", "viewer"))
    except (Unauthenticated, ValueError, KeyError):
        await socket.close(code=4401, reason="Invalid or expired token")
        return

    conn = await manager.connect(socket, user_id, role)
    sender = asyncio.create_task(_sender(conn))
    heartbeat = asyncio.create_task(_heartbeat(conn))
    try:
        await _receiver(conn)
    except WebSocketDisconnect:
        pass
    except Exception:
        log.exception("ws receive loop failed")
    finally:
        manager.disconnect(conn)
        for task in (sender, heartbeat):
            task.cancel()


async def _receiver(conn: Connection) -> None:
    while True:
        message = await conn.socket.receive_json()
        action = message.get("action")

        if action == "subscribe":
            requested = [c for c in message.get("channels", []) if isinstance(c, str)]
            allowed = [c for c in requested if conn.may_subscribe(c)]
            refused = sorted(set(requested) - set(allowed))
            conn.channels |= set(allowed)
            await manager.send_direct(conn, {
                "event": "subscribed", "channels": sorted(conn.channels),
                "refused": refused,
            })
            if refused:
                await manager.send_direct(conn, {
                    "event": "error", "code": "FORBIDDEN_CHANNEL",
                    "data": {"channels": refused},
                })

        elif action == "unsubscribe":
            conn.channels -= set(message.get("channels", []))
            await manager.send_direct(conn, {
                "event": "subscribed", "channels": sorted(conn.channels)
            })

        elif action == "resume":
            await _replay(conn, message.get("channel", ""))

        elif action == "pong":
            continue

        else:
            await manager.send_direct(conn, {
                "event": "error", "code": "UNKNOWN_ACTION",
                "data": {"action": action},
            })


async def _sender(conn: Connection) -> None:
    while conn.alive:
        frame = await conn.queue.get()
        try:
            await conn.socket.send_json(frame)
        except Exception:
            conn.alive = False
            return


async def _heartbeat(conn: Connection) -> None:
    while conn.alive:
        await asyncio.sleep(HEARTBEAT_SECONDS)
        try:
            await conn.socket.send_json({"event": "ping",
                                         "ts": datetime.now(timezone.utc).isoformat()})
        except Exception:
            conn.alive = False
            return


async def _replay(conn: Connection, channel: str) -> None:
    """Replay from the database, which is the durable record — not from the bus."""
    if channel not in CHANNELS:
        await manager.send_direct(conn, {"event": "error", "code": "UNKNOWN_CHANNEL",
                                         "data": {"channel": channel}})
        return
    since = datetime.now(timezone.utc) - timedelta(hours=1)
    async with SessionLocal() as db:
        frames = await _recent(db, channel, since)
    for frame in frames:
        await manager.send_direct(conn, frame)
    await manager.send_direct(conn, {
        "event": "resumed", "channel": channel, "replayed": len(frames),
    })


async def _recent(db, channel: str, since: datetime) -> list[dict]:
    from app.db.models import Alert, Anomaly, Device, Incident, ThreatDetection, UrlScan

    def frame(event: str, data: dict, ts: datetime) -> dict:
        return {"channel": channel, "event": event, "seq": 0, "ts": ts.isoformat(),
                "replayed": True, "data": data}

    if channel == "alerts":
        rows = (await db.scalars(select(Alert).where(Alert.created_at >= since)
                                 .order_by(desc(Alert.created_at)).limit(REPLAY_LIMIT))).all()
        return [frame("ALERT_RAISED", {"alert_id": str(a.id), "severity": a.severity.value,
                                       "title": a.title, "message": a.message}, a.created_at)
                for a in reversed(rows)]
    if channel == "incidents":
        rows = (await db.scalars(select(Incident).where(Incident.created_at >= since)
                                 .order_by(desc(Incident.created_at)).limit(REPLAY_LIMIT))).all()
        return [frame("INCIDENT_CREATED", {"incident_id": str(i.id), "reference": i.reference,
                                           "title": i.title, "severity": i.severity.value,
                                           "event_count": i.event_count}, i.created_at)
                for i in reversed(rows)]
    if channel == "scans":
        rows = (await db.scalars(select(UrlScan).where(UrlScan.created_at >= since)
                                 .order_by(desc(UrlScan.created_at)).limit(REPLAY_LIMIT))).all()
        return [frame("URL_SCANNED", {"scan_id": str(s.id), "domain": s.domain,
                                      "score": s.risk_score, "band": s.risk_band.value},
                      s.created_at) for s in reversed(rows)]
    if channel == "threats":
        rows = (await db.scalars(select(ThreatDetection)
                                 .where(ThreatDetection.detected_at >= since)
                                 .order_by(desc(ThreatDetection.detected_at))
                                 .limit(REPLAY_LIMIT))).all()
        return [frame("THREAT_DETECTED", {"detection_id": str(d.id), "category": d.category.value,
                                          "severity": d.severity.value, "title": d.title},
                      d.detected_at) for d in reversed(rows)]
    if channel == "network":
        rows = (await db.scalars(select(Anomaly).where(Anomaly.detected_at >= since)
                                 .order_by(desc(Anomaly.detected_at)).limit(REPLAY_LIMIT))).all()
        return [frame("TRAFFIC_ANOMALY", {"anomaly_id": str(a.id),
                                          "device_id": str(a.device_id) if a.device_id else None,
                                          "kind": a.kind.value, "severity": a.severity.value,
                                          "description": a.description}, a.detected_at)
                for a in reversed(rows)]
    return []
