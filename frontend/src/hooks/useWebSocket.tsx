import {
  createContext, useCallback, useContext, useEffect, useMemo, useRef, useState,
} from "react";
import type { ReactNode } from "react";
import { tokens, wsUrl } from "@/api/client";
import type { WsFrame } from "@/types";

type Handler = (frame: WsFrame) => void;

interface WsValue {
  connected: boolean;
  subscribe(channels: string[]): void;
  on(event: string, handler: Handler): () => void;
  lastFrames: WsFrame[];
}

const WsCtx = createContext<WsValue | null>(null);
const RECONNECT_MAX_MS = 15_000;
const FRAME_BUFFER = 50;

export function WebSocketProvider({ children }: { children: ReactNode }) {
  const socket = useRef<WebSocket | null>(null);
  const handlers = useRef(new Map<string, Set<Handler>>());
  const channels = useRef(new Set<string>());
  const lastSeq = useRef(new Map<string, number>());
  const attempt = useRef(0);
  const closedByUs = useRef(false);
  const [connected, setConnected] = useState(false);
  const [lastFrames, setLastFrames] = useState<WsFrame[]>([]);

  const emit = useCallback((frame: WsFrame) => {
    for (const key of [frame.event, "*"]) {
      handlers.current.get(key)?.forEach((h) => h(frame));
    }
  }, []);

  const connect = useCallback(() => {
    if (!tokens.access) return;
    const ws = new WebSocket(wsUrl());
    socket.current = ws;

    ws.onopen = () => {
      attempt.current = 0;
      setConnected(true);
      if (channels.current.size) {
        ws.send(JSON.stringify({ action: "subscribe", channels: [...channels.current] }));
        // Ask for anything missed while disconnected; the server replays from
        // the database, which is the durable record.
        for (const ch of channels.current) {
          ws.send(JSON.stringify({ action: "resume", channel: ch, last_seq: lastSeq.current.get(ch) ?? 0 }));
        }
      }
    };

    ws.onmessage = (raw) => {
      let frame: WsFrame;
      try {
        frame = JSON.parse(raw.data);
      } catch {
        return;
      }
      if (frame.event === "ping") {
        ws.send(JSON.stringify({ action: "pong" }));
        return;
      }
      if (frame.channel && typeof frame.seq === "number" && frame.seq > 0) {
        lastSeq.current.set(frame.channel, frame.seq);
      }
      if (frame.data) {
        setLastFrames((prev) => [frame, ...prev].slice(0, FRAME_BUFFER));
      }
      emit(frame);
    };

    ws.onclose = () => {
      setConnected(false);
      socket.current = null;
      if (closedByUs.current) return;
      attempt.current += 1;
      const delay = Math.min(500 * 2 ** attempt.current, RECONNECT_MAX_MS);
      setTimeout(connect, delay);
    };

    ws.onerror = () => ws.close();
  }, [emit]);

  useEffect(() => {
    closedByUs.current = false;
    connect();
    return () => {
      closedByUs.current = true;
      socket.current?.close();
    };
  }, [connect]);

  const subscribe = useCallback((next: string[]) => {
    const fresh = next.filter((c) => !channels.current.has(c));
    next.forEach((c) => channels.current.add(c));
    if (fresh.length && socket.current?.readyState === WebSocket.OPEN) {
      socket.current.send(JSON.stringify({ action: "subscribe", channels: fresh }));
    }
  }, []);

  const on = useCallback((event: string, handler: Handler) => {
    if (!handlers.current.has(event)) handlers.current.set(event, new Set());
    handlers.current.get(event)!.add(handler);
    return () => {
      handlers.current.get(event)?.delete(handler);
    };
  }, []);

  const value = useMemo(
    () => ({ connected, subscribe, on, lastFrames }),
    [connected, subscribe, on, lastFrames],
  );
  return <WsCtx.Provider value={value}>{children}</WsCtx.Provider>;
}

export function useWs(): WsValue {
  const ctx = useContext(WsCtx);
  if (!ctx) throw new Error("useWs must be used inside WebSocketProvider");
  return ctx;
}

/** Subscribe to channels for the lifetime of a page. */
export function useChannels(...names: string[]) {
  const { subscribe, connected } = useWs();
  const key = names.join(",");
  useEffect(() => {
    subscribe(key.split(",").filter(Boolean));
  }, [key, subscribe, connected]);
}

/** Run a callback whenever one of the named events arrives. */
export function useWsEvent(events: string[], handler: Handler) {
  const { on } = useWs();
  const ref = useRef(handler);
  ref.current = handler;
  const key = events.join(",");
  useEffect(() => {
    const offs = key.split(",").filter(Boolean).map((e) => on(e, (f) => ref.current(f)));
    return () => offs.forEach((off) => off());
  }, [key, on]);
}
