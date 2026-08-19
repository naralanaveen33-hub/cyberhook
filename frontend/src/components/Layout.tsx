import { NavLink, Outlet } from "react-router-dom";
import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/api/client";
import { useAuth } from "@/store/auth";
import { useChannels, useWs, useWsEvent } from "@/hooks/useWebSocket";
import type { Severity } from "@/types";

//: Five items, deliberately. The remaining pages (scanner, incidents, timeline,
//: reports, analytics, investigation, tool config) are still routed and still
//: work — they are simply not part of the primary demonstration surface. Link
//: protection is a separate experience that lives in the browser checkpoint,
//: not in this dashboard.
const NAV = [
  {
    group: "NETWORK SECURITY",
    items: [
      ["/", "Overview"],
      ["/devices", "Devices"],
      ["/traffic", "Traffic"],
      ["/alerts", "Alerts"],
      ["/settings", "Settings"],
    ],
  },
] as const;

interface Toast { id: number; severity: Severity; title: string; message: string }

export default function Layout() {
  const { user, signOut } = useAuth();
  const { connected } = useWs();
  const [toasts, setToasts] = useState<Toast[]>([]);
  useChannels("alerts", "incidents", "system", "network", "scans", "threats", "agent");

  const { data: unack } = useQuery({
    queryKey: ["alerts", "count"],
    queryFn: () => api.get<{ total: number }>("/alerts/unacknowledged/count"),
    refetchInterval: 30_000,
  });

  useWsEvent(["ALERT_RAISED"], (frame) => {
    const d = frame.data ?? {};
    setToasts((prev) => [
      { id: Date.now() + Math.random(), severity: (d.severity as Severity) ?? "MEDIUM",
        title: d.title ?? "Alert", message: d.message ?? "" },
      ...prev,
    ].slice(0, 4));
  });

  useEffect(() => {
    if (!toasts.length) return;
    const t = setTimeout(() => setToasts((prev) => prev.slice(0, -1)), 6000);
    return () => clearTimeout(t);
  }, [toasts]);

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <h1>CyberSentinel</h1>
          <small>Defensive security command centre</small>
        </div>
        <nav className="nav">
          {NAV.map((section) => (
            <div key={section.group}>
              <div className="nav-group">{section.group}</div>
              {section.items.map(([to, label]) => (
                <NavLink key={to} to={to} end={to === "/"}>
                  <span>{label}</span>
                  {to === "/alerts" && (unack?.total ?? 0) > 0 && (
                    <span className="badge HIGH">{unack!.total}</span>
                  )}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
      </aside>

      <div className="main">
        <header className="topbar">
          <div className="row">
            <span className={`ws-dot ${connected ? "on" : "off"}`} />
            <span className="faint">{connected ? "live" : "reconnecting…"}</span>
          </div>
          <div className="row">
            <span className="faint">
              {user?.username} · <span className="tag">{user?.role}</span>
            </span>
            <button className="ghost" onClick={() => void signOut()}>Sign out</button>
          </div>
        </header>
        <main className="page">
          <Outlet />
        </main>
      </div>

      <div className="toast-stack">
        {toasts.map((t) => (
          <div key={t.id} className={`toast ${t.severity}`}>
            <strong>{t.title}</strong>
            <div className="faint">{t.message}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
