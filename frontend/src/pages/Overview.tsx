import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import { Badge, Card, ErrorBox, Loading, TimeAgo } from "@/components/ui";
import { useWsEvent } from "@/hooks/useWebSocket";

/** The network dashboard. Deliberately answers only five questions:
 *  is my network protected, how many devices, is any suspicious, what is the
 *  network doing, and is there an alert I should know about.
 *
 *  Link protection is a separate experience and lives in the browser checkpoint,
 *  not here. */

interface Summary {
  devices: { total: number; active: number; new_24h: number; high_risk: number };
  alerts: { unacknowledged: number };
  monitor: { status: string; last_batch_at: string | null; authorized_cidrs: string[] };
}
interface Device {
  id: string;
  hostname: string | null;
  vendor: string | null;
  last_ip: string | null;
  os_guess: string | null;
  device_type: string | null;
  status: string;
  risk_band: string;
  risk_score: number;
  last_seen_at: string;
}
interface TrafficPoint { bytes_sent: number; bytes_received: number; connections: number }
interface Alert {
  id: string; title: string; message: string; severity: string;
  created_at: string; device_id: string | null;
}

function bytes(n: number): string {
  if (!n) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${units[i]}`;
}

function deviceIcon(d: Device): string {
  const t = `${d.device_type ?? ""} ${d.vendor ?? ""} ${d.hostname ?? ""}`.toLowerCase();
  if (/phone|android|ios|mobile/.test(t)) return "📱";
  if (/tv|roku|chromecast|media/.test(t)) return "📺";
  if (/router|gateway|ubiquiti|cisco/.test(t)) return "🌐";
  if (/pi|sensor|esp|iot/.test(t)) return "🔌";
  return "💻";
}

export default function Overview() {
  const qc = useQueryClient();

  const summary = useQuery({
    queryKey: ["dashboard", "summary"],
    queryFn: () => api.get<Summary>("/dashboard/summary"),
    refetchInterval: 30_000,
  });
  const devices = useQuery({
    queryKey: ["devices", "overview"],
    queryFn: () => api.get<Device[]>("/devices?limit=6"),
    refetchInterval: 30_000,
  });
  const traffic = useQuery({
    queryKey: ["traffic", "overview"],
    queryFn: () => api.get<{ series: TrafficPoint[] }>("/traffic/overview"),
    refetchInterval: 30_000,
  });
  const alerts = useQuery({
    queryKey: ["alerts", "overview"],
    queryFn: () => api.get<{ items: Alert[] } | Alert[]>("/alerts?limit=3"),
    refetchInterval: 30_000,
  });

  useWsEvent(
    ["DEVICE_DISCOVERED", "TRAFFIC_ANOMALY", "DEVICE_RISK_CHANGED", "ALERT_RAISED"],
    () => {
      qc.invalidateQueries({ queryKey: ["dashboard"] });
      qc.invalidateQueries({ queryKey: ["devices"] });
      qc.invalidateQueries({ queryKey: ["alerts"] });
    },
  );

  // Protection status is reported by the extension itself — `active` means the
  // content script is present, `armed` means Chrome actually holds the
  // interception rule. Without both we say UNKNOWN rather than claiming
  // protection that may not exist.
  const [ext, setExt] = useState<"active" | "degraded" | "unknown">("unknown");
  useEffect(() => {
    const read = () => {
      const r = document.documentElement;
      if (r.getAttribute("data-cybersentinel-active") !== "true") return setExt("unknown");
      setExt(r.getAttribute("data-cybersentinel-armed") === "true" ? "active" : "degraded");
    };
    read();
    const t = setInterval(read, 2000);
    return () => clearInterval(t);
  }, []);

  if (summary.isLoading) return <Loading />;
  if (summary.error) return <ErrorBox error={summary.error} />;
  const s = summary.data!;

  const deviceList = devices.data ?? [];
  const series = traffic.data?.series ?? [];
  const recent = series.slice(-12);
  const totals = series.reduce(
    (a, p) => ({
      sent: a.sent + p.bytes_sent,
      recv: a.recv + p.bytes_received,
      conns: a.conns + p.connections,
    }),
    { sent: 0, recv: 0, conns: 0 },
  );
  const peak = Math.max(1, ...recent.map((p) => Math.max(p.bytes_sent, p.bytes_received)));
  const alertList = Array.isArray(alerts.data) ? alerts.data : alerts.data?.items ?? [];

  const monitorLive = s.monitor.status === "healthy" || s.monitor.status === "ok";
  const worst = deviceList.reduce(
    (w, d) => (["CRITICAL", "HIGH"].includes(d.risk_band) ? d : w),
    null as Device | null,
  );
  const networkRisk = worst ? worst.risk_band : deviceList.length ? "LOW" : "UNKNOWN";

  return (
    <>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 18 }}>
        <div>
          <h2 style={{ margin: 0, border: "none" }}>Network Security</h2>
          <p className="faint" style={{ margin: "2px 0 0" }}>
            Passive monitoring of your authorized network.
          </p>
        </div>
        {ext === "active" && <span className="badge LOW">🟢 Link protection active</span>}
        {ext === "degraded" && <span className="badge MEDIUM">🟡 Link protection degraded</span>}
        {ext === "unknown" && <span className="badge UNKNOWN">⚪ Link protection status unknown</span>}
      </div>

      {/* 1. Is my network protected? 2. How many devices? 3. Anything suspicious? */}
      <div className="grid-4" style={{ marginBottom: 18 }}>
        <Card>
          <div className="faint">Monitor</div>
          <div style={{ fontSize: 20, fontWeight: 700 }}>
            {monitorLive ? "🟢 Active" : "🔴 No data"}
          </div>
          <div className="faint">
            {s.monitor.last_batch_at ? <>updated <TimeAgo at={s.monitor.last_batch_at} /></> : "never"}
          </div>
        </Card>
        <Card>
          <div className="faint">Authorized network</div>
          <div style={{ fontSize: 16, fontWeight: 700, fontFamily: "var(--mono)" }}>
            {s.monitor.authorized_cidrs?.length ? s.monitor.authorized_cidrs.join(", ") : "not configured"}
          </div>
        </Card>
        <Card>
          <div className="faint">Devices online</div>
          <div style={{ fontSize: 24, fontWeight: 700 }}>{s.devices.active}</div>
          <div className="faint">{s.devices.total} known</div>
        </Card>
        <Card>
          <div className="faint">Network risk</div>
          <div style={{ marginTop: 4 }}><Badge value={networkRisk} /></div>
          <div className="faint">
            {s.devices.high_risk > 0 ? `${s.devices.high_risk} device(s) need attention` : "no device flagged"}
          </div>
        </Card>
      </div>

      {/* 4. What is the network doing? */}
      <div style={{ marginBottom: 18 }}>
      <Card title="Network traffic">
        {recent.length === 0 ? (
          <p className="faint">No traffic observed yet.</p>
        ) : (
          <>
            <div className="row" style={{ gap: 28, marginBottom: 14 }}>
              <div>
                <div className="faint">Downloaded</div>
                <div style={{ fontSize: 20, fontWeight: 700 }}>{bytes(totals.recv)}</div>
              </div>
              <div>
                <div className="faint">Uploaded</div>
                <div style={{ fontSize: 20, fontWeight: 700 }}>{bytes(totals.sent)}</div>
              </div>
              <div>
                <div className="faint">Connections</div>
                <div style={{ fontSize: 20, fontWeight: 700 }}>{totals.conns.toLocaleString()}</div>
              </div>
            </div>
            <div style={{ display: "flex", alignItems: "flex-end", gap: 4, height: 70 }}>
              {recent.map((p, i) => (
                <div key={i} style={{ flex: 1, display: "flex", flexDirection: "column", justifyContent: "flex-end", gap: 2 }}>
                  <div title={`down ${bytes(p.bytes_received)}`}
                       style={{ height: `${(p.bytes_received / peak) * 46}px`, background: "#38bdf8", borderRadius: 2 }} />
                  <div title={`up ${bytes(p.bytes_sent)}`}
                       style={{ height: `${(p.bytes_sent / peak) * 18}px`, background: "#22c55e", borderRadius: 2 }} />
                </div>
              ))}
            </div>
            <div className="faint" style={{ marginTop: 6 }}>
              <span style={{ color: "#38bdf8" }}>■</span> download{" "}
              <span style={{ color: "#22c55e", marginLeft: 8 }}>■</span> upload
            </div>
          </>
        )}
      </Card>
      </div>

      <div className="grid-2">
        <Card title="Connected devices"
              actions={<Link to="/devices" className="btn">View all</Link>}>
          {deviceList.length === 0 ? (
            <p className="faint">No devices observed yet.</p>
          ) : (
            <table className="table">
              <thead>
                <tr><th>Device</th><th>IP</th><th>OS</th><th>Status</th><th>Risk</th></tr>
              </thead>
              <tbody>
                {deviceList.map((d) => (
                  <tr key={d.id}>
                    <td>
                      <Link to={`/devices/${d.id}`}>
                        {deviceIcon(d)} {d.hostname ?? d.vendor ?? "Unrecognised device"}
                      </Link>
                    </td>
                    <td style={{ fontFamily: "var(--mono)", fontSize: 12 }}>{d.last_ip ?? "—"}</td>
                    {/* Never guessed: the monitor reports what it observed, or nothing. */}
                    <td className="faint">{d.os_guess ?? d.device_type ?? "Unknown"}</td>
                    <td>{d.status === "ACTIVE" ? "🟢 Online" : "⚪ Offline"}</td>
                    <td><Badge value={d.risk_band} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        {/* 5. Is there an alert I should know about? */}
        <Card title="Recent alerts"
              actions={<Link to="/alerts" className="btn">View all</Link>}>
          {alertList.length === 0 ? (
            <p className="faint">No alerts. Nothing needs your attention.</p>
          ) : (
            alertList.slice(0, 3).map((a) => (
              <div key={a.id} className="warn-box" style={{ marginBottom: 8 }}>
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <strong>{a.title}</strong>
                  <Badge value={a.severity} />
                </div>
                <div className="faint" style={{ marginTop: 2 }}>{a.message}</div>
                <div className="faint" style={{ marginTop: 4 }}>
                  <TimeAgo at={a.created_at} />
                  {a.device_id && <> · <Link to={`/devices/${a.device_id}`}>View device</Link></>}
                </div>
              </div>
            ))
          )}
        </Card>
      </div>
    </>
  );
}
