import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { api } from "@/api/client";
import { Badge, Card, Empty, ErrorBox, Loading, Stat, TimeAgo } from "@/components/ui";
import { useWsEvent } from "@/hooks/useWebSocket";

const BAND_COLOUR: Record<string, string> = {
  LOW: "#22c55e", MEDIUM: "#eab308", HIGH: "#f97316", CRITICAL: "#ef4444", UNKNOWN: "#8b95a5",
};

interface Summary {
  scans: { total: number; by_band: Record<string, number> };
  devices: { total: number; active: number; new_24h: number; high_risk: number };
  incidents: { open: number; investigating: number; critical: number; resolved: number };
  alerts: { unacknowledged: number };
  monitor: { status: string; last_batch_at: string | null; authorized_cidrs: string[] };
}

export default function Overview() {
  const qc = useQueryClient();
  const summary = useQuery({
    queryKey: ["dashboard", "summary"],
    queryFn: () => api.get<Summary>("/dashboard/summary"),
    refetchInterval: 30_000,
  });
  const activity = useQuery({
    queryKey: ["dashboard", "activity"],
    queryFn: () => api.get<any[]>("/dashboard/activity?limit=12"),
    refetchInterval: 30_000,
  });
  const trend = useQuery({
    queryKey: ["dashboard", "trend"],
    queryFn: () => api.get<{ date: string; bands: Record<string, number> }[]>("/dashboard/risk-trend?days=7"),
  });

  // Live events invalidate rather than patch: one refetch is simpler than
  // reconciling five aggregates by hand, and the payloads are small.
  useWsEvent(["URL_SCANNED", "INCIDENT_CREATED", "TRAFFIC_ANOMALY", "ALERT_RAISED"], () => {
    qc.invalidateQueries({ queryKey: ["dashboard"] });
  });

  if (summary.isLoading) return <Loading />;
  if (summary.error) return <ErrorBox error={summary.error} />;
  const s = summary.data!;

  const chartData = (trend.data ?? []).map((d) => ({
    date: d.date.slice(5),
    ...d.bands,
  }));

  return (
    <>
      <h2>Overview</h2>
      <p className="subtitle">Live state of link scanning and the authorized monitored network.</p>

      <div className="grid cols-4" style={{ marginBottom: 16 }}>
        <Stat label="Scans (24h)" value={s.scans.total}
              hint={`${s.scans.by_band.CRITICAL ?? 0} critical · ${s.scans.by_band.HIGH ?? 0} high`} />
        <Stat label="Devices" value={s.devices.total}
              hint={`${s.devices.active} active · ${s.devices.new_24h} new`} />
        <Stat label="Open incidents" value={s.incidents.open + s.incidents.investigating}
              hint={`${s.incidents.critical} critical`} />
        <Stat label="Unacknowledged alerts" value={s.alerts.unacknowledged} />
      </div>

      <div className="grid cols-2">
        <Card title="Risk distribution (7 days)">
          {chartData.length === 0 ? (
            <Empty>No scans in this window.</Empty>
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={chartData}>
                <CartesianGrid stroke="#1f2a37" vertical={false} />
                <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ background: "#121821", border: "1px solid #2c3a4b" }} />
                {["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"].map((band) => (
                  <Bar key={band} dataKey={band} stackId="a" fill={BAND_COLOUR[band]} />
                ))}
              </BarChart>
            </ResponsiveContainer>
          )}
        </Card>

        <Card title="Monitor status">
          <div className="row">
            <Badge value={s.monitor.status === "healthy" ? "LOW" : "MEDIUM"} />
            <span>{s.monitor.status}</span>
          </div>
          <div className="faint" style={{ marginTop: 8 }}>
            Last batch:{" "}
            {s.monitor.last_batch_at ? <TimeAgo at={s.monitor.last_batch_at} /> : "never"}
          </div>
          <div className="field" style={{ marginTop: 12 }}>
            <label>Authorized networks</label>
            {s.monitor.authorized_cidrs.length ? (
              <div className="pill-row">
                {s.monitor.authorized_cidrs.map((c) => <span key={c} className="tag mono">{c}</span>)}
              </div>
            ) : (
              <div className="faint">None configured — monitoring is inactive.</div>
            )}
          </div>
          <div className="note-box">
            CyberSentinel observes only the networks listed above, passively, and captures no
            packet payloads.
          </div>
        </Card>
      </div>

      <div style={{ marginTop: 16 }}>
        <Card title="Recent activity">
          {!activity.data?.length ? (
            <Empty />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>When</th><th>Type</th><th>Detail</th><th>Level</th></tr>
                </thead>
                <tbody>
                  {activity.data.map((item) => (
                    <tr key={`${item.type}-${item.id}`}>
                      <td className="faint"><TimeAgo at={item.at} /></td>
                      <td className="mono faint">{item.type}</td>
                      <td>
                        {item.type === "incident" ? (
                          <Link to={`/incidents/${item.id}`}>{item.title}</Link>
                        ) : item.type === "url_scan" ? (
                          <Link to={`/scans/${item.id}`}>{item.title}</Link>
                        ) : (
                          item.title
                        )}
                      </td>
                      <td><Badge value={item.band ?? item.severity ?? "INFO"} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
