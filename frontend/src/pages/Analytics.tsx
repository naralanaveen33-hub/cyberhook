import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { api } from "@/api/client";
import { Card, Empty, Loading, Stat } from "@/components/ui";
import { useAuth } from "@/store/auth";

export default function Analytics() {
  const { atLeast } = useAuth();
  const [days, setDays] = useState(30);

  const scans = useQuery({ queryKey: ["an", "scans", days], queryFn: () => api.get<any>(`/analytics/scans?days=${days}`) });
  const threats = useQuery({ queryKey: ["an", "threats", days], queryFn: () => api.get<any>(`/analytics/threats?days=${days}`) });
  const incidents = useQuery({ queryKey: ["an", "incidents", days], queryFn: () => api.get<any>(`/analytics/incidents?days=${days}`) });
  const devices = useQuery({ queryKey: ["an", "devices", days], queryFn: () => api.get<any>(`/analytics/devices?days=${days}`) });
  const signals = useQuery({ queryKey: ["an", "signals", days], queryFn: () => api.get<any>(`/analytics/signals/top?days=${days}`) });

  return (
    <>
      <h2>Analytics</h2>
      <p className="subtitle">Trends across scanning, detection and response.</p>

      <Card>
        <div className="row">
          <label style={{ margin: 0 }}>Window</label>
          <select value={days} onChange={(e) => setDays(Number(e.target.value))} style={{ maxWidth: 160 }}>
            {[7, 30, 90, 365].map((d) => <option key={d} value={d}>{d} days</option>)}
          </select>
          {atLeast("analyst") && (
            <div className="row">
              {["scans", "incidents", "anomalies"].map((ds) => (
                <button key={ds} className="ghost"
                        onClick={() => api.download(`/analytics/export?dataset=${ds}&days=${days}`, `${ds}-${days}d.csv`)}>
                  export {ds}.csv
                </button>
              ))}
            </div>
          )}
        </div>
      </Card>

      <div className="grid cols-4" style={{ marginTop: 16 }}>
        <Stat label="Average risk score"
              value={scans.data?.average_score ?? "—"} hint="across all scans" />
        <Stat label="Mean time to resolve"
              value={incidents.data?.mttr_minutes ? `${incidents.data.mttr_minutes}m` : "—"} />
        <Stat label="False-positive rate"
              value={incidents.data?.false_positive_rate !== null && incidents.data?.false_positive_rate !== undefined
                ? `${(incidents.data.false_positive_rate * 100).toFixed(0)}%` : "—"}
              hint="of closed incidents" />
        <Stat label="Threat categories" value={threats.data?.by_category?.length ?? 0} />
      </div>

      <div className="grid cols-2" style={{ marginTop: 16 }}>
        <Card title="Scan volume by band">
          {scans.isLoading ? <Loading /> : !scans.data?.series?.length ? <Empty /> : (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={scans.data.series}>
                <CartesianGrid stroke="#1f2a37" vertical={false} />
                <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ background: "#121821", border: "1px solid #2c3a4b" }} />
                <Bar dataKey="LOW" stackId="a" fill="#22c55e" />
                <Bar dataKey="MEDIUM" stackId="a" fill="#eab308" />
                <Bar dataKey="HIGH" stackId="a" fill="#f97316" />
                <Bar dataKey="CRITICAL" stackId="a" fill="#ef4444" />
                <Bar dataKey="UNKNOWN" stackId="a" fill="#8b95a5" />
              </BarChart>
            </ResponsiveContainer>
          )}
        </Card>

        <Card title="Incidents created vs resolved">
          {!incidents.data?.created?.length ? <Empty /> : (
            <ResponsiveContainer width="100%" height={220}>
              <LineChart data={incidents.data.created.map((c: any, i: number) => ({
                date: c.date.slice(5), created: c.count,
                resolved: incidents.data.resolved[i]?.count ?? 0,
              }))}>
                <CartesianGrid stroke="#1f2a37" vertical={false} />
                <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ background: "#121821", border: "1px solid #2c3a4b" }} />
                <Line type="monotone" dataKey="created" stroke="#f97316" dot={false} />
                <Line type="monotone" dataKey="resolved" stroke="#22c55e" dot={false} />
              </LineChart>
            </ResponsiveContainer>
          )}
        </Card>
      </div>

      <div className="grid cols-2" style={{ marginTop: 16 }}>
        <Card title="Threat categories">
          {!threats.data?.by_category?.length ? <Empty /> : (
            <table>
              <thead><tr><th>Category</th><th>Count</th></tr></thead>
              <tbody>
                {threats.data.by_category.map((c: any) => (
                  <tr key={c.category}><td>{c.category}</td><td className="mono">{c.count}</td></tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        <Card title="Device risk distribution">
          {!devices.data?.risk_distribution?.length ? <Empty /> : (
            <table>
              <thead><tr><th>Band</th><th>Devices</th></tr></thead>
              <tbody>
                {devices.data.risk_distribution.map((r: any) => (
                  <tr key={r.band}><td>{r.band}</td><td className="mono">{r.count}</td></tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>

      <div style={{ marginTop: 16 }}>
        <Card title="Signal fire rates">
          {!signals.data?.signals?.length ? <Empty /> : (
            <>
              <div className="faint" style={{ marginBottom: 8 }}>{signals.data.note}</div>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Signal</th><th>Fired</th><th>Evaluated</th><th>Fire rate</th></tr></thead>
                  <tbody>
                    {signals.data.signals.map((s: any) => (
                      <tr key={s.code}>
                        <td className="mono">{s.code}</td>
                        <td className="mono">{s.fired}</td>
                        <td className="mono faint">{s.evaluated}</td>
                        <td>
                          <div className="bar" style={{ width: 120 }}>
                            <div style={{ width: `${s.fire_rate * 100}%` }} />
                          </div>
                          <span className="faint mono">{s.fire_rate.toFixed(2)}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </Card>
      </div>
    </>
  );
}
