import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "@/api/client";
import {
  Badge, Card, Empty, ErrorBox, Loading, ScoreBlock, SignalLedger, TimeAgo, Uncertain, bytes,
} from "@/components/ui";
import { useAuth } from "@/store/auth";
import { AnalysisView } from "./ScanResult";
import type { Analysis, Anomaly, Device, Signal } from "@/types";

export default function DeviceDetails() {
  const { deviceId } = useParams();
  const qc = useQueryClient();
  const { atLeast } = useAuth();
  const [analysis, setAnalysis] = useState<Analysis | null>(null);

  const device = useQuery({
    queryKey: ["device", deviceId],
    queryFn: () => api.get<Device>(`/devices/${deviceId}`),
    enabled: !!deviceId,
  });
  const traffic = useQuery({
    queryKey: ["device", deviceId, "traffic"],
    queryFn: () => api.get<any[]>(`/devices/${deviceId}/traffic?hours=48`),
    enabled: !!deviceId,
  });
  const anomalies = useQuery({
    queryKey: ["device", deviceId, "anomalies"],
    queryFn: () => api.get<Anomaly[]>(`/devices/${deviceId}/anomalies`),
    enabled: !!deviceId,
  });
  const signals = useQuery({
    queryKey: ["device", deviceId, "signals"],
    queryFn: () => api.get<Signal[]>(`/devices/${deviceId}/signals`),
    enabled: !!deviceId,
  });
  const incidents = useQuery({
    queryKey: ["device", deviceId, "incidents"],
    queryFn: () => api.get<any[]>(`/devices/${deviceId}/incidents`),
    enabled: !!deviceId,
  });
  const baseline = useQuery({
    queryKey: ["device", deviceId, "baseline"],
    queryFn: () => api.get<any>(`/traffic/baseline/${deviceId}`),
    enabled: !!deviceId,
  });

  const authorize = useMutation({
    mutationFn: () => api.post(`/devices/${deviceId}/authorize`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["device", deviceId] }),
  });
  const assess = useMutation({
    mutationFn: () => api.post<Analysis>(`/devices/${deviceId}/analysis`),
    onSuccess: setAnalysis,
  });

  if (device.isLoading) return <Loading />;
  if (device.error) return <ErrorBox error={device.error} />;
  const d = device.data!;

  const chart = (traffic.data ?? []).map((t) => ({
    at: new Date(t.bucket_start).toISOString().slice(11, 16),
    sent: t.bytes_sent,
    received: t.bytes_received,
  }));

  return (
    <>
      <h2>{d.hostname ?? `${d.vendor ?? "unknown"}-${d.mac_hash.slice(0, 6)}`}</h2>
      <p className="subtitle mono">{d.last_ip ?? "no address observed"}</p>

      <div className="grid cols-3">
        <Card title="Risk">
          <ScoreBlock score={d.risk_score} band={d.risk_band} confidence={d.risk_confidence} />
          {d.risk_band === "UNKNOWN" && (
            <Uncertain>
              Not enough baseline traffic to assess this device. Anomaly-derived signals are
              excluded until the baseline is established.
            </Uncertain>
          )}
        </Card>

        <Card title="Identity">
          <table>
            <tbody>
              <tr><td className="faint">Vendor</td><td>{d.vendor ?? "unknown"}</td></tr>
              <tr><td className="faint">Type</td><td>{d.device_type ?? "unknown"}</td></tr>
              <tr><td className="faint">OS</td><td>{d.os_guess ?? "unknown"}</td></tr>
              <tr><td className="faint">MAC</td><td className="mono">hashed ({d.mac_hash.slice(0, 12)}…)</td></tr>
              <tr><td className="faint">Authorized</td><td>{d.is_authorized ? "yes" : "no"}</td></tr>
            </tbody>
          </table>
          {atLeast("analyst") && !d.is_authorized && (
            <button style={{ marginTop: 10 }} onClick={() => authorize.mutate()}
                    disabled={authorize.isPending}>
              Mark as known device
            </button>
          )}
        </Card>

        <Card title="Presence">
          <table>
            <tbody>
              <tr><td className="faint">First seen</td><td><TimeAgo at={d.first_seen_at} /></td></tr>
              <tr><td className="faint">Last seen</td><td><TimeAgo at={d.last_seen_at} /></td></tr>
              <tr><td className="faint">Status</td><td>{d.status}</td></tr>
              <tr>
                <td className="faint">Baseline</td>
                <td>{baseline.data ? `${baseline.data.samples} samples` : "—"}</td>
              </tr>
            </tbody>
          </table>
          {baseline.data?.note && (
            <div className="note-box" style={{ marginTop: 8 }}>{baseline.data.note}</div>
          )}
        </Card>
      </div>

      <div style={{ marginTop: 16 }}>
        <Card title="Traffic (48h)">
          {!chart.length ? <Empty>No traffic buckets recorded.</Empty> : (
            <ResponsiveContainer width="100%" height={220}>
              <AreaChart data={chart}>
                <CartesianGrid stroke="#1f2a37" vertical={false} />
                <XAxis dataKey="at" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} tickFormatter={(v) => bytes(v)} width={70} />
                <Tooltip formatter={(v: any) => bytes(Number(v))}
                         contentStyle={{ background: "#121821", border: "1px solid #2c3a4b" }} />
                <Area type="monotone" dataKey="sent" stroke="#38bdf8" fill="#38bdf833" />
                <Area type="monotone" dataKey="received" stroke="#22c55e" fill="#22c55e22" />
              </AreaChart>
            </ResponsiveContainer>
          )}
        </Card>
      </div>

      <div className="grid cols-2" style={{ marginTop: 16 }}>
        <Card title={`Anomalies (${anomalies.data?.length ?? 0})`}>
          {!anomalies.data?.length ? <Empty>None recorded.</Empty> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>When</th><th>Kind</th><th>Detail</th><th>Confidence</th></tr></thead>
                <tbody>
                  {anomalies.data.map((a) => (
                    <tr key={a.id}>
                      <td className="faint"><TimeAgo at={a.detected_at} /></td>
                      <td><Badge value={a.severity} /> {a.kind}</td>
                      <td>
                        {a.description}
                        <div className="faint">baseline n={a.baseline_samples}</div>
                      </td>
                      <td className="mono">{a.confidence.toFixed(2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title="Incidents">
          {!incidents.data?.length ? <Empty>Not referenced by any incident.</Empty> : (
            <table>
              <tbody>
                {incidents.data.map((i) => (
                  <tr key={i.id}>
                    <td><Link to={`/incidents/${i.id}`}>{i.reference}</Link></td>
                    <td>{i.title}</td>
                    <td><Badge value={i.severity} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>

      <div style={{ marginTop: 16 }}>
        <Card title="Device risk ledger">
          <SignalLedger signals={signals.data ?? []} />
        </Card>
      </div>

      {atLeast("analyst") && (
        <div style={{ marginTop: 16 }}>
          <Card
            title="AI assessment"
            actions={
              <button onClick={() => assess.mutate()} disabled={assess.isPending}>
                {assess.isPending ? "Assessing…" : "Assess device"}
              </button>
            }
          >
            {analysis ? <AnalysisView analysis={analysis} /> : (
              <Empty>Run an assessment to have the agent interpret this device's evidence.</Empty>
            )}
          </Card>
        </div>
      )}
    </>
  );
}
