import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { api } from "@/api/client";
import { Badge, Card, Empty, Loading, TimeAgo } from "@/components/ui";
import { useAuth } from "@/store/auth";
import { useWsEvent } from "@/hooks/useWebSocket";
import type { Detection } from "@/types";

const COLOURS = ["#ef4444", "#f97316", "#eab308", "#38bdf8", "#22c55e", "#8b95a5"];

export default function Threats() {
  const qc = useQueryClient();
  const { atLeast } = useAuth();
  const [severity, setSeverity] = useState("");
  const [suppressing, setSuppressing] = useState<string | null>(null);
  const [reason, setReason] = useState("");

  const threats = useQuery({
    queryKey: ["threats", severity],
    queryFn: () => api.get<Detection[]>(`/threats?${severity ? `severity=${severity}&` : ""}limit=100`),
    refetchInterval: 30_000,
  });
  const summary = useQuery({
    queryKey: ["threats", "summary"],
    queryFn: () => api.get<any>("/threats/summary?days=7"),
  });

  const suppress = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      api.post(`/threats/${id}/suppress`, { reason }),
    onSuccess: () => {
      setSuppressing(null);
      setReason("");
      qc.invalidateQueries({ queryKey: ["threats"] });
    },
  });

  useWsEvent(["THREAT_DETECTED"], () => qc.invalidateQueries({ queryKey: ["threats"] }));

  const pie = Object.entries(summary.data?.by_category ?? {}).map(([name, value]) => ({
    name, value: value as number,
  }));

  return (
    <>
      <h2>Threats</h2>
      <p className="subtitle">
        Detections produced by deterministic rules over the scoring ledger. Classifications are
        stated as possible or suspected, never as confirmed.
      </p>

      <div className="grid cols-2">
        <Card title="Categories (7 days)">
          {!pie.length ? <Empty /> : (
            <ResponsiveContainer width="100%" height={200}>
              <PieChart>
                <Pie data={pie} dataKey="value" nameKey="name" outerRadius={78} label>
                  {pie.map((_, i) => <Cell key={i} fill={COLOURS[i % COLOURS.length]} />)}
                </Pie>
                <Tooltip contentStyle={{ background: "#121821", border: "1px solid #2c3a4b" }} />
              </PieChart>
            </ResponsiveContainer>
          )}
        </Card>
        <Card title="Severity mix (7 days)">
          {!summary.data ? <Loading /> : (
            <table>
              <tbody>
                {Object.entries(summary.data.by_severity).map(([sev, count]) => (
                  <tr key={sev}>
                    <td><Badge value={sev} /></td>
                    <td className="mono">{count as number}</td>
                  </tr>
                ))}
                <tr>
                  <td className="faint">suppressed</td>
                  <td className="mono faint">{summary.data.suppressed}</td>
                </tr>
              </tbody>
            </table>
          )}
        </Card>
      </div>

      <div style={{ marginTop: 16 }}>
        <Card
          title="Detections"
          actions={
            <select value={severity} onChange={(e) => setSeverity(e.target.value)}
                    style={{ maxWidth: 160 }}>
              <option value="">All severities</option>
              {["LOW", "MEDIUM", "HIGH", "CRITICAL"].map((s) => <option key={s}>{s}</option>)}
            </select>
          }
        >
          {threats.isLoading ? <Loading /> : !threats.data?.length ? <Empty /> : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>When</th><th>Category</th><th>Finding</th><th>Confidence</th>
                    <th>Detector</th>{atLeast("analyst") && <th></th>}
                  </tr>
                </thead>
                <tbody>
                  {threats.data.map((t) => (
                    <tr key={t.id}>
                      <td className="faint"><TimeAgo at={t.detected_at} /></td>
                      <td><Badge value={t.severity} /> {t.category}</td>
                      <td>
                        {t.scan_id ? <Link to={`/scans/${t.scan_id}`}>{t.title}</Link> : t.title}
                        <div className="faint">{t.summary}</div>
                        <div className="pill-row" style={{ marginTop: 4 }}>
                          {t.signal_codes.map((c) => <span key={c} className="tag mono">{c}</span>)}
                        </div>
                      </td>
                      <td className="mono">{t.confidence.toFixed(2)}</td>
                      <td className="mono faint">{t.detector}</td>
                      {atLeast("analyst") && (
                        <td>
                          {suppressing === t.id ? (
                            <div style={{ minWidth: 200 }}>
                              <input placeholder="Reason (required)" value={reason}
                                     onChange={(e) => setReason(e.target.value)} />
                              <div className="row" style={{ marginTop: 6 }}>
                                <button disabled={reason.trim().length < 5}
                                        onClick={() => suppress.mutate({ id: t.id, reason })}>
                                  Confirm
                                </button>
                                <button className="ghost" onClick={() => setSuppressing(null)}>
                                  Cancel
                                </button>
                              </div>
                            </div>
                          ) : (
                            <button className="ghost" onClick={() => setSuppressing(t.id)}>
                              False positive
                            </button>
                          )}
                        </td>
                      )}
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
