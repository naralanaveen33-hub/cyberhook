import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import { Badge, Card, Empty, Loading, Stat, TimeAgo } from "@/components/ui";
import { useWsEvent } from "@/hooks/useWebSocket";
import type { Incident } from "@/types";

export default function Incidents() {
  const qc = useQueryClient();
  const [status, setStatus] = useState("");

  const incidents = useQuery({
    queryKey: ["incidents", status],
    queryFn: () => api.get<Incident[]>(`/incidents?${status ? `status=${status}&` : ""}limit=100`),
    refetchInterval: 30_000,
  });
  const summary = useQuery({
    queryKey: ["incidents", "summary"],
    queryFn: () => api.get<any>("/incidents/summary"),
  });

  useWsEvent(["INCIDENT_CREATED", "INCIDENT_UPDATED"], () =>
    qc.invalidateQueries({ queryKey: ["incidents"] }),
  );

  return (
    <>
      <h2>Incidents</h2>
      <p className="subtitle">
        Groups of potentially related events raised by the correlation engine.
      </p>

      {summary.data && (
        <>
          <div className="grid cols-4" style={{ marginBottom: 12 }}>
            <Stat label="Open" value={summary.data.by_status.OPEN ?? 0} />
            <Stat label="Investigating" value={summary.data.by_status.INVESTIGATING ?? 0} />
            <Stat label="Resolved" value={summary.data.by_status.RESOLVED ?? 0} />
            <Stat label="Mean time to resolve"
                  value={summary.data.mttr_minutes ? `${summary.data.mttr_minutes}m` : "—"} />
          </div>
          <div className="note-box" style={{ marginBottom: 16 }}>{summary.data.disclaimer}</div>
        </>
      )}

      <Card
        title="Queue"
        actions={
          <select value={status} onChange={(e) => setStatus(e.target.value)} style={{ maxWidth: 190 }}>
            <option value="">All statuses</option>
            {["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE"].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        }
      >
        {incidents.isLoading ? <Loading /> : !incidents.data?.length ? (
          <Empty>No incidents. That is the desired state.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Reference</th><th>Title</th><th>Severity</th><th>Score</th>
                  <th>Confidence</th><th>Events</th><th>Rule</th><th>Status</th><th>Opened</th>
                </tr>
              </thead>
              <tbody>
                {incidents.data.map((i) => (
                  <tr key={i.id}>
                    <td><Link to={`/incidents/${i.id}`}>{i.reference}</Link></td>
                    <td>{i.title}</td>
                    <td><Badge value={i.severity} /></td>
                    <td className="mono">{i.risk_score ?? "—"}</td>
                    <td className="mono faint">{i.confidence.toFixed(2)}</td>
                    <td className="mono">{i.event_count}</td>
                    <td className="mono faint">{i.correlation_rule}</td>
                    <td className="faint">{i.status}</td>
                    <td className="faint"><TimeAgo at={i.created_at} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}
