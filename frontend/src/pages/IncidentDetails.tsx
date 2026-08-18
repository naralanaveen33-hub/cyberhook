import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { api } from "@/api/client";
import {
  Badge, Card, Empty, ErrorBox, Loading, ScoreBlock, TimeAgo,
} from "@/components/ui";
import { useAuth } from "@/store/auth";
import { AnalysisView } from "./ScanResult";
import type { Analysis, Incident, IncidentEventItem } from "@/types";

const STATUSES = ["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE"];

export default function IncidentDetails() {
  const { incidentId } = useParams();
  const qc = useQueryClient();
  const { atLeast } = useAuth();
  const [note, setNote] = useState("");
  const [analysis, setAnalysis] = useState<Analysis | null>(null);

  const incident = useQuery({
    queryKey: ["incident", incidentId],
    queryFn: () => api.get<Incident>(`/incidents/${incidentId}`),
    enabled: !!incidentId,
  });
  const events = useQuery({
    queryKey: ["incident", incidentId, "events"],
    queryFn: () => api.get<{ disclaimer: string; items: IncidentEventItem[] }>(
      `/incidents/${incidentId}/events`),
    enabled: !!incidentId,
  });
  const devices = useQuery({
    queryKey: ["incident", incidentId, "devices"],
    queryFn: () => api.get<any[]>(`/incidents/${incidentId}/devices`),
    enabled: !!incidentId,
  });
  const recs = useQuery({
    queryKey: ["incident", incidentId, "recs"],
    queryFn: () => api.get<any[]>(`/incidents/${incidentId}/recommendations`),
    enabled: !!incidentId,
  });
  const existingAnalysis = useQuery({
    queryKey: ["incident", incidentId, "analysis"],
    queryFn: () => api.get<Analysis>(`/incidents/${incidentId}/analysis`),
    enabled: !!incidentId,
    retry: false,
  });

  const patch = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.patch(`/incidents/${incidentId}`, body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["incident", incidentId] }),
  });
  const investigate = useMutation({
    mutationFn: () => api.post<Analysis>("/ai/investigate",
      { subject_type: "incident", subject_id: incidentId }),
    onSuccess: (a) => {
      setAnalysis(a);
      qc.invalidateQueries({ queryKey: ["incident", incidentId, "analysis"] });
    },
  });
  const report = useMutation({
    mutationFn: () => api.post<any>(`/incidents/${incidentId}/report?format=md`),
  });

  if (incident.isLoading) return <Loading />;
  if (incident.error) return <ErrorBox error={incident.error} />;
  const i = incident.data!;
  const shown = analysis ?? existingAnalysis.data ?? null;

  return (
    <>
      <h2>{i.reference}</h2>
      <p className="subtitle">{i.title}</p>

      <div className="grid cols-3">
        <Card title="Assessment">
          <ScoreBlock score={i.risk_score} band={i.severity as any} confidence={i.confidence} />
          <div className="faint" style={{ marginTop: 8 }}>
            rule <code>{i.correlation_rule}</code>
          </div>
        </Card>

        <Card title="Status">
          <table>
            <tbody>
              <tr><td className="faint">Status</td><td>{i.status}</td></tr>
              <tr><td className="faint">Events</td><td className="mono">{i.event_count}</td></tr>
              <tr><td className="faint">First event</td><td><TimeAgo at={i.first_event_at} /></td></tr>
              <tr><td className="faint">Last event</td><td><TimeAgo at={i.last_event_at} /></td></tr>
            </tbody>
          </table>
          {atLeast("analyst") && (
            <div style={{ marginTop: 10 }}>
              <select value={i.status}
                      onChange={(e) => patch.mutate({ status: e.target.value, resolution_note: note || undefined })}>
                {STATUSES.map((s) => <option key={s}>{s}</option>)}
              </select>
              <input style={{ marginTop: 6 }} placeholder="Resolution note (required for false positive)"
                     value={note} onChange={(e) => setNote(e.target.value)} />
            </div>
          )}
        </Card>

        <Card title="Devices involved">
          {!devices.data?.length ? <Empty>None linked.</Empty> : (
            <table>
              <tbody>
                {devices.data.map((d) => (
                  <tr key={d.id}>
                    <td><Link to={`/devices/${d.id}`}>{d.label}</Link></td>
                    <td><Badge value={d.risk_band} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>

      <div style={{ marginTop: 16 }}>
        <Card title="Summary">
          <p style={{ margin: 0 }}>{i.summary}</p>
        </Card>
      </div>

      <div style={{ marginTop: 16 }}>
        <Card title="Chain of potentially related events">
          {events.data && <div className="note-box" style={{ marginBottom: 14 }}>{events.data.disclaimer}</div>}
          {!events.data?.items?.length ? <Empty /> : (
            <div className="timeline">
              {events.data.items.map((e) => (
                <div key={e.sequence_no} className="timeline-item">
                  <div className="row">
                    <strong>#{e.sequence_no}</strong>
                    <span className="tag mono">{e.source_type}</span>
                    <span className="faint"><TimeAgo at={e.occurred_at} /></span>
                    <div className="spacer" />
                    <span className="tag">basis: {e.relation_basis}</span>
                    <span className="tag mono">link {e.relation_score.toFixed(2)}</span>
                  </div>
                  <div className="muted">{e.summary}</div>
                  {e.source_type === "url_scan" && (
                    <Link className="faint" to={`/scans/${e.source_id}`}>open scan →</Link>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      <div className="grid cols-2" style={{ marginTop: 16 }}>
        <Card title="Recommended actions">
          {!recs.data?.length ? <Empty /> : (
            <>
              <div className="faint" style={{ marginBottom: 8 }}>
                Advisory only — CyberSentinel executes none of these.
              </div>
              <table>
                <tbody>
                  {recs.data.map((r) => (
                    <tr key={r.id}>
                      <td><Badge value={r.priority} /></td>
                      <td>
                        <strong>{r.action}</strong>
                        <div className="faint">{r.rationale}</div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </Card>

        <Card
          title="Report"
          actions={
            atLeast("analyst") && (
              <button onClick={() => report.mutate()} disabled={report.isPending}>
                {report.isPending ? "Queuing…" : "Generate incident report"}
              </button>
            )
          }
        >
          {report.data ? (
            <div>
              Report <code>{report.data.report_id.slice(0, 8)}</code> is {report.data.status}.{" "}
              <Link to="/reports">Open reports →</Link>
            </div>
          ) : (
            <Empty>No report generated for this incident yet.</Empty>
          )}
        </Card>
      </div>

      <div style={{ marginTop: 16 }}>
        <Card
          title="AI investigation"
          actions={
            atLeast("analyst") && (
              <button onClick={() => investigate.mutate()} disabled={investigate.isPending}>
                {investigate.isPending ? "Investigating…" : "Investigate"}
              </button>
            )
          }
        >
          {shown ? <AnalysisView analysis={shown} /> : (
            <Empty>
              No narrative yet. The incident above stands on the correlation engine's output and
              does not depend on the AI layer.
            </Empty>
          )}
        </Card>
      </div>
    </>
  );
}
