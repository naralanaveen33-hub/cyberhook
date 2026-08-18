import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import { Badge, Card, Empty, Loading, TimeAgo } from "@/components/ui";
import { useAuth } from "@/store/auth";
import { useWsEvent } from "@/hooks/useWebSocket";
import type { Alert } from "@/types";

export default function Alerts() {
  const qc = useQueryClient();
  const { atLeast } = useAuth();
  const [status, setStatus] = useState("NEW");
  const [dismissing, setDismissing] = useState<string | null>(null);
  const [reason, setReason] = useState("");

  const alerts = useQuery({
    queryKey: ["alerts", status],
    queryFn: () => api.get<Alert[]>(`/alerts?${status ? `status=${status}&` : ""}limit=200`),
    refetchInterval: 20_000,
  });

  const invalidate = () => qc.invalidateQueries({ queryKey: ["alerts"] });
  const ack = useMutation({ mutationFn: (id: string) => api.post(`/alerts/${id}/acknowledge`), onSuccess: invalidate });
  const dismiss = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      api.post(`/alerts/${id}/dismiss`, { reason }),
    onSuccess: () => { setDismissing(null); setReason(""); invalidate(); },
  });
  const ackAll = useMutation({ mutationFn: () => api.post("/alerts/acknowledge-all"), onSuccess: invalidate });

  useWsEvent(["ALERT_RAISED", "ALERT_ACKNOWLEDGED"], invalidate);

  return (
    <>
      <h2>Alerts</h2>
      <p className="subtitle">Everything that crossed the notification threshold.</p>

      <Card
        title="Feed"
        actions={
          <div className="row">
            <select value={status} onChange={(e) => setStatus(e.target.value)} style={{ maxWidth: 170 }}>
              <option value="">All</option>
              {["NEW", "ACKNOWLEDGED", "DISMISSED"].map((s) => <option key={s}>{s}</option>)}
            </select>
            {atLeast("analyst") && status === "NEW" && (alerts.data?.length ?? 0) > 0 && (
              <button onClick={() => ackAll.mutate()} disabled={ackAll.isPending}>
                Acknowledge all
              </button>
            )}
          </div>
        }
      >
        {alerts.isLoading ? <Loading /> : !alerts.data?.length ? (
          <Empty>Nothing outstanding.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>When</th><th>Severity</th><th>Alert</th><th>Source</th>
                  {atLeast("analyst") && <th></th>}</tr>
              </thead>
              <tbody>
                {alerts.data.map((a) => (
                  <tr key={a.id}>
                    <td className="faint"><TimeAgo at={a.created_at} /></td>
                    <td><Badge value={a.severity} /></td>
                    <td>
                      {a.incident_id ? (
                        <Link to={`/incidents/${a.incident_id}`}>{a.title}</Link>
                      ) : a.device_id ? (
                        <Link to={`/devices/${a.device_id}`}>{a.title}</Link>
                      ) : (
                        a.title
                      )}
                      <div className="faint">{a.message}</div>
                      {a.dismissal_reason && (
                        <div className="faint">dismissed: {a.dismissal_reason}</div>
                      )}
                    </td>
                    <td className="mono faint">{a.source_type}</td>
                    {atLeast("analyst") && (
                      <td>
                        {a.status !== "NEW" ? (
                          <span className="faint">{a.status.toLowerCase()}</span>
                        ) : dismissing === a.id ? (
                          <div style={{ minWidth: 200 }}>
                            <input placeholder="Reason" value={reason}
                                   onChange={(e) => setReason(e.target.value)} />
                            <div className="row" style={{ marginTop: 6 }}>
                              <button disabled={reason.trim().length < 3}
                                      onClick={() => dismiss.mutate({ id: a.id, reason })}>
                                Confirm
                              </button>
                              <button className="ghost" onClick={() => setDismissing(null)}>Cancel</button>
                            </div>
                          </div>
                        ) : (
                          <div className="row">
                            <button onClick={() => ack.mutate(a.id)}>Acknowledge</button>
                            <button className="ghost" onClick={() => setDismissing(a.id)}>Dismiss</button>
                          </div>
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
    </>
  );
}
