import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import { Badge, Card, Empty, Loading, TimeAgo } from "@/components/ui";
import { useWsEvent } from "@/hooks/useWebSocket";

const TYPES = ["url_scan", "anomaly", "threat_detection", "incident", "alert", "network_event"];

export default function Timeline() {
  const qc = useQueryClient();
  const [selected, setSelected] = useState<string[]>(TYPES);
  const [hours, setHours] = useState(24);

  const from = new Date(Date.now() - hours * 3600_000).toISOString();
  const timeline = useQuery({
    queryKey: ["timeline", selected.join(","), hours],
    queryFn: () =>
      api.get<{ items: any[]; total: number }>(
        `/timeline?from=${encodeURIComponent(from)}&types=${selected.join(",")}&limit=200`,
      ),
    refetchInterval: 30_000,
  });

  useWsEvent(["URL_SCANNED", "TRAFFIC_ANOMALY", "INCIDENT_CREATED", "ALERT_RAISED"], () =>
    qc.invalidateQueries({ queryKey: ["timeline"] }),
  );

  function toggle(t: string) {
    setSelected((prev) => (prev.includes(t) ? prev.filter((x) => x !== t) : [...prev, t]));
  }

  return (
    <>
      <h2>Timeline</h2>
      <p className="subtitle">
        Everything that happened, in order. Adjacency in time is not evidence of a relationship.
      </p>

      <Card>
        <div className="row">
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))}
                  style={{ maxWidth: 140 }}>
            {[1, 6, 24, 72, 168].map((h) => (
              <option key={h} value={h}>{h < 24 ? `${h}h` : `${h / 24}d`}</option>
            ))}
          </select>
          <div className="pill-row">
            {TYPES.map((t) => (
              <button key={t} className={selected.includes(t) ? "primary" : "ghost"}
                      onClick={() => toggle(t)} style={{ fontSize: 12, padding: "3px 9px" }}>
                {t}
              </button>
            ))}
          </div>
        </div>
      </Card>

      <div style={{ marginTop: 16 }}>
        <Card title={`${timeline.data?.total ?? 0} event(s)`}>
          {timeline.isLoading ? <Loading /> : !timeline.data?.items?.length ? <Empty /> : (
            <div className="timeline">
              {timeline.data.items.map((item) => (
                <div key={`${item.type}-${item.id}`} className={`timeline-item ${item.severity ?? "INFO"}`}>
                  <div className="row">
                    <span className="tag mono">{item.type}</span>
                    <Badge value={item.severity ?? "INFO"} />
                    <span className="faint"><TimeAgo at={item.at} /></span>
                  </div>
                  <div>
                    {item.type === "incident" ? (
                      <Link to={`/incidents/${item.id}`}>{item.title}</Link>
                    ) : item.type === "url_scan" ? (
                      <Link to={`/scans/${item.id}`}>{item.title}</Link>
                    ) : item.device_id ? (
                      <Link to={`/devices/${item.device_id}`}>{item.title}</Link>
                    ) : (
                      item.title
                    )}
                  </div>
                  {item.detail && <div className="faint">{item.detail}</div>}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
