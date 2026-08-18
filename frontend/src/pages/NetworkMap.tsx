import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import { Badge, Card, Empty, Loading, TimeAgo, bytes } from "@/components/ui";
import { useWsEvent } from "@/hooks/useWebSocket";

interface MapNode {
  id: string; kind: string; label: string; risk_band?: string; risk_score?: number;
  status?: string; is_authorized?: boolean; is_new?: boolean; anomalous?: boolean; ip?: string | null;
}
interface MapEdge { source: string; target: string; bytes: number; connections: number; anomalous: boolean }

export default function NetworkMap() {
  const qc = useQueryClient();
  const map = useQuery({
    queryKey: ["network", "map"],
    queryFn: () => api.get<{ nodes: MapNode[]; edges: MapEdge[]; generated_at: string }>("/network/map?minutes=60"),
    refetchInterval: 20_000,
  });
  const status = useQuery({
    queryKey: ["network", "status"],
    queryFn: () => api.get<any>("/network/status"),
    refetchInterval: 20_000,
  });

  useWsEvent(["DEVICE_DISCOVERED", "TRAFFIC_ANOMALY", "DEVICE_RISK_CHANGED"], () => {
    qc.invalidateQueries({ queryKey: ["network"] });
  });

  if (map.isLoading) return <Loading />;
  const devices = (map.data?.nodes ?? []).filter((n) => n.kind === "device");
  const externals = (map.data?.nodes ?? []).filter((n) => n.kind === "external");

  return (
    <>
      <h2>Network Map</h2>
      <p className="subtitle">
        Devices observed on the authorized network in the last hour, and where they sent traffic.
      </p>

      {status.data && (
        <div className="note-box" style={{ marginBottom: 16 }}>
          Monitoring <strong>{status.data.authorized_cidrs.join(", ") || "no networks"}</strong>
          {" · "}status {status.data.status}
          {status.data.last_batch_at && <> · last batch <TimeAgo at={status.data.last_batch_at} /></>}
          <div className="faint" style={{ marginTop: 4 }}>{status.data.authorization_note}</div>
        </div>
      )}

      <div className="grid cols-2">
        <Card title={`Devices (${devices.length})`}>
          {!devices.length ? <Empty>No devices observed.</Empty> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Device</th><th>IP</th><th>Risk</th><th>Flags</th></tr></thead>
                <tbody>
                  {devices.map((n) => (
                    <tr key={n.id}>
                      <td><Link to={`/devices/${n.id}`}>{n.label}</Link></td>
                      <td className="mono faint">{n.ip ?? "—"}</td>
                      <td>
                        <Badge value={n.risk_band ?? "UNKNOWN"} />{" "}
                        <span className="mono faint">
                          {n.risk_band === "UNKNOWN" ? "" : n.risk_score}
                        </span>
                      </td>
                      <td className="pill-row">
                        {n.is_new && <span className="tag">new</span>}
                        {!n.is_authorized && <span className="tag">unauthorized</span>}
                        {n.anomalous && <span className="badge HIGH">anomalous</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title={`Observed flows (${map.data?.edges.length ?? 0})`}>
          {!map.data?.edges.length ? <Empty>No flows in this window.</Empty> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>From</th><th>To</th><th>Bytes</th><th>Conns</th></tr></thead>
                <tbody>
                  {map.data.edges.slice(0, 25).map((e, i) => {
                    const src = devices.find((d) => d.id === e.source);
                    return (
                      <tr key={i} className={e.anomalous ? "anomalous" : ""}>
                        <td>{src ? <Link to={`/devices/${e.source}`}>{src.label}</Link> : "unknown"}</td>
                        <td className="mono">{e.target}</td>
                        <td className="mono">{bytes(e.bytes)}</td>
                        <td className="mono faint">{e.connections}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          {externals.length > 0 && (
            <div className="faint" style={{ marginTop: 8 }}>
              {externals.length} distinct external destination(s) contacted.
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
