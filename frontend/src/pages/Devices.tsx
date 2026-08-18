import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "@/api/client";
import { Badge, Card, Empty, Loading, Stat, TimeAgo } from "@/components/ui";
import type { Device } from "@/types";

export default function Devices() {
  const [band, setBand] = useState("");
  const [q, setQ] = useState("");

  const devices = useQuery({
    queryKey: ["devices", band, q],
    queryFn: () =>
      api.get<Device[]>(
        `/devices?${new URLSearchParams({
          ...(band ? { risk_band: band } : {}),
          ...(q ? { q } : {}),
          limit: "200",
        })}`,
      ),
    refetchInterval: 30_000,
  });

  const summary = useQuery({
    queryKey: ["devices", "summary"],
    queryFn: () => api.get<any>("/devices/summary"),
  });

  return (
    <>
      <h2>Devices</h2>
      <p className="subtitle">Every device observed on the authorized network.</p>

      {summary.data && (
        <div className="grid cols-4" style={{ marginBottom: 16 }}>
          <Stat label="Known devices"
                value={Object.values(summary.data.by_status).reduce((a: any, b: any) => a + b, 0) as number} />
          <Stat label="Unauthorized" value={summary.data.unauthorized}
                hint="not yet marked as known" />
          <Stat label="High / critical"
                value={(summary.data.by_risk_band.HIGH ?? 0) + (summary.data.by_risk_band.CRITICAL ?? 0)} />
          <Stat label="Unassessable" value={summary.data.by_risk_band.UNKNOWN ?? 0}
                hint="insufficient baseline" />
        </div>
      )}

      <Card>
        <div className="row">
          <input placeholder="Search hostname or vendor…" value={q}
                 onChange={(e) => setQ(e.target.value)} style={{ maxWidth: 280 }} />
          <select value={band} onChange={(e) => setBand(e.target.value)} style={{ maxWidth: 180 }}>
            <option value="">All risk bands</option>
            {["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"].map((b) => (
              <option key={b} value={b}>{b}</option>
            ))}
          </select>
        </div>
      </Card>

      <div style={{ marginTop: 16 }}>
        <Card title={`${devices.data?.length ?? 0} device(s)`}>
          {devices.isLoading ? <Loading /> : !devices.data?.length ? <Empty /> : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Device</th><th>Vendor</th><th>IP</th><th>Risk</th>
                    <th>Status</th><th>First seen</th><th>Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {devices.data.map((d) => (
                    <tr key={d.id}>
                      <td>
                        <Link to={`/devices/${d.id}`}>
                          {d.hostname ?? `${d.vendor ?? "unknown"}-${d.mac_hash.slice(0, 6)}`}
                        </Link>
                        {!d.is_authorized && <span className="tag" style={{ marginLeft: 6 }}>unauthorized</span>}
                      </td>
                      <td className="faint">{d.vendor ?? "—"}</td>
                      <td className="mono faint">{d.last_ip ?? "—"}</td>
                      <td>
                        <Badge value={d.risk_band} />{" "}
                        <span className="mono faint">
                          {d.risk_band === "UNKNOWN" ? "" : d.risk_score}
                        </span>
                      </td>
                      <td className="faint">{d.status}</td>
                      <td className="faint"><TimeAgo at={d.first_seen_at} /></td>
                      <td className="faint"><TimeAgo at={d.last_seen_at} /></td>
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
