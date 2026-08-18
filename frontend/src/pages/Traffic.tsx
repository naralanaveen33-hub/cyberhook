import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { api } from "@/api/client";
import { Card, Empty, Loading, bytes } from "@/components/ui";

export default function Traffic() {
  const [hours, setHours] = useState(24);

  const overview = useQuery({
    queryKey: ["traffic", "overview", hours],
    queryFn: () => api.get<any>(`/traffic/overview?hours=${hours}`),
    refetchInterval: 30_000,
  });
  const byDevice = useQuery({
    queryKey: ["traffic", "device", hours],
    queryFn: () => api.get<any[]>(`/traffic/by-device?hours=${hours}&limit=10`),
  });
  const byProtocol = useQuery({
    queryKey: ["traffic", "protocol", hours],
    queryFn: () => api.get<any[]>(`/traffic/by-protocol?hours=${hours}`),
  });
  const destinations = useQuery({
    queryKey: ["traffic", "destinations", hours],
    queryFn: () => api.get<any[]>(`/traffic/destinations?hours=${hours}&limit=25`),
  });

  const series = (overview.data?.series ?? []).map((s: any) => ({
    at: new Date(s.bucket_start).toISOString().slice(5, 16).replace("T", " "),
    sent: s.bytes_sent,
    received: s.bytes_received,
  }));

  return (
    <>
      <h2>Traffic</h2>
      <p className="subtitle">
        Aggregated counters only — CyberSentinel records metadata, never packet payloads.
      </p>

      <Card>
        <div className="row">
          <label style={{ margin: 0 }}>Window</label>
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))}
                  style={{ maxWidth: 160 }}>
            {[1, 6, 24, 72, 168].map((h) => (
              <option key={h} value={h}>{h < 24 ? `${h}h` : `${h / 24}d`}</option>
            ))}
          </select>
          {overview.data && (
            <span className="faint">
              {bytes(overview.data.totals.bytes_sent)} sent ·{" "}
              {bytes(overview.data.totals.bytes_received)} received ·{" "}
              {overview.data.totals.connections} connections
            </span>
          )}
        </div>
      </Card>

      <div style={{ marginTop: 16 }}>
        <Card title="Network-wide volume">
          {overview.isLoading ? <Loading /> : !series.length ? <Empty>No traffic recorded.</Empty> : (
            <ResponsiveContainer width="100%" height={240}>
              <AreaChart data={series}>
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
        <Card title="Top talkers">
          {!byDevice.data?.length ? <Empty /> : (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={byDevice.data.map((d) => ({ ...d, name: d.label }))} layout="vertical">
                <CartesianGrid stroke="#1f2a37" horizontal={false} />
                <XAxis type="number" stroke="#64748b" fontSize={11} tickFormatter={(v) => bytes(v)} />
                <YAxis type="category" dataKey="name" stroke="#64748b" fontSize={11} width={110} />
                <Tooltip formatter={(v: any) => bytes(Number(v))}
                         contentStyle={{ background: "#121821", border: "1px solid #2c3a4b" }} />
                <Bar dataKey="bytes_sent" fill="#38bdf8" />
              </BarChart>
            </ResponsiveContainer>
          )}
        </Card>

        <Card title="Protocols">
          {!byProtocol.data?.length ? <Empty /> : (
            <table>
              <thead><tr><th>Protocol</th><th>Events</th><th>Bytes</th></tr></thead>
              <tbody>
                {byProtocol.data.map((p) => (
                  <tr key={p.protocol}>
                    <td className="mono">{p.protocol}</td>
                    <td className="mono">{p.events}</td>
                    <td className="mono">{bytes(p.bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>

      <div style={{ marginTop: 16 }}>
        <Card title="Destinations">
          {!destinations.data?.length ? <Empty /> : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Destination</th><th>Connections</th><th>Bytes</th><th>First seen</th><th></th></tr>
                </thead>
                <tbody>
                  {destinations.data.map((d) => (
                    <tr key={d.dst_ip}>
                      <td className="mono">{d.dst_ip}</td>
                      <td className="mono">{d.connections}</td>
                      <td className="mono">{bytes(d.bytes)}</td>
                      <td className="faint">
                        {new Date(d.first_seen_in_window).toISOString().slice(11, 19)}
                      </td>
                      <td>{d.rare && <span className="badge MEDIUM">not seen before</span>}</td>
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
