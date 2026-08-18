import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/api/client";
import { Card, Empty, Loading, TimeAgo } from "@/components/ui";
import { useAuth } from "@/store/auth";
import type { User } from "@/types";

export default function Settings() {
  const qc = useQueryClient();
  const { atLeast, user: me } = useAuth();
  const [tab, setTab] = useState<"runtime" | "users" | "network" | "audit">("runtime");

  const settings = useQuery({
    queryKey: ["settings"], queryFn: () => api.get<any>("/settings"), enabled: atLeast("admin"),
  });
  const users = useQuery({
    queryKey: ["settings", "users"], queryFn: () => api.get<User[]>("/settings/users"),
    enabled: atLeast("admin") && tab === "users",
  });
  const network = useQuery({
    queryKey: ["settings", "network"], queryFn: () => api.get<any>("/settings/network"),
    enabled: atLeast("admin") && tab === "network",
  });
  const audit = useQuery({
    queryKey: ["settings", "audit"], queryFn: () => api.get<any[]>("/settings/audit?limit=200"),
    enabled: atLeast("admin") && tab === "audit",
  });

  const updateUser = useMutation({
    mutationFn: ({ id, body }: { id: string; body: any }) => api.patch(`/settings/users/${id}`, body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["settings", "users"] }),
  });

  if (!atLeast("admin")) {
    return (
      <>
        <h2>Settings</h2>
        <Card><Empty>Settings require the admin role. You are signed in as {me?.role}.</Empty></Card>
      </>
    );
  }

  return (
    <>
      <h2>Settings</h2>
      <p className="subtitle">Runtime configuration, accounts, monitoring scope and the audit trail.</p>

      <div className="tabs">
        {(["runtime", "users", "network", "audit"] as const).map((t) => (
          <button key={t} className={tab === t ? "active" : ""} onClick={() => setTab(t)}>
            {t[0].toUpperCase() + t.slice(1)}
          </button>
        ))}
      </div>

      {tab === "runtime" && (
        <Card title="Runtime">
          {settings.isLoading ? <Loading /> : (
            <>
              <pre>{JSON.stringify(settings.data, null, 2)}</pre>
              <div className="note-box">
                No secret is shown here or returned by the API. API keys, the JWT secret and the
                service token live only in environment variables.
              </div>
            </>
          )}
        </Card>
      )}

      {tab === "users" && (
        <Card title="Accounts">
          {users.isLoading ? <Loading /> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>User</th><th>Email</th><th>Role</th><th>Active</th><th>Created</th></tr></thead>
                <tbody>
                  {users.data?.map((u) => (
                    <tr key={u.id}>
                      <td>{u.username}{u.id === me?.id && <span className="tag" style={{ marginLeft: 6 }}>you</span>}</td>
                      <td className="faint">{u.email}</td>
                      <td>
                        <select value={u.role} disabled={u.id === me?.id}
                                onChange={(e) => updateUser.mutate({ id: u.id, body: { role: e.target.value } })}
                                style={{ maxWidth: 130 }}>
                          {["viewer", "analyst", "admin"].map((r) => <option key={r}>{r}</option>)}
                        </select>
                      </td>
                      <td>
                        <input type="checkbox" checked={u.is_active} disabled={u.id === me?.id}
                               style={{ width: "auto" }}
                               onChange={(e) => updateUser.mutate({ id: u.id, body: { is_active: e.target.checked } })} />
                      </td>
                      <td className="faint"><TimeAgo at={u.created_at} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {tab === "network" && (
        <Card title="Monitoring scope">
          {network.isLoading ? <Loading /> : (
            <>
              <div className="field">
                <label>Authorized networks</label>
                <div className="pill-row">
                  {network.data?.authorized_cidrs?.length
                    ? network.data.authorized_cidrs.map((c: string) => <span key={c} className="tag mono">{c}</span>)
                    : <span className="faint">none configured</span>}
                </div>
              </div>
              <div className="note-box">{network.data?.note}</div>
              {network.data?.last_monitor_ack && (
                <div className="faint" style={{ marginTop: 10 }}>
                  Last monitor check-in: <TimeAgo at={network.data.last_monitor_ack.at} /> from{" "}
                  {network.data.last_monitor_ack.actor}
                </div>
              )}
            </>
          )}
        </Card>
      )}

      {tab === "audit" && (
        <Card title="Audit log">
          {audit.isLoading ? <Loading /> : !audit.data?.length ? <Empty /> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Outcome</th><th>Target</th><th>IP</th></tr></thead>
                <tbody>
                  {audit.data.map((a) => (
                    <tr key={a.id}>
                      <td className="faint"><TimeAgo at={a.occurred_at} /></td>
                      <td>{a.actor}</td>
                      <td className="mono">{a.action}</td>
                      <td className={a.outcome === "success" ? "" : "err"}>{a.outcome}</td>
                      <td className="faint mono">
                        {a.target_type ? `${a.target_type}:${(a.target_id ?? "").slice(0, 8)}` : "—"}
                      </td>
                      <td className="faint mono">{a.ip_address ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}
    </>
  );
}
