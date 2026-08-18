import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/api/client";
import { Card, Empty, Loading } from "@/components/ui";
import { useAuth } from "@/store/auth";

export default function ToolConfig() {
  const qc = useQueryClient();
  const { atLeast } = useAuth();
  const [preview, setPreview] = useState<any>(null);
  const [draft, setDraft] = useState<Record<string, number>>({});

  const tools = useQuery({
    queryKey: ["config", "tools"], queryFn: () => api.get<any[]>("/config/tools"),
    enabled: atLeast("admin"),
  });
  const scoring = useQuery({
    queryKey: ["config", "scoring"], queryFn: () => api.get<any>("/config/scoring"),
  });

  const patchTool = useMutation({
    mutationFn: ({ name, body }: { name: string; body: any }) =>
      api.patch(`/config/tools/${name}`, body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["config", "tools"] }),
  });
  const testTool = useMutation({
    mutationFn: (name: string) => api.post<any>(`/config/tools/${name}/test`),
  });
  const runPreview = useMutation({
    mutationFn: () => api.post<any>("/config/scoring/preview", {
      weights: { ...(scoring.data?.weights ?? {}), ...draft }, sample: 100,
    }),
    onSuccess: setPreview,
  });

  if (!atLeast("admin")) {
    return (
      <>
        <h2>Tool Config</h2>
        <Card><Empty>Tool configuration requires the admin role.</Empty></Card>
      </>
    );
  }

  return (
    <>
      <h2>Tool Config</h2>
      <p className="subtitle">
        Agent tools and the deterministic scoring weights. Weight changes are previewed against
        stored scans before anything is activated.
      </p>

      <Card title="Agent tools">
        {tools.isLoading ? <Loading /> : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Tool</th><th>Purpose</th><th>Enabled</th><th>Timeout</th><th>Rate limit</th><th></th></tr>
              </thead>
              <tbody>
                {tools.data?.map((t) => (
                  <tr key={t.tool_name}>
                    <td className="mono">
                      {t.tool_name}
                      {t.writes && <span className="tag" style={{ marginLeft: 6 }}>writes</span>}
                    </td>
                    <td className="faint" style={{ maxWidth: 340 }}>{t.description}</td>
                    <td>
                      <input type="checkbox" checked={t.is_enabled} style={{ width: "auto" }}
                             onChange={(e) => patchTool.mutate({
                               name: t.tool_name, body: { is_enabled: e.target.checked },
                             })} />
                    </td>
                    <td>
                      <input type="number" defaultValue={t.timeout_ms} style={{ width: 90 }}
                             onBlur={(e) => patchTool.mutate({
                               name: t.tool_name, body: { timeout_ms: Number(e.target.value) },
                             })} />
                    </td>
                    <td className="mono faint">{t.rate_limit_per_min}/min</td>
                    <td>
                      <button className="ghost" onClick={() => testTool.mutate(t.tool_name)}>
                        Test
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {testTool.data && (
          <div className="note-box" style={{ marginTop: 10 }}>
            <code>{testTool.data.tool}</code>:{" "}
            {testTool.data.reachable ? "reachable" : "not reachable"}
            {testTool.data.error && ` — ${testTool.data.error}`}
            {testTool.data.note && ` — ${testTool.data.note}`}
          </div>
        )}
        <div className="note-box" style={{ marginTop: 10 }}>
          Provider names are configurable here. API keys are read from environment variables and
          are never stored in or returned by this API.
        </div>
      </Card>

      <div style={{ marginTop: 16 }}>
        <Card
          title={`Scoring weights (${scoring.data?.version ?? "—"})`}
          actions={
            <button onClick={() => runPreview.mutate()} disabled={runPreview.isPending}>
              {runPreview.isPending ? "Replaying…" : "Preview changes"}
            </button>
          }
        >
          {scoring.isLoading ? <Loading /> : (
            <>
              <div className="faint" style={{ marginBottom: 10 }}>
                Catalogue total {scoring.data?.total_catalogue_weight} points. Editing a value here
                only affects the preview until a new version is written.
              </div>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Signal</th><th>Kind</th><th>Source</th><th>Weight</th></tr></thead>
                  <tbody>
                    {scoring.data?.catalogue?.map((s: any) => (
                      <tr key={s.code}>
                        <td className="mono">{s.code}</td>
                        <td className="faint">{s.kind}</td>
                        <td className="faint">{s.source}</td>
                        <td>
                          <input type="number" step="0.5" style={{ width: 90 }}
                                 defaultValue={scoring.data.weights[s.code] ?? s.default_weight}
                                 onChange={(e) => setDraft((d) => ({
                                   ...d, [s.code]: Number(e.target.value),
                                 }))} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </Card>
      </div>

      {preview && (
        <div style={{ marginTop: 16 }}>
          <Card title="Preview result">
            <div className="row" style={{ marginBottom: 10 }}>
              <span>{preview.sampled} scans replayed</span>
              <span className="faint">·</span>
              <span>{preview.unchanged} unchanged</span>
              <span className="faint">·</span>
              <span>{preview.changed} changed</span>
              <span className="faint">·</span>
              <span className="err">{preview.band_changes} band change(s)</span>
            </div>
            {preview.migrations?.length > 0 && (
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Domain</th><th>From</th><th>To</th></tr></thead>
                  <tbody>
                    {preview.migrations.map((m: any) => (
                      <tr key={m.scan_id}>
                        <td>{m.domain}</td>
                        <td className="mono">{m.from.score} {m.from.band}</td>
                        <td className="mono">{m.to.score} {m.to.band}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <div className="note-box" style={{ marginTop: 10 }}>{preview.note}</div>
          </Card>
        </div>
      )}
    </>
  );
}
