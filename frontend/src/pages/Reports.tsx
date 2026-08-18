import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/api/client";
import { Badge, Card, Empty, Loading, TimeAgo, bytes } from "@/components/ui";
import { useAuth } from "@/store/auth";
import type { Report } from "@/types";

const KINDS = ["INCIDENT", "DAILY_SUMMARY", "WEEKLY_SUMMARY", "SCAN_REPORT"];

export default function Reports() {
  const qc = useQueryClient();
  const { atLeast } = useAuth();
  const [kind, setKind] = useState("DAILY_SUMMARY");
  const [open, setOpen] = useState<string | null>(null);

  const reports = useQuery({
    queryKey: ["reports"],
    queryFn: () => api.get<Report[]>("/reports?limit=50"),
  });
  const detail = useQuery({
    queryKey: ["report", open],
    queryFn: () => api.get<Report>(`/reports/${open}`),
    enabled: !!open,
  });

  const create = useMutation({
    mutationFn: () => api.post<Report>("/reports", { kind, format: "md" }),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ["reports"] }); setOpen(r.id); },
  });

  return (
    <>
      <h2>Reports</h2>
      <p className="subtitle">
        Every factual line in a report resolves to a stored evidence record, listed in its appendix.
      </p>

      {atLeast("analyst") && (
        <Card title="Generate">
          <div className="row">
            <select value={kind} onChange={(e) => setKind(e.target.value)} style={{ maxWidth: 220 }}>
              {KINDS.map((k) => <option key={k}>{k}</option>)}
            </select>
            <button className="primary" onClick={() => create.mutate()} disabled={create.isPending}>
              {create.isPending ? "Generating…" : "Generate report"}
            </button>
          </div>
          {create.error && (
            <div className="warn-box err" style={{ marginTop: 10 }}>
              {(create.error as Error).message}
            </div>
          )}
        </Card>
      )}

      <div style={{ marginTop: 16 }}>
        <Card title="Generated reports">
          {reports.isLoading ? <Loading /> : !reports.data?.length ? <Empty /> : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Title</th><th>Kind</th><th>Status</th><th>Size</th><th>When</th><th></th></tr>
                </thead>
                <tbody>
                  {reports.data.map((r) => (
                    <tr key={r.id}>
                      <td>
                        <button className="ghost" style={{ padding: 0, border: "none" }}
                                onClick={() => setOpen(r.id)}>
                          {r.title}
                        </button>
                      </td>
                      <td className="mono faint">{r.kind}</td>
                      <td>
                        <Badge value={r.status === "READY" ? "LOW" : r.status === "FAILED" ? "CRITICAL" : "MEDIUM"} />
                        <span className="faint"> {r.status}</span>
                      </td>
                      <td className="mono faint">{bytes(r.file_bytes)}</td>
                      <td className="faint"><TimeAgo at={r.created_at} /></td>
                      <td>
                        {r.status === "READY" && (
                          <div className="row">
                            <button onClick={() => api.download(`/reports/${r.id}/download?format=md`, `${r.title}.md`)}>
                              .md
                            </button>
                            <button onClick={() => api.download(`/reports/${r.id}/download?format=html`, `${r.title}.html`)}>
                              .html
                            </button>
                          </div>
                        )}
                        {r.error_detail && <span className="err faint">{r.error_detail}</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      {open && (
        <div style={{ marginTop: 16 }}>
          <Card title="Preview" actions={<button className="ghost" onClick={() => setOpen(null)}>Close</button>}>
            {detail.isLoading ? <Loading /> : (
              <>
                <pre style={{ maxHeight: 520, overflowY: "auto" }}>
                  {detail.data?.content_md ?? "No content."}
                </pre>
                <div className="faint" style={{ marginTop: 8 }}>
                  {detail.data?.evidence_refs?.length ?? 0} evidence record(s) cited.
                </div>
              </>
            )}
          </Card>
        </div>
      )}
    </>
  );
}
