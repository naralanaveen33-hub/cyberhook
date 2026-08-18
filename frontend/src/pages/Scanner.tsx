import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { api, ApiError } from "@/api/client";
import { Badge, Card, Empty, Loading, ScoreBlock, TimeAgo } from "@/components/ui";
import type { ScanResult } from "@/types";

export default function Scanner() {
  const [url, setUrl] = useState("");
  const [rejected, setRejected] = useState<string | null>(null);
  const navigate = useNavigate();

  const history = useQuery({
    queryKey: ["scans", "recent"],
    queryFn: () => api.get<{ items: any[] }>("/scans?limit=15"),
  });

  const validate = useMutation({
    mutationFn: (u: string) => api.post<any>("/scans/validate", { url: u }),
  });

  const scan = useMutation({
    mutationFn: (u: string) => api.post<ScanResult>("/scans", { url: u, context: "manual" }),
    onSuccess: (result) => {
      setRejected(null);
      history.refetch();
      navigate(`/scans/${result.scan_id}`);
    },
    onError: (err) => {
      setRejected(err instanceof ApiError ? err.detail : String(err));
    },
  });

  return (
    <>
      <h2>URL Scanner</h2>
      <p className="subtitle">
        Analyse a link before anything opens it. Nothing is downloaded or executed, and no
        credentials are ever submitted to the destination.
      </p>

      <Card>
        <div className="field">
          <label htmlFor="url">Link to check</label>
          <input
            id="url"
            value={url}
            placeholder="https://example.com/path"
            onChange={(e) => {
              setUrl(e.target.value);
              setRejected(null);
              validate.reset();
            }}
            onBlur={() => url.trim() && validate.mutate(url.trim())}
          />
        </div>

        {validate.data?.ok === false && (
          <div className="warn-box err" style={{ marginBottom: 10 }}>
            Rejected before any request was made: {validate.data.reason}
          </div>
        )}
        {validate.data?.ok && (
          <div className="note-box" style={{ marginBottom: 10 }}>
            Will scan <code>{validate.data.normalised_url}</code>
            {validate.data.warnings?.length > 0 && (
              <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
                {validate.data.warnings.map((w: string) => <li key={w}>{w}</li>)}
              </ul>
            )}
          </div>
        )}
        {rejected && <div className="warn-box err" style={{ marginBottom: 10 }}>{rejected}</div>}

        <div className="row">
          <button className="primary" disabled={!url.trim() || scan.isPending}
                  onClick={() => scan.mutate(url.trim())}>
            {scan.isPending ? "Scanning…" : "Scan link"}
          </button>
          <a className="btn" href={`/gateway?u=${encodeURIComponent(url)}`}
             target="_blank" rel="noreferrer">
            Open in gateway
          </a>
        </div>
      </Card>

      {scan.data && (
        <div style={{ marginTop: 16 }}>
          <Card title="Latest result">
            <ScoreBlock
              score={scan.data.risk.score}
              band={scan.data.risk.band}
              confidence={scan.data.risk.confidence}
              coverage={scan.data.risk.evidence_coverage}
            />
            <Link to={`/scans/${scan.data.scan_id}`}>Open full result →</Link>
          </Card>
        </div>
      )}

      <div style={{ marginTop: 16 }}>
        <Card title="Recent scans">
          {history.isLoading ? (
            <Loading />
          ) : !history.data?.items?.length ? (
            <Empty>No scans yet.</Empty>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>When</th><th>Domain</th><th>Score</th><th>Band</th><th>Gateway</th></tr>
                </thead>
                <tbody>
                  {history.data.items.map((s) => (
                    <tr key={s.id}>
                      <td className="faint"><TimeAgo at={s.created_at} /></td>
                      <td><Link to={`/scans/${s.id}`}>{s.domain}</Link></td>
                      <td className="mono">{s.risk_band === "UNKNOWN" ? "—" : s.risk_score}</td>
                      <td><Badge value={s.risk_band} /></td>
                      <td className="faint">{s.gateway_action === "NONE" ? "—" : s.gateway_action}</td>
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
