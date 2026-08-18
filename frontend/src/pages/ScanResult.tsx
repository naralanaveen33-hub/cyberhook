import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router-dom";
import { api } from "@/api/client";
import {
  Badge, Card, Empty, ErrorBox, EvidenceRefs, Loading, ScoreBlock, SignalLedger, Uncertain,
} from "@/components/ui";
import { useWsEvent } from "@/hooks/useWebSocket";
import { useAuth } from "@/store/auth";
import type { Analysis, ScanResult as Scan } from "@/types";

export default function ScanResult() {
  const { scanId } = useParams();
  const qc = useQueryClient();
  const { atLeast } = useAuth();
  const [tab, setTab] = useState<"summary" | "ledger" | "redirects" | "features">("summary");

  const scan = useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => api.get<Scan>(`/scans/${scanId}`),
    enabled: !!scanId,
  });

  const analysis = useQuery({
    queryKey: ["scan", scanId, "analysis"],
    queryFn: () => api.get<Analysis>(`/scans/${scanId}/analysis`),
    enabled: !!scanId,
    retry: false,
  });

  const explain = useMutation({
    mutationFn: () => api.post<Analysis>(`/scans/${scanId}/analysis`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["scan", scanId, "analysis"] }),
  });

  // The deterministic verdict is already on screen; the explanation lands later.
  useWsEvent(["AI_ANALYSIS_READY", "AI_ANALYSIS_FAILED"], (frame) => {
    if (frame.data?.subject_id === scanId) {
      qc.invalidateQueries({ queryKey: ["scan", scanId, "analysis"] });
    }
  });

  if (scan.isLoading) return <Loading />;
  if (scan.error) return <ErrorBox error={scan.error} />;
  const s = scan.data!;

  return (
    <>
      <h2>{s.domain}</h2>
      <p className="subtitle mono">{s.url}</p>

      <div className="grid cols-2">
        <Card title="Verdict">
          <ScoreBlock
            score={s.risk.score}
            band={s.risk.band}
            confidence={s.risk.confidence}
            coverage={s.risk.evidence_coverage}
            version={s.risk.scoring_version}
          />
          {s.risk.band === "UNKNOWN" && (
            <Uncertain>
              Evidence coverage was below the threshold required to assert a risk band.
              This is not a statement that the link is safe.
            </Uncertain>
          )}
          <div className="pill-row" style={{ marginTop: 12 }}>
            {s.categories.map((c) => (
              <span key={c.category} className={`badge ${c.severity}`}>
                {c.category} · {(c.confidence * 100).toFixed(0)}%
              </span>
            ))}
          </div>
          {s.error_detail && (
            <div className="warn-box" style={{ marginTop: 12 }}>
              Fetch note: {s.error_detail}
            </div>
          )}
        </Card>

        <Card title="Request facts">
          <table>
            <tbody>
              <tr><td className="faint">Final URL</td><td className="mono">{s.final_url ?? "—"}</td></tr>
              <tr><td className="faint">HTTP status</td><td className="mono">{s.http_status ?? "—"}</td></tr>
              <tr><td className="faint">Redirects</td><td className="mono">{s.redirect_count}</td></tr>
              <tr><td className="faint">Duration</td><td className="mono">{s.duration_ms ?? "—"} ms</td></tr>
              <tr><td className="faint">Registered domain</td><td className="mono">{s.registered_domain ?? "—"}</td></tr>
            </tbody>
          </table>
          {s.unavailable.length > 0 && (
            <div className="note-box" style={{ marginTop: 10 }}>
              <strong>Not verified:</strong> {s.unavailable.join(", ")}
            </div>
          )}
        </Card>
      </div>

      <div style={{ marginTop: 16 }}>
        <Card
          title="AI explanation"
          actions={
            atLeast("analyst") && (
              <button onClick={() => explain.mutate()} disabled={explain.isPending}>
                {explain.isPending ? "Generating…" : "Regenerate"}
              </button>
            )
          }
        >
          {analysis.isLoading ? (
            <Loading label="Waiting for the explanation…" />
          ) : analysis.error || !analysis.data ? (
            <Empty>
              No explanation yet. The verdict above is produced by the deterministic scoring
              engine and does not depend on the AI layer.
            </Empty>
          ) : (
            <AnalysisView analysis={analysis.data} />
          )}
        </Card>
      </div>

      <div style={{ marginTop: 16 }}>
        <div className="tabs">
          {(["summary", "ledger", "redirects", "features"] as const).map((t) => (
            <button key={t} className={tab === t ? "active" : ""} onClick={() => setTab(t)}>
              {t === "ledger" ? "Signal ledger" : t[0].toUpperCase() + t.slice(1)}
            </button>
          ))}
        </div>

        {tab === "summary" && (
          <Card title="Top contributing signals">
            {!s.top_signals.length ? <Empty>No signals fired.</Empty> : (
              <table>
                <thead><tr><th>Signal</th><th>Observed</th><th>Contribution</th></tr></thead>
                <tbody>
                  {s.top_signals.map((sig) => (
                    <tr key={sig.code}>
                      <td><code>{sig.code}</code><div className="faint">{sig.label}</div></td>
                      <td className="mono">{sig.observed_value ?? "—"}</td>
                      <td className="mono" style={{ color: "var(--high)" }}>
                        +{sig.contribution.toFixed(1)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
        )}

        {tab === "ledger" && (
          <Card title={`Full ledger (${s.signals?.length ?? 0} signals evaluated)`}>
            <SignalLedger signals={s.signals ?? []} />
          </Card>
        )}

        {tab === "redirects" && (
          <Card title="Redirect chain">
            {!s.redirect_chain?.length ? <Empty>No redirects.</Empty> : (
              <table>
                <thead><tr><th>#</th><th>URL</th><th>Status</th><th>IP</th><th>TLS</th><th>Cross-domain</th></tr></thead>
                <tbody>
                  {s.redirect_chain.map((h) => (
                    <tr key={h.n}>
                      <td className="mono">{h.n}</td>
                      <td className="mono" style={{ maxWidth: 340, wordBreak: "break-all" }}>{h.url}</td>
                      <td className="mono">{h.status ?? h.error ?? "—"}</td>
                      <td className="mono faint">{h.host_ip ?? "—"}</td>
                      <td>{h.tls ? "yes" : <span className="err">no</span>}</td>
                      <td>{h.cross_domain ? <Badge value="MEDIUM" /> : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
        )}

        {tab === "features" && (
          <Card title="Extracted features">
            <pre>{JSON.stringify(s.features ?? {}, null, 2)}</pre>
          </Card>
        )}
      </div>
    </>
  );
}

export function AnalysisView({ analysis }: { analysis: Analysis }) {
  return (
    <>
      {analysis.is_fallback && (
        <div className="warn-box" style={{ marginBottom: 12 }}>
          This summary was generated deterministically from stored evidence — the AI layer was
          unavailable or its output failed grounding verification. It is not an AI assessment.
          {analysis.grounding_notes && (
            <div className="faint" style={{ marginTop: 4 }}>{analysis.grounding_notes}</div>
          )}
        </div>
      )}

      <div className="field">
        <label>Simple explanation</label>
        <p style={{ margin: 0 }}>{analysis.simple_explanation}</p>
      </div>

      <div className="field">
        <label>Technical details</label>
        <pre>{analysis.technical_details}</pre>
      </div>

      <div className="field">
        <label>Evidence cited</label>
        <EvidenceRefs refs={analysis.evidence_refs} />
      </div>

      {analysis.unavailable?.length > 0 && (
        <div className="note-box">Not verified: {analysis.unavailable.join(", ")}</div>
      )}

      <div className="row faint" style={{ marginTop: 10 }}>
        <span>uncertainty: {analysis.uncertainty_level}</span>
        <span>·</span>
        <span>{analysis.model_name}</span>
        <span>·</span>
        <span>grounding {analysis.grounding_passed ? "passed" : "failed"}</span>
        {analysis.tool_calls?.length > 0 && (
          <>
            <span>·</span>
            <span>{analysis.tool_calls.length} tool call(s)</span>
          </>
        )}
        {(analysis.input_tokens || analysis.output_tokens) && (
          <>
            <span>·</span>
            <span>
              {analysis.input_tokens ?? 0} in / {analysis.output_tokens ?? 0} out
            </span>
          </>
        )}
      </div>

      {analysis.tool_calls?.length > 0 && (
        <details style={{ marginTop: 8 }}>
          <summary className="faint">Tool trace</summary>
          <table style={{ marginTop: 6 }}>
            <thead><tr><th>Tool</th><th>Duration</th><th>Result</th></tr></thead>
            <tbody>
              {analysis.tool_calls.map((c, i) => (
                <tr key={i}>
                  <td className="mono">{c.tool}</td>
                  <td className="mono faint">{c.duration_ms} ms</td>
                  <td>{c.ok ? "ok" : <span className="err">{c.error ?? "failed"}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
    </>
  );
}
