import type { ReactNode } from "react";
import type { RiskBand, Severity, Signal } from "@/types";

export function Card({ title, children, actions }: {
  title?: string; children: ReactNode; actions?: ReactNode;
}) {
  return (
    <div className="card">
      {(title || actions) && (
        <div className="row" style={{ marginBottom: 10 }}>
          {title && <h3 style={{ margin: 0 }}>{title}</h3>}
          <div className="spacer" />
          {actions}
        </div>
      )}
      {children}
    </div>
  );
}

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return (
    <div className="card">
      <div className="stat-label">{label}</div>
      <div className="stat">{value}</div>
      {hint && <div className="faint">{hint}</div>}
    </div>
  );
}

export function Badge({ value }: { value: RiskBand | Severity | string }) {
  return <span className={`badge ${value}`}>{value}</span>;
}

/** Never renders a number for UNKNOWN: the band means "no assertion", not "zero". */
export function ScoreBlock({ score, band, confidence, coverage, version }: {
  score: number | null; band: RiskBand; confidence: number; coverage?: number; version?: string;
}) {
  const colour = `var(--${band.toLowerCase()})`;
  return (
    <div className="score-ring">
      <div className="score-num" style={{ color: colour }}>
        {band === "UNKNOWN" || score === null ? "—" : score}
      </div>
      <div>
        <Badge value={band} />
        <div className="faint" style={{ marginTop: 4 }}>
          confidence {confidence.toFixed(2)}
          {coverage !== undefined && ` · coverage ${coverage.toFixed(2)}`}
          {version && ` · ${version}`}
        </div>
      </div>
    </div>
  );
}

export function Empty({ children = "Nothing here yet." }: { children?: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function Loading({ label = "Loading…" }: { label?: string }) {
  return <div className="empty">{label}</div>;
}

export function ErrorBox({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : String(error);
  return <div className="warn-box err">{message}</div>;
}

export function Uncertain({ children }: { children: ReactNode }) {
  return <div className="note-box">{children}</div>;
}

export function TimeAgo({ at }: { at: string }) {
  const then = new Date(at).getTime();
  const diff = Math.max(0, Date.now() - then) / 1000;
  const text =
    diff < 60 ? `${Math.floor(diff)}s ago`
    : diff < 3600 ? `${Math.floor(diff / 60)}m ago`
    : diff < 86400 ? `${Math.floor(diff / 3600)}h ago`
    : `${Math.floor(diff / 86400)}d ago`;
  return <span title={new Date(at).toISOString()}>{text}</span>;
}

export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = n;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

/** The scoring ledger, exactly as stored. Untriggered rows are kept visible so
 *  "not evidence" is distinguishable from "not checked". */
export function SignalLedger({ signals }: { signals: Signal[] }) {
  if (!signals.length) return <Empty>No signals recorded.</Empty>;
  const triggered = signals.filter((s) => s.triggered);
  const unavailable = signals.filter((s) => !s.data_available);
  const quiet = signals.filter((s) => s.data_available && !s.triggered);

  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Signal</th><th>Observed</th><th>Threshold</th><th>Weight</th><th>Contribution</th>
          </tr>
        </thead>
        <tbody>
          {triggered.map((s) => (
            <tr key={s.id || s.code}>
              <td>
                <code>{s.code}</code>
                <div className="faint">{s.label}</div>
              </td>
              <td className="mono">{s.observed_value ?? "—"}</td>
              <td className="mono faint">{s.threshold_value ?? "—"}</td>
              <td className="mono faint">{s.weight}</td>
              <td className="mono" style={{ color: "var(--high)" }}>
                +{s.contribution.toFixed(1)}
              </td>
            </tr>
          ))}
          {unavailable.map((s) => (
            <tr key={`u-${s.id || s.code}`} style={{ opacity: 0.6 }}>
              <td>
                <code>{s.code}</code>
                <div className="faint">not checked — {s.source} unavailable</div>
              </td>
              <td colSpan={4} className="faint">
                excluded from the score and from evidence coverage
              </td>
            </tr>
          ))}
          {quiet.length > 0 && (
            <tr>
              <td colSpan={5} className="faint">
                {quiet.length} further signal(s) evaluated and did not fire.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

export function EvidenceRefs({ refs }: { refs: { type: string; id: string; code?: string | null }[] }) {
  if (!refs?.length) return <div className="faint">No evidence cited.</div>;
  return (
    <div className="pill-row">
      {refs.map((r, i) => (
        <span className="tag mono" key={`${r.type}-${r.id}-${i}`}>
          {r.type}:{r.id.slice(0, 8)}
          {r.code ? ` · ${r.code}` : ""}
        </span>
      ))}
    </div>
  );
}
