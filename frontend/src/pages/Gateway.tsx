import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Badge } from "@/components/ui";

/** The interstitial. Public by design — it must render for anyone who clicks a
 *  wrapped link, signed in or not. The server never navigates on the user's
 *  behalf: PROCEED returns the destination and the browser goes there itself.
 *
 *  Reached two ways: pasted into the manual Scanner, or as the redirect target
 *  of the CyberSentinel browser extension (`?src=extension`). The `warn` param
 *  lets the extension's "warning level" setting skip the pause for bands it
 *  doesn't care about — everything is still scanned and audited either way. */

interface GatewayPayload {
  scan_id: string;
  url: string;
  destination: string;
  domain: string;
  risk: { score: number | null; band: string; confidence: number; evidence_coverage: number };
  policy: { primary: string; confirm: string; headline: string };
  reasons: { code: string; label: string; contribution: number }[];
  categories: { category: string; severity: string; title: string; summary: string }[];
  unavailable: string[];
  anonymiser_note: string | null;
  token: string;
  source: string | null;
  device_label: string | null;
}

interface ExplanationPayload {
  status: "ready" | "fallback" | "insufficient_evidence" | "unavailable" | "pending";
  explanation: string | null;
  confidence: string;
  ai_generated: boolean;
  grounding_passed?: boolean;
}

const CHECKLIST = [
  "URL structure",
  "Domain analysis",
  "HTTPS / TLS",
  "Redirect analysis",
  "Reputation analysis",
  "AI threat analysis",
] as const;

const BAND_EMOJI: Record<string, string> = {
  LOW: "🟢", MEDIUM: "🟠", HIGH: "🟠", CRITICAL: "🔴", UNKNOWN: "⚪",
};

//: Rank used to decide whether "warn" (the extension's warning-level setting)
//: lets a band skip the pause. UNKNOWN always pauses — insufficient evidence
//: is never treated as safe.
const BAND_RANK: Record<string, number> = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };
const WARN_THRESHOLD: Record<string, number> = { medium: 1, high: 2, critical: 3 };

//: Best-effort relay to the CyberSentinel extension's content script, if present.
//: A no-op in every other context (manual scans, no extension installed).
function notifyExtension(type: string, payload: Record<string, unknown>) {
  window.postMessage({ source: "cybersentinel-ext", type, payload }, window.location.origin);
}

export default function Gateway() {
  const [params] = useSearchParams();
  const target = params.get("u") ?? "";
  const src = params.get("src");
  const dev = params.get("dev");
  const warn = params.get("warn"); // "medium" | "high" | "critical" — set by the extension
  const [data, setData] = useState<GatewayPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [decided, setDecided] = useState<string | null>(null);
  const [typed, setTyped] = useState("");
  const [checkStep, setCheckStep] = useState(0);
  const [explanation, setExplanation] = useState<ExplanationPayload | null>(null);

  useEffect(() => {
    if (!target) {
      setError("No link supplied.");
      return;
    }
    const tick = setInterval(() => setCheckStep((n) => Math.min(n + 1, CHECKLIST.length - 1)), 350);
    const qs = new URLSearchParams({ u: target });
    if (src) qs.set("src", src);
    if (dev) qs.set("dev", dev);
    fetch(`/api/v1/gateway?${qs.toString()}`)
      .then(async (r) => {
        const body = await r.json();
        if (!r.ok) throw new Error(body.detail ?? "This link could not be checked.");
        return body;
      })
      .then((body: GatewayPayload) => {
        setData(body);
        notifyExtension("scan_result", {
          domain: body.domain, destination: body.destination, risk: body.risk,
          categories: body.categories,
        });
      })
      .catch((e) => setError(e.message || "This link could not be checked."))
      .finally(() => clearInterval(tick));
    return () => clearInterval(tick);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target]);

  // The AI explanation is a separate, best-effort round trip against the
  // gateway-scoped endpoint — it never blocks or delays the verdict above.
  useEffect(() => {
    if (!data) return;
    let cancelled = false;
    fetch(`/api/v1/gateway/${data.scan_id}/explanation?token=${encodeURIComponent(data.token)}`)
      .then((r) => r.json())
      .then((body) => { if (!cancelled) setExplanation(body); })
      .catch(() => { if (!cancelled) setExplanation({ status: "unavailable", explanation: null, confidence: "high", ai_generated: false }); });
    return () => { cancelled = true; };
  }, [data]);

  const threatType = useMemo(() => data?.categories[0]?.category ?? null, [data]);

  async function decide(action: "BACK" | "PROCEED") {
    if (!data || decided) return; // guards duplicate/double-click submissions
    setDecided(action); // optimistic lock — a second click cannot fire a second request
    let body: { destination?: string | null } = {};
    try {
      const res = await fetch("/api/v1/gateway/decision", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scan_id: data.scan_id, action, token: data.token, source: src, device_label: dev,
        }),
      });
      body = await res.json();
    } catch {
      // Backend unreachable on decision: BACK still works locally; PROCEED
      // cannot be honoured without a logged decision, so stay put and say so.
      if (action === "BACK") { history.length > 1 ? history.back() : window.close(); return; }
      setError("Could not reach CyberSentinel to record your decision. Please try again.");
      setDecided(null);
      return;
    }
    notifyExtension("decision", {
      domain: data.domain, action, destination: body.destination ?? null, risk: data.risk,
    });
    if (action === "BACK") {
      history.length > 1 ? history.back() : window.close();
      return;
    }
    if (body.destination) window.location.href = body.destination;
  }

  // Opt-in fast path: the extension's warning-level setting can say "don't pause
  // me for bands below X". Only fires once, only for a genuinely low-concern band,
  // and the scan + decision are still recorded exactly as if the user clicked.
  useEffect(() => {
    if (!data || decided) return;
    if (!warn || !(warn in WARN_THRESHOLD)) return;
    if (data.risk.band === "UNKNOWN") return;
    if (BAND_RANK[data.risk.band] >= WARN_THRESHOLD[warn]) return;
    if (data.policy.confirm !== "none") return;
    void decide("PROCEED");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, warn, decided]);

  if (error) {
    return (
      <div className="gateway">
        <div className="gateway-card CRITICAL">
          <Badge value="UNKNOWN" />
          <div className="gateway-headline">This link could not be checked</div>
          <p className="muted">{error}</p>
          <p className="faint">
            CyberSentinel could not complete an assessment. This is not the same as the link
            being safe — treat it with caution before opening it another way.
          </p>
          <div className="gateway-actions">
            <button className="primary" onClick={() => history.back()}>Go back</button>
          </div>
        </div>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="gateway">
        <div className="gateway-card">
          <div className="row">
            <span aria-hidden="true">🛡️</span>
            <strong>CYBERSENTINEL SECURITY CHECK</strong>
          </div>
          <div className="gateway-headline">Checking this link…</div>
          <div className="destination" style={{ marginBottom: 12 }}>{target ? decodeUrlLoosely(target) : ""}</div>
          <ul style={{ margin: 0, paddingLeft: 0, listStyle: "none" }}>
            {CHECKLIST.map((label, i) => (
              <li key={label} className={i <= checkStep ? "muted" : "faint"}>
                {i < checkStep ? "✓" : "⟳"} {label}
              </li>
            ))}
          </ul>
          <p className="faint" style={{ marginTop: 12 }}>Please wait…</p>
        </div>
      </div>
    );
  }

  const { band } = data.risk;
  const needsTyped = data.policy.confirm === "typed";
  const canProceed = !needsTyped || typed.trim().toUpperCase() === "CONTINUE";

  return (
    <div className="gateway">
      <div className={`gateway-card ${band}`}>
        <div className="row">
          <span style={{ fontSize: 20 }} aria-hidden="true">{BAND_EMOJI[band] ?? "⚪"}</span>
          <Badge value={band} />
          <span className="faint">
            {band === "UNKNOWN"
              ? "not assessable"
              : `Risk: ${data.risk.score}% · confidence ${data.risk.confidence.toFixed(2)}`}
          </span>
        </div>

        <div className="gateway-headline">{data.policy.headline}</div>

        {threatType && (
          <div className="field">
            <label>Possible threat</label>
            <div className="destination">{threatType.replace(/_/g, " ")}</div>
          </div>
        )}

        <div className="field">
          <label>Destination</label>
          <div className="destination">{data.destination}</div>
        </div>

        {data.categories.length > 0 && (
          <div className="field">
            <label>Why is this risky?</label>
            {data.categories.map((c) => (
              <div key={c.category} className="warn-box" style={{ marginBottom: 6 }}>
                <strong>{c.title}</strong>
                <div className="faint">{c.summary}</div>
              </div>
            ))}
          </div>
        )}

        {data.reasons.length > 0 && (
          <div className="field">
            <label>Evidence</label>
            <ul style={{ margin: 0, paddingLeft: 18 }}>
              {data.reasons.map((r) => (
                <li key={r.code} className="muted">
                  {r.label} <span className="faint">(+{r.contribution.toFixed(1)})</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {band === "LOW" && data.categories.length === 0 && (
          <p className="muted">No significant security indicators were found.</p>
        )}

        {band === "UNKNOWN" && (
          <div className="note-box">
            CyberSentinel could not collect enough reliable evidence to assess this link.
            That is not the same as it being safe. Recommendation: treat this link cautiously.
          </div>
        )}

        {(band === "HIGH" || band === "CRITICAL") && (
          <div className="note-box" style={{ marginTop: 8 }}>
            💡 Recommendation: do not enter passwords or payment information on this page.
          </div>
        )}

        {explanation && (
          <div className="field">
            <label>AI explanation{!explanation.ai_generated ? " (deterministic summary)" : ""}</label>
            {explanation.status === "pending" && <p className="faint">Still analysing — the verdict above already reflects the full deterministic scan.</p>}
            {explanation.status === "unavailable" && <p className="faint">AI explanation is unavailable on this deployment.</p>}
            {explanation.status === "insufficient_evidence" && (
              <div className="note-box">UNKNOWN / INSUFFICIENT EVIDENCE — not enough was observed about this link to explain further.</div>
            )}
            {(explanation.status === "ready" || explanation.status === "fallback") && explanation.explanation && (
              <div className="note-box">{explanation.explanation}</div>
            )}
          </div>
        )}

        {data.unavailable.length > 0 && (
          <div className="faint" style={{ marginTop: 8 }}>
            Not verified: {data.unavailable.join(", ")}
          </div>
        )}

        {data.anonymiser_note && (
          <div className="note-box" style={{ marginTop: 8 }}>{data.anonymiser_note}</div>
        )}

        {needsTyped && (
          <div className="field" style={{ marginTop: 16 }}>
            <label>Type CONTINUE to proceed anyway</label>
            <input value={typed} onChange={(e) => setTyped(e.target.value)} placeholder="CONTINUE" />
          </div>
        )}

        <div className="gateway-actions">
          <button
            className={data.policy.primary === "BACK" ? "primary" : ""}
            onClick={() => void decide("BACK")}
            disabled={decided !== null}
          >
            ← Go back
          </button>
          <button
            className={data.policy.primary === "PROCEED" ? "primary" : "danger"}
            onClick={() => void decide("PROCEED")}
            disabled={decided !== null || !canProceed}
          >
            {band === "LOW" ? "Proceed" : "Proceed anyway"}
          </button>
        </div>

        <div className="faint" style={{ marginTop: 14 }}>
          Your decision is recorded in the audit log. CyberSentinel does not open this link
          for you and never submits credentials on your behalf.
        </div>
      </div>
    </div>
  );
}

function decodeUrlLoosely(u: string): string {
  try {
    const padded = u + "=".repeat((4 - (u.length % 4)) % 4);
    return atob(padded.replace(/-/g, "+").replace(/_/g, "/"));
  } catch {
    return u;
  }
}
