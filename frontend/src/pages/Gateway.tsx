import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Badge } from "@/components/ui";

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
  unscannable_reason: string | null;
  anonymiser_note: string | null;
  token: string;
  source: string | null;
  device_label: string | null;
}

interface ExplanationPayload {
  analysis: "FULL" | "PARTIAL" | "INSUFFICIENT";
  analysis_note: string;
  threat_type: string | null;
  display_name: string | null;
  summary: string;
  matched_indicators: string[];
  recommendations: string[];
  source: string;
  dataset_version: string;
}

const CHECKLIST = [
  "URL structure & canonicalization",
  "Domain age & WHOIS inspection",
  "HTTPS / TLS certificate trust",
  "Redirect chain & entropy analysis",
  "Reputation & threat signals",
] as const;

const BAND_EMOJI: Record<string, string> = {
  LOW: "🟢", MEDIUM: "🟡", HIGH: "🔴", CRITICAL: "🚨", UNKNOWN: "⚪",
};

const BAND_RANK: Record<string, number> = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };
const WARN_THRESHOLD: Record<string, number> = { medium: 1, high: 2, critical: 3 };

function notifyExtension(type: string, payload: Record<string, unknown>) {
  window.postMessage({ source: "cybersentinel-ext", type, payload }, window.location.origin);
}

/** The extension carries the original URL in the fragment, because `?`, `&` and
 *  `=` inside a real destination would otherwise re-split the checkpoint's own
 *  query string and truncate it. The fragment never reaches the server, so this
 *  page reads it and forwards it to the API itself. A `?u=` query is still
 *  accepted so manually-pasted and base64 links keep working. */
function readTarget(search: URLSearchParams): string {
  const hash = window.location.hash.startsWith("#")
    ? window.location.hash.slice(1)
    : window.location.hash;
  if (hash.startsWith("u=")) {
    const raw = hash.slice(2);
    if (raw) return /^https?:\/\//i.test(raw) ? raw : safeDecode(raw);
  }
  return search.get("u") ?? "";
}

function safeDecode(raw: string): string {
  try {
    const once = decodeURIComponent(raw);
    if (/^https?:\/\//i.test(once)) return once;
  } catch {
    /* not percent-encoded */
  }
  return raw;
}

export default function Gateway() {
  const [params] = useSearchParams();
  const target = readTarget(params);
  const src = params.get("src");
  const dev = params.get("dev");
  const warn = params.get("warn");
  const [data, setData] = useState<GatewayPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [decided, setDecided] = useState<string | null>(null);
  const [checkStep, setCheckStep] = useState(0);
  const [explanation, setExplanation] = useState<ExplanationPayload | null>(null);
  const [showConfirmModal, setShowConfirmModal] = useState(false);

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
  }, [target, src, dev]);

  useEffect(() => {
    if (!data) return;
    let cancelled = false;
    fetch(`/api/v1/gateway/${data.scan_id}/explanation?token=${encodeURIComponent(data.token)}`)
      .then((r) => r.json())
      .then((body) => { if (!cancelled) setExplanation(body); })
      .catch(() => { if (!cancelled) setExplanation(null); });
    return () => { cancelled = true; };
  }, [data]);

  //: One primary threat only. The dataset's plain-language name is preferred;
  //: the raw classifier category is the fallback before the dataset replies.
  //: One primary threat, named by the local knowledge base. Null is a real
  //: answer — a low-risk or unclassifiable scan names no threat at all.
  const threatType = useMemo(() => explanation?.display_name ?? null, [explanation]);

  async function executeDecision(action: "BACK" | "PROCEED") {
    if (!data || decided) return;
    setDecided(action);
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
      if (action === "BACK") { history.length > 1 ? history.back() : window.close(); return; }
      setError("Could not reach CyberSentinel to record your decision. Please try again.");
      setDecided(null);
      return;
    }
    notifyExtension("decision", {
      domain: data.domain, action, destination: body.destination ?? null, risk: data.risk,
    });
    if (action === "BACK") {
      // Leaving the checkpoint is itself a navigation, so it would be
      // intercepted like any other link unless the extension has allowed the
      // return first. Wait for that acknowledgement before going back.
      await waitForExtension();
      history.length > 1 ? history.back() : window.close();
      return;
    }
    if (body.destination) await navigateApproved(body.destination);
  }

  /** Resolve once the extension confirms it has acted on the decision, or
   *  immediately when no extension is present (a manually-opened checkpoint,
   *  where nothing will ever answer). */
  function waitForExtension(timeoutMs = 1500): Promise<void> {
    const present =
      document.documentElement.getAttribute("data-cybersentinel-active") === "true";
    if (!present) return Promise.resolve();
    return new Promise((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        window.removeEventListener("message", onAck);
        resolve();
      };
      const onAck = (event: MessageEvent) => {
        if (event.source !== window || event.origin !== window.location.origin) return;
        if (event.data?.source !== "cybersentinel-page") return;
        if (event.data.type !== "decision_ack") return;
        done();
      };
      window.addEventListener("message", onAck);
      setTimeout(done, timeoutMs); // never trap the user on the checkpoint
    });
  }

  /** When the extension is installed it performs the approved navigation itself,
   *  because the one-time allow-rule must be committed *before* the request is
   *  issued — otherwise interception fires again and the user bounces straight
   *  back here. We wait briefly for it to acknowledge; without an extension
   *  (a manually-pasted link) nothing answers and this page navigates normally. */
  function navigateApproved(destination: string): Promise<void> {
    return new Promise((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        window.removeEventListener("message", onAck);
        resolve();
      };
      const onAck = (event: MessageEvent) => {
        if (event.source !== window || event.origin !== window.location.origin) return;
        if (event.data?.source !== "cybersentinel-page") return;
        if (event.data.type !== "decision_ack") return;
        done();
        // replace(), not assign(): this overwrites the checkpoint's own history
        // entry so it cannot be navigated back into. Using assign() would leave
        // the checkpoint in the back stack and pressing Back would re-open it.
        window.location.replace(destination);
      };
      window.addEventListener("message", onAck);

      // With the extension installed the worker owns the navigation: it must
      // commit the one-time allow-rule before the request goes out, and a
      // competing navigation from this page would race that rule and bounce
      // straight back here. Only navigate ourselves when no extension is
      // present (a manually-opened checkpoint), where nothing will answer.
      const extensionPresent =
        document.documentElement.getAttribute("data-cybersentinel-active") === "true";
      if (!extensionPresent) {
        setTimeout(() => {
          if (settled) return;
          done();
          window.location.replace(destination);
        }, 400);
      }
    });
  }

  function handleProceedClick() {
    if (data?.risk.band === "CRITICAL") {
      setShowConfirmModal(true);
    } else {
      void executeDecision("PROCEED");
    }
  }

  // No automatic proceeding, at any risk band. The checkpoint always waits for
  // an explicit human decision — a link the engine scored LOW is still a link
  // the user never consciously approved.
  if (error) {
    return (
      <div className="gateway">
        <div className="gateway-card CRITICAL" style={{ maxWidth: 540 }}>
          <Badge value="UNKNOWN" />
          <div className="gateway-headline" style={{ fontSize: 20, marginTop: 12 }}>This link could not be checked</div>
          <p className="muted">{error}</p>
          <p className="faint">
            CyberSentinel could not complete a security assessment. Treat this destination with caution before opening.
          </p>
          <div className="gateway-actions">
            <button className="primary" onClick={() => history.back()}>← Go back</button>
          </div>
        </div>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="gateway">
        <div className="gateway-card" style={{ maxWidth: 540, padding: 32 }}>
          <div className="row" style={{ marginBottom: 16 }}>
            <span style={{ fontSize: 28 }}>🛡️</span>
            <div>
              <strong style={{ fontSize: 18, color: "#38bdf8" }}>CyberSentinel</strong>
              <div className="faint">Automated Link Protection Engine</div>
            </div>
          </div>
          <div className="gateway-headline" style={{ fontSize: 22, color: "#f8fafc" }}>Checking this link…</div>
          <p className="muted" style={{ marginBottom: 16 }}>We are inspecting this link before allowing navigation to proceed.</p>

          <div className="destination" style={{ marginBottom: 20, wordBreak: "break-all", background: "#0f172a", padding: "12px 14px", borderRadius: 8, border: "1px solid #1e293b", fontFamily: "monospace" }}>
            {target ? decodeUrlLoosely(target) : ""}
          </div>

          <ul style={{ margin: 0, paddingLeft: 0, listStyle: "none", lineHeight: 1.8 }}>
            {CHECKLIST.map((label, i) => (
              <li key={label} style={{ color: i <= checkStep ? "#38bdf8" : "#64748b", fontWeight: i <= checkStep ? 500 : 400 }}>
                {i < checkStep ? "✓" : i === checkStep ? "⟳" : "○"} {label}
              </li>
            ))}
          </ul>
          <p className="faint" style={{ marginTop: 20 }}>Please wait while security parameters are evaluated…</p>
        </div>
      </div>
    );
  }

  const { band, score } = data.risk;

  // The configured warning level is surfaced as context, never used to skip
  // this page — see the no-auto-proceed note above.
  const belowWarningLevel =
    !!warn && warn in WARN_THRESHOLD && band !== "UNKNOWN" &&
    BAND_RANK[band] < WARN_THRESHOLD[warn];

  return (
    <div className="gateway">
      <div className={`gateway-card ${band}`} style={{ maxWidth: 560, padding: 32, position: "relative" }}>
        <div className="row" style={{ marginBottom: 16, justifyContent: "space-between" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span style={{ fontSize: 24 }}>{BAND_EMOJI[band] ?? "⚪"}</span>
            <span style={{ fontSize: 18, fontWeight: 800, letterSpacing: "-0.5px" }}>
              {band === "LOW" && "LOW RISK"}
              {band === "MEDIUM" && "MEDIUM RISK"}
              {band === "HIGH" && "HIGH RISK"}
              {band === "CRITICAL" && "CRITICAL RISK"}
              {band === "UNKNOWN" && "UNKNOWN"}
            </span>
          </div>
          <Badge value={band} />
        </div>

        <div style={{ background: "rgba(15, 23, 42, 0.6)", padding: "16px 20px", borderRadius: 10, border: "1px solid rgba(255,255,255,0.1)", marginBottom: 20, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <div className="faint" style={{ fontSize: 11, textTransform: "uppercase" }}>Deterministic Risk Score</div>
            <div style={{ fontSize: 28, fontWeight: 800, color: band === "CRITICAL" ? "#ef4444" : band === "HIGH" ? "#f97316" : band === "MEDIUM" ? "#eab308" : band === "LOW" ? "#22c55e" : "#94a3b8" }}>
              {score != null ? `${score} / 100` : "Not Available"}
            </div>
          </div>
          {threatType && (
            <div style={{ textAlign: "right" }}>
              <div className="faint" style={{ fontSize: 11, textTransform: "uppercase" }}>Possible Threat</div>
              <div style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc" }}>
                {threatType}
              </div>
            </div>
          )}
        </div>

        <div className="field" style={{ marginBottom: 16 }}>
          <label>Destination</label>
          <div className="destination" style={{ wordBreak: "break-all", background: "#0f172a", padding: "10px 14px", borderRadius: 6, border: "1px solid #1e293b", fontFamily: "monospace", fontSize: 13 }}>
            {data.destination}
          </div>
        </div>

        {data.categories.length > 0 && (
          <div className="field" style={{ marginBottom: 16 }}>
            <label>Why is this risky?</label>
            {data.categories.map((c) => (
              <div key={c.category} className="warn-box" style={{ marginBottom: 8, background: "rgba(239, 68, 68, 0.1)", borderColor: "rgba(239, 68, 68, 0.3)" }}>
                <strong style={{ color: "#f8fafc" }}>• {c.title}</strong>
                <div className="faint" style={{ marginTop: 2 }}>{c.summary}</div>
              </div>
            ))}
          </div>
        )}

        {!explanation?.matched_indicators.length && data.reasons.length > 0 && (
          <div className="field" style={{ marginBottom: 16 }}>
            <label>Security Evidence Signals</label>
            <ul style={{ margin: 0, paddingLeft: 18 }}>
              {data.reasons.map((r) => (
                <li key={r.code} className="muted" style={{ marginBottom: 4 }}>
                  {r.label} <span className="faint">(+{r.contribution.toFixed(1)} pts)</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {!explanation && band === "LOW" && (
          <div className="note-box" style={{ marginBottom: 20, background: "rgba(34, 197, 94, 0.1)", borderColor: "rgba(34, 197, 94, 0.3)" }}>
            ✓ <strong>Recommendation:</strong> This link appears low risk based on the available security evidence.
          </div>
        )}

        {!explanation && band === "MEDIUM" && (
          <div className="note-box" style={{ marginBottom: 20, background: "rgba(234, 179, 8, 0.1)", borderColor: "rgba(234, 179, 8, 0.3)" }}>
            ⚠️ <strong>Recommendation:</strong> Verify the destination domain before continuing.
          </div>
        )}

        {!explanation && (band === "HIGH" || band === "CRITICAL") && (
          <div className="note-box" style={{ marginBottom: 20, background: "rgba(239, 68, 68, 0.15)", borderColor: "rgba(239, 68, 68, 0.4)" }}>
            🚫 <strong>Recommendation:</strong> Do not enter passwords, payment information, or sensitive corporate credentials.
          </div>
        )}

        {band === "UNKNOWN" && (
          <div className="note-box" style={{ marginBottom: 20, background: "#1e293b", borderColor: "#334155" }}>
            <div style={{ marginBottom: data.unscannable_reason ? 8 : 0 }}>
              ⚪ <strong>Why can&rsquo;t it be checked?</strong>{" "}
              {data.unscannable_reason
                ?? "CyberSentinel could not collect enough reliable evidence to assess this destination."}
            </div>
            <div>
              <strong>Recommendation:</strong> CyberSentinel could not verify this destination.
              Continue only if you recognise and trust it.
            </div>
          </div>
        )}

        {explanation && explanation.matched_indicators.length > 0 && (
          <div className="field" style={{ marginBottom: 16 }}>
            <label>Why was it flagged?</label>
            <ul style={{ margin: 0, paddingLeft: 18 }}>
              {explanation.matched_indicators.map((r) => (
                <li key={r} className="muted" style={{ marginBottom: 4 }}>{r}</li>
              ))}
            </ul>
          </div>
        )}

        {explanation?.analysis === "PARTIAL" && (
          <div className="faint" style={{ marginBottom: 12 }}>
            Partial analysis — {explanation.analysis_note}
          </div>
        )}

        {band !== "UNKNOWN" && explanation && explanation.recommendations.length > 0 && (
          <div className="field" style={{ marginBottom: 16 }}>
            <label>What to do</label>
            <div className="note-box">{explanation.recommendations[0]}</div>
          </div>
        )}

        <div className="gateway-actions" style={{ marginTop: 24, gap: 12 }}>
          <button
            className={(band === "HIGH" || band === "CRITICAL" || band === "MEDIUM") ? "primary" : ""}
            onClick={() => void executeDecision("BACK")}
            disabled={decided !== null}
            style={{ flex: 1, padding: "12px 20px", fontSize: 14, fontWeight: 700 }}
          >
            ← GO BACK
          </button>
          <button
            className={(band === "HIGH" || band === "CRITICAL") ? "danger" : "ghost"}
            onClick={handleProceedClick}
            disabled={decided !== null}
            style={{ flex: 1, padding: "12px 20px", fontSize: 14 }}
          >
            {band === "LOW" || band === "MEDIUM" ? "PROCEED →" : "PROCEED ANYWAY →"}
          </button>
        </div>

        {belowWarningLevel && (
          <div className="faint" style={{ marginTop: 12, textAlign: "center", fontSize: 11 }}>
            This link scored below your “{warn}” warning level, but CyberSentinel still
            requires an explicit decision before opening it.
          </div>
        )}

        <div className="faint" style={{ marginTop: 16, textAlign: "center", fontSize: 11 }}>
          Your decision is logged in the audit trail. Destination opens directly in your browser.
        </div>
      </div>

      {showConfirmModal && (
        <div style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,0.85)", display: "flex", justifyContent: "center", alignItems: "center", zIndex: 9999 }}>
          <div style={{ background: "#0f172a", border: "2px solid #ef4444", borderRadius: 12, padding: 28, maxWidth: 440, width: "90%", color: "#f8fafc" }}>
            <div style={{ fontSize: 32, marginBottom: 12 }}>🚨</div>
            <h3 style={{ margin: "0 0 10px", color: "#ef4444" }}>Are you sure you want to continue?</h3>
            <p className="muted" style={{ fontSize: 13, marginBottom: 20 }}>
              CyberSentinel scored this link {data.risk.score ?? "—"}/100 (CRITICAL)
              {threatType ? `, consistent with possible ${threatType.toLowerCase()}` : ""}.
              Do not enter passwords or payment details if you continue.
            </p>
            <div style={{ display: "flex", gap: 12, justifyContent: "flex-end" }}>
              <button className="ghost" onClick={() => setShowConfirmModal(false)}>Cancel & Return</button>
              <button className="danger" onClick={() => { setShowConfirmModal(false); void executeDecision("PROCEED"); }}>
                Continue Anyway
              </button>
            </div>
          </div>
        </div>
      )}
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
