import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Badge, Loading } from "@/components/ui";

/** The interstitial. Public by design — it must render for anyone who clicks a
 *  wrapped link, signed in or not. The server never navigates on the user's
 *  behalf: PROCEED returns the destination and the browser goes there itself. */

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
}

export default function Gateway() {
  const [params] = useSearchParams();
  const target = params.get("u") ?? "";
  const [data, setData] = useState<GatewayPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [decided, setDecided] = useState<string | null>(null);
  const [typed, setTyped] = useState("");

  useEffect(() => {
    if (!target) {
      setError("No link supplied.");
      return;
    }
    fetch(`/api/v1/gateway?u=${encodeURIComponent(target)}`)
      .then(async (r) => {
        const body = await r.json();
        if (!r.ok) throw new Error(body.detail ?? "This link could not be checked.");
        return body;
      })
      .then(setData)
      .catch((e) => setError(e.message));
  }, [target]);

  async function decide(action: "BACK" | "PROCEED") {
    if (!data) return;
    const res = await fetch("/api/v1/gateway/decision", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scan_id: data.scan_id, action, token: data.token }),
    });
    const body = await res.json();
    setDecided(action);
    if (action === "BACK") {
      history.length > 1 ? history.back() : window.close();
      return;
    }
    if (body.destination) window.location.href = body.destination;
  }

  if (error) {
    return (
      <div className="gateway">
        <div className="gateway-card CRITICAL">
          <Badge value="UNKNOWN" />
          <div className="gateway-headline">This link could not be checked</div>
          <p className="muted">{error}</p>
          <div className="gateway-actions">
            <button className="primary" onClick={() => history.back()}>Go back</button>
          </div>
        </div>
      </div>
    );
  }

  if (!data) return <div className="gateway"><Loading label="Checking this link…" /></div>;

  const { band } = data.risk;
  const needsTyped = data.policy.confirm === "typed";
  const canProceed = !needsTyped || typed.trim().toUpperCase() === "CONTINUE";

  return (
    <div className="gateway">
      <div className={`gateway-card ${band}`}>
        <div className="row">
          <Badge value={band} />
          <span className="faint">
            {band === "UNKNOWN"
              ? "not assessable"
              : `${data.risk.score}/100 · confidence ${data.risk.confidence.toFixed(2)}`}
          </span>
        </div>

        <div className="gateway-headline">{data.policy.headline}</div>

        <div className="field">
          <label>Destination</label>
          <div className="destination">{data.destination}</div>
        </div>

        {data.categories.length > 0 && (
          <div className="field">
            <label>What we found</label>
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
            <label>Why</label>
            <ul style={{ margin: 0, paddingLeft: 18 }}>
              {data.reasons.map((r) => (
                <li key={r.code} className="muted">
                  {r.label} <span className="faint">(+{r.contribution.toFixed(1)})</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {band === "UNKNOWN" && (
          <div className="note-box">
            Not enough evidence was available to assess this link. That is not the same as
            it being safe — treat it with caution.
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
            Go back
          </button>
          <button
            className={data.policy.primary === "PROCEED" ? "primary" : "danger"}
            onClick={() => void decide("PROCEED")}
            disabled={decided !== null || !canProceed}
          >
            Proceed anyway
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
