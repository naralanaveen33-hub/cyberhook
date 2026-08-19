const DEFAULTS = { protectionOn: true, scanMode: "all", dashboardUrl: "http://localhost:8080" };

const REDIRECT_RULE_ID = 1; // must match lib.js

/** Protection is only reported ACTIVE when the interception rule is genuinely
 *  installed in Chrome — not merely because the popup rendered. */
async function interceptionArmed() {
  try {
    const rules = await chrome.declarativeNetRequest.getDynamicRules();
    return rules.some((r) => r.id === REDIRECT_RULE_ID);
  } catch {
    return null; // cannot determine
  }
}

async function render() {
  const { protectionOn, scanMode, dashboardUrl } = await chrome.storage.sync.get(DEFAULTS);
  const { lastScan, scanCount, threatCount } = await chrome.storage.local.get({
    lastScan: null,
    scanCount: 0,
    threatCount: 0,
  });

  const armed = await interceptionArmed();
  const dot = document.getElementById("dot");
  const statusText = document.getElementById("statusText");
  const badge = document.getElementById("statusBadge");

  let state, label;
  if (armed === null) {
    state = "unknown";
    label = "UNKNOWN";
  } else if (protectionOn && armed) {
    state = "on";
    label = "ACTIVE";
  } else if (protectionOn && !armed) {
    // Switched on in settings, but the rule is absent — protection is not real.
    state = "degraded";
    label = scanMode === "manual" ? "MANUAL" : "DEGRADED";
  } else {
    state = "off";
    label = "OFF";
  }
  dot.className = `dot ${state}`;
  badge.className = `status-badge ${state}`;
  statusText.textContent = label;

  document.getElementById("linksChecked").textContent = scanCount;
  document.getElementById("threatsDetected").textContent = threatCount;

  const lastDomain = document.getElementById("lastDomain");
  const lastRisk = document.getElementById("lastRisk");
  if (lastScan) {
    lastDomain.textContent = lastScan.domain;
    const band = lastScan.risk?.band ?? "UNKNOWN";
    const score = lastScan.risk?.score;
    lastRisk.textContent = score != null ? `${score}/100 ${band}` : band;
    lastRisk.className = `risk-badge ${band}`;
  } else {
    lastDomain.textContent = "No scans yet";
    lastRisk.textContent = "—";
    lastRisk.className = "risk-badge UNKNOWN";
  }

  document.getElementById("openDashboard").onclick = () => chrome.tabs.create({ url: dashboardUrl });
}

document.getElementById("toggleProtection").addEventListener("click", async () => {
  const { protectionOn } = await chrome.storage.sync.get(DEFAULTS);
  await chrome.storage.sync.set({ protectionOn: !protectionOn });
  // The worker rebuilds the rule on the storage change; re-render once it has.
  setTimeout(render, 150);
});

document.getElementById("openOptions").addEventListener("click", () => chrome.runtime.openOptionsPage());

render();
