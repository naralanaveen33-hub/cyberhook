// CyberSentinel Link Guard — background service worker.
//
// Intercepts top-level http(s) navigations *before* they load and redirects
// the tab to the CyberSentinel gateway interstitial instead. The destination
// only loads once the user explicitly chooses "Proceed anyway" there — this
// worker never fetches, scores, or opens the link itself.

const DEFAULTS = {
  protectionOn: true,
  scanMode: "all", // "all" | "suspicious" | "manual"
  warningLevel: "medium", // "medium" | "high" | "critical" — see Gateway.tsx WARN_THRESHOLD
  dashboardUrl: "http://localhost:8080",
  deviceLabel: null,
};

const CONTENT_SCRIPT_ID = "cybersentinel-gateway-relay";

async function getSettings() {
  const stored = await chrome.storage.sync.get(DEFAULTS);
  if (!stored.deviceLabel) {
    stored.deviceLabel = `Browser-${Math.random().toString(36).slice(2, 8)}`;
    await chrome.storage.sync.set({ deviceLabel: stored.deviceLabel });
  }
  return stored;
}

function b64url(str) {
  return btoa(unescape(encodeURIComponent(str)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function originOf(url) {
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

function isExempt(url, dashboardUrl) {
  const o = originOf(url);
  if (!o) return true;
  if (o === originOf(dashboardUrl)) return true; // never intercept the dashboard's own navigation
  if (!/^https?:$/.test(new URL(url).protocol)) return true;
  return false;
}

//: A deliberately simple client-side pre-filter for "suspicious links only"
//: mode — it only decides whether to bother the user, never a safety verdict.
//: ponytail: heuristic ceiling; the real verdict always comes from the backend.
function looksSuspicious(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return true;
  }
  const host = u.hostname;
  if (u.protocol === "http:") return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (host.includes("xn--")) return true;
  if ((host.match(/-/g) || []).length >= 3) return true;
  if (u.username) return true; // "user@host" trick
  if (/(login|verify|secure|account|password|update).*\./.test(host)) return true;
  return false;
}

async function allowOnce(tabId, url) {
  await chrome.storage.session.set({
    [`allow_${tabId}`]: { url, expiresAt: Date.now() + 20000 },
  });
}

async function consumeAllowance(tabId, url) {
  const key = `allow_${tabId}`;
  const entry = (await chrome.storage.session.get(key))[key];
  if (entry && entry.url === url && entry.expiresAt > Date.now()) {
    await chrome.storage.session.remove(key);
    return true;
  }
  return false;
}

async function registerGatewayRelay(dashboardUrl) {
  try {
    await chrome.scripting.unregisterContentScripts({ ids: [CONTENT_SCRIPT_ID] });
  } catch {
    // wasn't registered yet — fine
  }
  const origin = originOf(dashboardUrl);
  if (!origin) return;
  try {
    await chrome.scripting.registerContentScripts([
      {
        id: CONTENT_SCRIPT_ID,
        matches: [`${origin}/gateway*`],
        js: ["content-gateway.js"],
        runAt: "document_start",
      },
    ]);
  } catch {
    // Firefox/older Chrome without dynamic registration: the static manifest
    // entries for localhost:8080 / 127.0.0.1:8080 still cover the demo setup.
  }
}

chrome.runtime.onInstalled.addListener(async () => {
  const settings = await getSettings();
  await registerGatewayRelay(settings.dashboardUrl);
});
chrome.runtime.onStartup.addListener(async () => {
  const settings = await getSettings();
  await registerGatewayRelay(settings.dashboardUrl);
});
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "sync" && changes.dashboardUrl) {
    void registerGatewayRelay(changes.dashboardUrl.newValue);
  }
});

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return; // main frame only — never intercept iframes/subresources

  const settings = await getSettings();
  if (!settings.protectionOn) return;
  if (settings.scanMode === "manual") return;
  if (isExempt(details.url, settings.dashboardUrl)) return;

  if (await consumeAllowance(details.tabId, details.url)) return;

  if (settings.scanMode === "suspicious" && !looksSuspicious(details.url)) return;

  const target =
    `${settings.dashboardUrl.replace(/\/$/, "")}/gateway` +
    `?u=${b64url(details.url)}&src=extension&dev=${encodeURIComponent(settings.deviceLabel)}` +
    `&warn=${settings.warningLevel}`;

  chrome.tabs.update(details.tabId, { url: target });
});

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (!msg || msg.source !== "cybersentinel-ext") return;
  const tabId = sender.tab?.id;

  if (msg.type === "scan_result") {
    const band = msg.payload?.risk?.band ?? "UNKNOWN";
    chrome.storage.local.set({
      lastScan: { domain: msg.payload.domain, risk: msg.payload.risk, at: Date.now() },
    });
    if (tabId != null) {
      const colors = {
        LOW: "#16a34a", MEDIUM: "#d97706", HIGH: "#dc2626", CRITICAL: "#991b1b", UNKNOWN: "#64748b",
      };
      chrome.action.setBadgeText({ text: band === "UNKNOWN" ? "?" : "!", tabId });
      chrome.action.setBadgeBackgroundColor({ color: colors[band] || "#64748b", tabId });
    }
  }

  if (msg.type === "decision") {
    chrome.storage.local.set({
      lastDecision: {
        domain: msg.payload.domain, action: msg.payload.action, at: Date.now(),
      },
    });
    if (msg.payload.action === "PROCEED" && msg.payload.destination && tabId != null) {
      void allowOnce(tabId, msg.payload.destination);
    }
    if (tabId != null) chrome.action.setBadgeText({ text: "", tabId });
  }
});
