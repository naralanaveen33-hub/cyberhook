// CyberSentinel Link Guard — MV3 service worker.
//
// Interception is performed by declarativeNetRequest at the network layer, which
// is the mechanism Manifest V3 provides for redirecting a main-frame request
// before it is issued. webNavigation is used only to observe and to retire
// one-time approvals; it cannot cancel a navigation and is never relied on to.
//
// The worker holds no interception state: the redirect rule is a *dynamic* DNR
// rule, which Chrome persists across worker termination and browser restarts.
// If this worker is asleep — the normal state for MV3 — links are still
// intercepted.

import {
  ALLOW_RULE_TTL_MS,
  BUILD,
  DEFAULTS,
  NAV,
  NAV_STATE_TTL_MS,
  REDIRECT_RULE_ID,
  buildAllowRule,
  MAX_VISITED_PER_TAB,
  buildRedirectRule,
  isExempt,
  looksSuspicious,
  navKey,
  navPatchForCommit,
  nextAllowRuleId,
} from "./lib.js";

console.log(`[CyberSentinel] EXTENSION BUILD: ${BUILD}`);
console.log("[CyberSentinel] SERVICE WORKER STARTED");

async function getSettings() {
  const stored = await chrome.storage.sync.get(DEFAULTS);
  if (!stored.deviceLabel) {
    stored.deviceLabel = `Browser-${Math.random().toString(36).slice(2, 8)}`;
    await chrome.storage.sync.set({ deviceLabel: stored.deviceLabel });
  }
  return stored;
}

/** Install or withdraw the interception rule to match current settings.
 *  Called on install, on startup, and on every settings change — the rule set
 *  is always a pure function of the stored settings, never of worker lifetime. */
async function syncRedirectRule() {
  const settings = await getSettings();
  const enabled = settings.protectionOn && settings.scanMode !== "manual";
  try {
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [REDIRECT_RULE_ID],
      addRules: enabled ? [buildRedirectRule(settings)] : [],
    });
    console.log(
      `[CyberSentinel] interception ${enabled ? "ARMED" : "DISARMED"}` +
        (enabled ? ` -> ${settings.dashboardUrl}/gateway` : ""),
    );
  } catch (err) {
    console.error("[CyberSentinel] failed to sync redirect rule:", err);
  }
}

chrome.runtime.onInstalled.addListener(() => {
  console.log(`[CyberSentinel] installed/reloaded, build ${BUILD}`);
  void syncRedirectRule();
});
chrome.runtime.onStartup.addListener(() => void syncRedirectRule());
chrome.storage.onChanged.addListener((_changes, area) => {
  if (area === "sync") void syncRedirectRule();
});
// The worker may also be woken with rules already in place; re-syncing is cheap
// and keeps a manually-cleared rule set from silently disabling protection.
void syncRedirectRule();

/** Per-tab navigation state. Kept in session storage rather than a module
 *  variable because MV3 terminates idle workers; an in-memory map would be lost
 *  exactly when a slow user finally clicks a button. */
async function readNav(tabId) {
  if (typeof tabId !== "number") return null;
  const key = navKey(tabId);
  return (await chrome.storage.session.get(key))[key] || null;
}

async function patchNav(tabId, patch) {
  if (typeof tabId !== "number") return;
  const key = navKey(tabId);
  const current = (await chrome.storage.session.get(key))[key] || {};
  await chrome.storage.session.set({
    [key]: { ...current, ...patch, expiresAt: Date.now() + NAV_STATE_TTL_MS },
  });
}

/** Grant one tab-scoped, single-use exemption for a navigation the user has
 *  explicitly asked for, and wait until it is actually committed in Chrome.
 *
 *  Both decisions need this. PROCEED needs the destination allowed; GO BACK
 *  needs the *return* allowed, because leaving the checkpoint is itself a
 *  normal navigation that the redirect rule would otherwise intercept — which
 *  is what made Back bounce straight back into the checkpoint.
 *
 *  The exemption is never global and never time-based-only: it names one URL,
 *  in one tab, and is retired the moment that exact URL commits. */
async function grantOneTimeAllowance(url, tabId) {
  if (!url || typeof tabId !== "number" || tabId < 0) return false;

  const existing = await chrome.declarativeNetRequest.getSessionRules();
  const id = nextAllowRuleId(existing);
  await chrome.declarativeNetRequest.updateSessionRules({
    addRules: [buildAllowRule(id, url, tabId)],
  });
  console.log(`[CyberSentinel] one-time allowance (rule ${id}, tab ${tabId}): ${url}`);

  const retire = async () => {
    try {
      await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [id] });
      console.log(`[CyberSentinel] allowance ${id} consumed`);
    } catch {
      /* already gone */
    }
  };

  // Retire only when the allowed URL itself commits — retiring on any commit in
  // the tab would consume the allowance while still sitting on the checkpoint.
  const onCommitted = (details) => {
    if (details.frameId !== 0 || details.tabId !== tabId) return;
    if (details.url !== url) return;
    chrome.webNavigation.onCommitted.removeListener(onCommitted);
    void retire();
  };
  chrome.webNavigation.onCommitted.addListener(onCommitted);
  setTimeout(() => {
    chrome.webNavigation.onCommitted.removeListener(onCommitted);
    void retire();
  }, ALLOW_RULE_TTL_MS);

  return true;
}

/** PROCEED: allow the destination once, then let the checkpoint page navigate
 *  itself with location.replace().
 *
 *  The worker deliberately does NOT drive this navigation. chrome.tabs.update
 *  pushes a new history entry, which leaves the checkpoint sitting in the back
 *  stack — so pressing Back afterwards lands on the checkpoint and re-opens it.
 *  location.replace() overwrites the checkpoint's own entry instead, so the
 *  checkpoint never becomes a place the user can navigate back into. The page
 *  waits for this function's acknowledgement, so the allowance is still
 *  committed before the request is issued. */
async function approveAndNavigate(destination, tabId) {
  await patchNav(tabId, { state: NAV.PROCEEDING, originalUrl: destination });
  await grantOneTimeAllowance(destination, tabId);
}

const visitedKey = (tabId) => `visited_${tabId}`;

/** Record that a tab has already been through the checkpoint for a URL, and
 *  keep a standing tab-scoped allowance for it.
 *
 *  This is what makes the browser's Back and Forward buttons behave. A history
 *  traversal issues a real main-frame request, and declarativeNetRequest cannot
 *  distinguish it from a fresh link click — there is no transition-type
 *  condition. Rather than weakening the rule globally, each tab remembers the
 *  handful of pages it has already checked and exempts only those, only in that
 *  tab, only until the tab closes. A URL the tab has never visited is still
 *  intercepted normally. */
async function rememberVisited(tabId, url) {
  if (typeof tabId !== "number" || tabId < 0 || !url) return;
  const key = visitedKey(tabId);
  const entries = (await chrome.storage.session.get(key))[key] || [];
  if (entries.some((e) => e.url === url)) return;

  const existing = await chrome.declarativeNetRequest.getSessionRules();
  const id = nextAllowRuleId(existing);
  const addRules = [buildAllowRule(id, url, tabId)];

  const next = [...entries, { url, ruleId: id }];
  const evicted = next.length > MAX_VISITED_PER_TAB
    ? next.splice(0, next.length - MAX_VISITED_PER_TAB)
    : [];

  await chrome.declarativeNetRequest.updateSessionRules({
    addRules,
    removeRuleIds: evicted.map((e) => e.ruleId),
  });
  await chrome.storage.session.set({ [key]: next });
}

async function forgetTab(tabId) {
  const key = visitedKey(tabId);
  const entries = (await chrome.storage.session.get(key))[key] || [];
  if (entries.length) {
    await chrome.declarativeNetRequest.updateSessionRules({
      removeRuleIds: entries.map((e) => e.ruleId),
    }).catch(() => {});
  }
  await chrome.storage.session.remove([key, navKey(tabId)]);
}

/** GO BACK: allow the return navigation once, then let the checkpoint page call
 *  history.back() itself so the user's history position is preserved. The page
 *  waits for this to resolve, so the allowance is always in place first. */
async function allowReturn(tabId) {
  const state = await readNav(tabId);
  const previous = state && state.previousUrl;
  await patchNav(tabId, { state: NAV.BACK });
  if (!previous) {
    console.log(`[CyberSentinel] back: no recorded previous page for tab ${tabId}`);
    return false;
  }
  console.log(`[CyberSentinel] back: allowing return to ${previous}`);
  return grantOneTimeAllowance(previous, tabId);
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || msg.source !== "cybersentinel-ext") return;
  const tabId = sender.tab?.id;

  if (msg.type === "presence_ping") {
    // "armed" is read back from Chrome's own rule store, not from our settings,
    // so the dashboard cannot be told protection is on when the rule is absent.
    chrome.declarativeNetRequest
      .getDynamicRules()
      .then((rules) =>
        sendResponse({
          ok: true,
          build: BUILD,
          armed: rules.some((r) => r.id === REDIRECT_RULE_ID),
        }),
      )
      .catch(() => sendResponse({ ok: true, build: BUILD, armed: false }));
    return true;
  }

  if (msg.type === "scan_result") {
    const band = msg.payload?.risk?.band ?? "UNKNOWN";
    void (async () => {
      const { scanCount = 0, threatCount = 0 } = await chrome.storage.local.get({
        scanCount: 0,
        threatCount: 0,
      });
      await chrome.storage.local.set({
        lastScan: { domain: msg.payload.domain, risk: msg.payload.risk, at: Date.now() },
        scanCount: scanCount + 1,
        threatCount: threatCount + (["HIGH", "CRITICAL"].includes(band) ? 1 : 0),
      });
    })();
    if (tabId != null) {
      const colours = {
        LOW: "#16a34a", MEDIUM: "#d97706", HIGH: "#dc2626",
        CRITICAL: "#991b1b", UNKNOWN: "#64748b",
      };
      chrome.action.setBadgeText({ text: band === "UNKNOWN" ? "?" : "!", tabId });
      chrome.action.setBadgeBackgroundColor({ color: colours[band] || "#64748b", tabId });
    }
    return;
  }

  if (msg.type === "decision") {
    void chrome.storage.local.set({
      lastDecision: { domain: msg.payload.domain, action: msg.payload.action, at: Date.now() },
    });
    if (tabId != null) chrome.action.setBadgeText({ text: "", tabId });

    if (msg.payload.action === "PROCEED" && msg.payload.destination) {
      approveAndNavigate(msg.payload.destination, tabId)
        .then(() => sendResponse({ ok: true }))
        .catch((err) => {
          console.error("[CyberSentinel] approval failed:", err);
          sendResponse({ ok: false, error: String(err) });
        });
      return true; // response is asynchronous
    }

    if (msg.payload.action === "BACK") {
      // Reply only once the return is allowed; the page waits for this before
      // calling history.back(), which is what stops the return being re-scanned.
      allowReturn(tabId)
        .then(() => sendResponse({ ok: true }))
        .catch((err) => {
          console.error("[CyberSentinel] back allowance failed:", err);
          sendResponse({ ok: false, error: String(err) });
        });
      return true;
    }

    sendResponse({ ok: true });
    return true;
  }
});

// Remember the last real page each tab was on. This is the page GO BACK returns
// to, and it must be captured before the checkpoint replaces it — landing on the
// checkpoint deliberately does not overwrite it.
chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0 || !details.url) return;
  const { dashboardUrl } = await chrome.storage.sync.get({
    dashboardUrl: DEFAULTS.dashboardUrl,
  });
  const patch = navPatchForCommit(details.url, dashboardUrl);
  if (!patch) return;
  await patchNav(details.tabId, patch);
  // A page that has actually loaded in this tab has already been checked.
  if (patch.previousUrl) await rememberVisited(details.tabId, patch.previousUrl);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void forgetTab(tabId);
});

// Observation only — a log trail for verifying interception in the service
// worker console. This listener cannot and does not block anything.
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0 || !details.url) return;
  const settings = await getSettings();
  if (isExempt(details.url, settings.dashboardUrl)) return;
  if (!settings.protectionOn || settings.scanMode === "manual") return;
  if (settings.scanMode === "suspicious" && !looksSuspicious(details.url)) return;
  console.log(`[CyberSentinel] navigation observed: ${details.url} (tab ${details.tabId})`);
});
