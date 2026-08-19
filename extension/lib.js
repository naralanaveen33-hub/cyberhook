// Pure, dependency-free logic shared by the service worker and the test suite.
// Kept free of chrome.* so it can be imported directly by `node --test`.

export const BUILD = "1.1.0";

export const DEFAULTS = {
  protectionOn: true,
  scanMode: "all", // "all" | "suspicious" | "manual"
  warningLevel: "medium", // "medium" | "high" | "critical"
  dashboardUrl: "http://localhost:8080",
  deviceLabel: null,
};

export const REDIRECT_RULE_ID = 1;
//: Session allow-rules live above this id so they can never collide with the
//: dynamic redirect rule, which is the only rule in the low id space.
export const ALLOW_RULE_ID_BASE = 1000;
export const ALLOW_RULE_TTL_MS = 30_000;

/** How many already-checked pages to keep allowed per tab.
 *
 *  A page is checked the first time a tab navigates to it. Going back, forward,
 *  or reloading is not a new navigation attempt, so it is not re-checked — that
 *  re-checking is exactly what made the browser's Back button re-open the
 *  checkpoint. The list is per tab, bounded, and dropped when the tab closes. */
export const MAX_VISITED_PER_TAB = 10;

/** Lifecycle of one intercepted navigation, tracked per tab.
 *
 *  The checkpoint is a real navigation, so returning from it is *also* a real
 *  navigation and would be intercepted like any other. Knowing which tab is
 *  mid-decision, and which page it came from, is what lets the return be
 *  recognised as the intended one rather than treated as a fresh link click. */
export const NAV = {
  INTERCEPTED: "INTERCEPTED",
  WAITING_FOR_DECISION: "WAITING_FOR_DECISION",
  PROCEEDING: "PROCEEDING",
  BACK: "BACK",
  COMPLETED: "COMPLETED",
};

//: An allowance is meant to cover one navigation that is already under way.
export const NAV_STATE_TTL_MS = 60_000;

export function navKey(tabId) {
  return `nav_${tabId}`;
}

/** True for the checkpoint page itself (any path under the dashboard origin). */
export function isCheckpointUrl(url, dashboardUrl) {
  const dash = originOf(dashboardUrl || DEFAULTS.dashboardUrl);
  const here = originOf(url);
  return Boolean(dash && here && dash === here);
}

/** Decide what a committed navigation means for a tab's recorded state.
 *
 *  Returns the patch to store, or null to leave the state untouched. Landing on
 *  the checkpoint must never overwrite `previousUrl` — that value is precisely
 *  the page GO BACK needs to return to.
 */
export function navPatchForCommit(url, dashboardUrl) {
  if (isCheckpointUrl(url, dashboardUrl)) {
    return { state: NAV.WAITING_FOR_DECISION };
  }
  let protocol = null;
  try {
    protocol = new URL(url).protocol;
  } catch {
    return null;
  }
  if (protocol !== "http:" && protocol !== "https:") return null;
  return { previousUrl: url, state: NAV.COMPLETED };
}

export function isFresh(entry, now) {
  return Boolean(entry && entry.expiresAt && entry.expiresAt > now);
}

export function originOf(url) {
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

export function hostOf(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

/** Only ordinary web navigation is ever intercepted. Anything the checkpoint
 *  cannot meaningfully assess — or that would re-enter the checkpoint itself —
 *  is left strictly alone. */
export function isExempt(url, dashboardUrl) {
  if (!url) return true;
  let u;
  try {
    u = new URL(url);
  } catch {
    return true;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return true;
  const dash = originOf(dashboardUrl || DEFAULTS.dashboardUrl);
  if (dash && u.origin === dash) return true;
  return false;
}

/** A cheap local pre-filter for "suspicious links only" mode. It decides only
 *  whether to interrupt the user — never whether a link is safe. The verdict
 *  always comes from the backend scanner.
 *  ponytail: heuristic ceiling; widen only if the backend says it under-fires. */
export function looksSuspicious(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return true;
  }
  if (u.protocol === "http:") return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(u.hostname)) return true;
  if (u.hostname.includes("xn--")) return true;
  if ((u.hostname.match(/-/g) || []).length >= 3) return true;
  if (u.username) return true;
  if (/(login|verify|secure|account|password|update)[.-]/.test(u.hostname)) return true;
  return false;
}

/** Escape a literal string for use inside a Chrome DNR regexFilter (RE2). */
export function escapeRegex(literal) {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * The URL transport.
 *
 * The original URL is carried in the checkpoint's **fragment**, not its query
 * string. A fragment is opaque to URL parsing, so `?`, `&` and `=` inside the
 * captured destination survive verbatim — which is precisely what the previous
 * `?u=<raw>` transport corrupted. The fragment is never sent to the server; the
 * checkpoint is a client-side route that reads it and forwards it to the API
 * itself, so nothing is lost and nothing is guessed.
 */
export function checkpointUrl(dashboardUrl, deviceLabel, warningLevel) {
  const base = String(dashboardUrl || DEFAULTS.dashboardUrl).replace(/\/$/, "");
  const dev = encodeURIComponent(deviceLabel || "browser");
  const warn = encodeURIComponent(warningLevel || "medium");
  return `${base}/gateway?src=extension&dev=${dev}&warn=${warn}#u=`;
}

/** The single dynamic DNR rule that performs pre-navigation interception.
 *  Built from settings rather than shipped statically, so the configured
 *  dashboard URL is genuinely honoured and can never be redirected into itself. */
export function buildRedirectRule(settings) {
  const s = { ...DEFAULTS, ...(settings || {}) };
  const prefix = checkpointUrl(s.dashboardUrl, s.deviceLabel, s.warningLevel);
  const dashHost = hostOf(s.dashboardUrl) || "localhost";
  const excluded = [...new Set([dashHost, "localhost", "127.0.0.1"])];
  return {
    id: REDIRECT_RULE_ID,
    priority: 1,
    action: {
      type: "redirect",
      redirect: { regexSubstitution: `${prefix}\\1` },
    },
    condition: {
      regexFilter: "^(https?://.*)$",
      resourceTypes: ["main_frame"],
      excludedRequestDomains: excluded,
    },
  };
}

/** A one-time, tab-scoped exemption for a destination the user explicitly
 *  approved at the checkpoint. Exact-matched via an escaped regex so that a
 *  URL containing `?`, `&` or `*` cannot widen the exemption, and pinned to a
 *  single tab so one tab's approval never releases another's. */
export function buildAllowRule(id, destination, tabId) {
  const rule = {
    id,
    priority: 100, // must outrank the redirect rule
    action: { type: "allow" },
    condition: {
      regexFilter: `^${escapeRegex(destination)}$`,
      resourceTypes: ["main_frame"],
    },
  };
  if (typeof tabId === "number" && tabId >= 0) rule.condition.tabIds = [tabId];
  return rule;
}

export function nextAllowRuleId(existingRules) {
  const used = (existingRules || [])
    .map((r) => r.id)
    .filter((id) => id >= ALLOW_RULE_ID_BASE);
  return used.length ? Math.max(...used) + 1 : ALLOW_RULE_ID_BASE;
}

/** Recover the original destination from a checkpoint URL built by
 *  `checkpointUrl`. Accepts the fragment transport, and falls back to the
 *  legacy `?u=` query parameter so manually-pasted links keep working. */
export function extractDestination(checkpointHref) {
  let u;
  try {
    u = new URL(checkpointHref);
  } catch {
    return null;
  }
  const hash = u.hash.startsWith("#") ? u.hash.slice(1) : u.hash;
  if (hash.startsWith("u=")) {
    const raw = hash.slice(2);
    return raw ? decodeIfNeeded(raw) : null;
  }
  const q = u.searchParams.get("u");
  return q ? decodeIfNeeded(q) : null;
}

/** The captured URL is already canonical/percent-encoded when it leaves the
 *  network stack, so it is used as-is. Only if that fails to parse is a single
 *  decode attempted — which covers a browser that re-encoded the fragment. */
export function decodeIfNeeded(raw) {
  if (/^https?:\/\//i.test(raw)) return raw;
  try {
    const once = decodeURIComponent(raw);
    if (/^https?:\/\//i.test(once)) return once;
  } catch {
    /* fall through */
  }
  try {
    const padded = raw + "=".repeat((4 - (raw.length % 4)) % 4);
    const b64 = atob(padded.replace(/-/g, "+").replace(/_/g, "/"));
    if (/^https?:\/\//i.test(b64)) return b64;
  } catch {
    /* not base64 either */
  }
  return raw;
}

/** Whether a scanned link should interrupt the user, given the configured
 *  warning level. UNKNOWN always interrupts: absent evidence is not safety. */
export function shouldInterrupt(band, warningLevel) {
  if (band === "UNKNOWN") return true;
  const rank = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };
  const threshold = { medium: 1, high: 2, critical: 3 };
  const b = rank[band];
  const t = threshold[warningLevel];
  if (b === undefined || t === undefined) return true;
  return b >= t;
}
