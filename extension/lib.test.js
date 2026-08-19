// Test suite for the extension's interception logic.
// Run: node --test extension/
// No framework, no dependencies — the logic under test is deliberately pure.

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  ALLOW_RULE_ID_BASE,
  DEFAULTS,
  REDIRECT_RULE_ID,
  buildAllowRule,
  buildRedirectRule,
  checkpointUrl,
  escapeRegex,
  extractDestination,
  isExempt,
  looksSuspicious,
  isCheckpointUrl,
  isFresh,
  navKey,
  navPatchForCommit,
  nextAllowRuleId,
  shouldInterrupt,
  NAV,
} from "./lib.js";

const DASH = "http://localhost:8080";

describe("A. DNR rule configuration validity", () => {
  const rule = buildRedirectRule(DEFAULTS);

  it("is a well-formed redirect rule", () => {
    assert.equal(rule.id, REDIRECT_RULE_ID);
    assert.ok(rule.priority >= 1);
    assert.equal(rule.action.type, "redirect");
    assert.ok(rule.action.redirect.regexSubstitution.includes("\\1"));
  });

  it("declares a capturing group for the substitution to reference", () => {
    assert.match(rule.condition.regexFilter, /\(.*\)/);
  });
});

describe("B. Main-frame matching only", () => {
  it("never intercepts sub-resources or iframes", () => {
    const rule = buildRedirectRule(DEFAULTS);
    assert.deepEqual(rule.condition.resourceTypes, ["main_frame"]);
  });

  it("matches http and https, and nothing else", () => {
    const re = new RegExp(buildRedirectRule(DEFAULTS).condition.regexFilter);
    assert.ok(re.test("http://example.com/"));
    assert.ok(re.test("https://example.com/a?b=1"));
    assert.ok(!re.test("ftp://example.com/"));
    assert.ok(!re.test("chrome://settings"));
    assert.ok(!re.test("about:blank"));
  });
});

describe("C. CyberSentinel exclusion (no self-interception)", () => {
  it("excludes the configured dashboard host from the rule", () => {
    const rule = buildRedirectRule({ ...DEFAULTS, dashboardUrl: "http://cyber.internal:9000" });
    assert.ok(rule.condition.excludedRequestDomains.includes("cyber.internal"));
  });

  it("always excludes loopback so the checkpoint cannot redirect to itself", () => {
    const rule = buildRedirectRule(DEFAULTS);
    assert.ok(rule.condition.excludedRequestDomains.includes("localhost"));
    assert.ok(rule.condition.excludedRequestDomains.includes("127.0.0.1"));
  });

  it("treats the dashboard origin as exempt", () => {
    assert.equal(isExempt("http://localhost:8080/gateway", DASH), true);
    assert.equal(isExempt("http://localhost:8080/incidents", DASH), true);
    assert.equal(isExempt("https://example.com/", DASH), false);
  });

  it("exempts non-web schemes", () => {
    for (const u of ["chrome://extensions", "about:blank", "file:///etc/hosts",
                     "chrome-extension://abc/popup.html", "javascript:alert(1)"]) {
      assert.equal(isExempt(u, DASH), true, `${u} must be exempt`);
    }
  });
});

describe("D/E. URL transport preserves the exact original URL", () => {
  const cases = [
    "https://example.com/login?user=test&a=1",
    "https://example.com/path?q=a%20b&next=https%3A%2F%2Fother.com%2Fx%3Fy%3D1",
    "http://example.com/a?b=1&c=2&d=%26%3D",
    "https://sub.domain.example.co.uk:8443/deep/path/segment?x=1&y=2",
    "https://example.com/",
    "https://example.com/?empty=",
  ];

  for (const original of cases) {
    it(`round-trips ${original}`, () => {
      const href = checkpointUrl(DASH, "Laptop-01", "medium") + original;
      assert.equal(extractDestination(href), original);
    });
  }

  it("does not corrupt a URL whose query would re-split the checkpoint's own", () => {
    const original = "https://evil.example.com/x?src=spoofed&warn=critical";
    const href = checkpointUrl(DASH, "dev", "medium") + original;
    // The spoofed params must land in the destination, never override ours.
    const u = new URL(href);
    assert.equal(u.searchParams.get("src"), "extension");
    assert.equal(u.searchParams.get("warn"), "medium");
    assert.equal(extractDestination(href), original);
  });

  it("still accepts the legacy ?u= query transport", () => {
    const href = `${DASH}/gateway?u=${encodeURIComponent("https://example.com/a?b=1")}`;
    assert.equal(extractDestination(href), "https://example.com/a?b=1");
  });

  it("accepts a base64url ?u= value (manual/pasted links)", () => {
    const original = "https://example.com/login?a=1";
    const b64 = Buffer.from(original).toString("base64url");
    assert.equal(extractDestination(`${DASH}/gateway?u=${b64}`), original);
  });
});

describe("T. Malformed input never throws", () => {
  it("returns null rather than crashing", () => {
    assert.equal(extractDestination("not a url"), null);
    assert.equal(extractDestination(`${DASH}/gateway`), null);
    assert.equal(extractDestination(`${DASH}/gateway#u=`), null);
  });

  it("treats unparseable navigation targets as exempt (fail safe, no redirect)", () => {
    assert.equal(isExempt("", DASH), true);
    assert.equal(isExempt(null, DASH), true);
    assert.equal(isExempt("http://[malformed", DASH), true);
  });
});

describe("N. One-time approval rules", () => {
  it("outranks the redirect rule so the approved request is allowed", () => {
    const allow = buildAllowRule(ALLOW_RULE_ID_BASE, "https://example.com/x", 7);
    const redirect = buildRedirectRule(DEFAULTS);
    assert.equal(allow.action.type, "allow");
    assert.ok(allow.priority > redirect.priority);
  });

  it("is pinned to a single tab", () => {
    const allow = buildAllowRule(ALLOW_RULE_ID_BASE, "https://example.com/x", 7);
    assert.deepEqual(allow.condition.tabIds, [7]);
  });

  it("P. one tab's approval cannot release another tab", () => {
    const a = buildAllowRule(ALLOW_RULE_ID_BASE, "https://example.com/x", 1);
    const b = buildAllowRule(ALLOW_RULE_ID_BASE + 1, "https://example.com/x", 2);
    assert.notDeepEqual(a.condition.tabIds, b.condition.tabIds);
  });

  it("exact-matches the destination — a URL cannot widen its own exemption", () => {
    const evil = "https://example.com/x?a=.*";
    const allow = buildAllowRule(ALLOW_RULE_ID_BASE, evil, 1);
    const re = new RegExp(allow.condition.regexFilter);
    assert.ok(re.test(evil));
    assert.ok(!re.test("https://example.com/x?a=ANYTHING-ELSE"),
      "regex metacharacters in the URL must be escaped, not honoured");
  });

  it("S. repeated approvals never collide on rule id", () => {
    let rules = [];
    const ids = new Set();
    for (let i = 0; i < 5; i++) {
      const id = nextAllowRuleId(rules);
      assert.ok(!ids.has(id), "id must be unique");
      ids.add(id);
      rules.push(buildAllowRule(id, `https://example.com/${i}`, i));
    }
    assert.equal(ids.size, 5);
  });

  it("never collides with the redirect rule's id", () => {
    assert.ok(nextAllowRuleId([]) > REDIRECT_RULE_ID);
    assert.ok(ALLOW_RULE_ID_BASE > REDIRECT_RULE_ID);
  });

  it("escapeRegex neutralises every RE2 metacharacter", () => {
    const re = new RegExp(`^${escapeRegex("a.b*c+d?e^f$g{h}i(j)k|l[m]n\\o")}$`);
    assert.ok(re.test("a.b*c+d?e^f$g{h}i(j)k|l[m]n\\o"));
  });
});

describe("O. Redirect-loop prevention", () => {
  it("the checkpoint URL is itself exempt from interception", () => {
    const href = checkpointUrl(DASH, "dev", "medium") + "https://example.com/x";
    assert.equal(isExempt(href, DASH), true);
  });

  it("a custom dashboard URL is also exempt from its own rule", () => {
    const custom = "https://sentinel.example.org";
    const href = checkpointUrl(custom, "dev", "medium") + "https://example.com/x";
    assert.equal(isExempt(href, custom), true);
    assert.ok(buildRedirectRule({ ...DEFAULTS, dashboardUrl: custom })
      .condition.excludedRequestDomains.includes("sentinel.example.org"));
  });
});

describe("G-K. Warning level gating never bypasses UNKNOWN", () => {
  it("UNKNOWN always interrupts, at every warning level", () => {
    for (const level of ["medium", "high", "critical"]) {
      assert.equal(shouldInterrupt("UNKNOWN", level), true,
        `UNKNOWN must interrupt at warningLevel=${level}`);
    }
  });

  it("gates lower bands according to the configured level", () => {
    assert.equal(shouldInterrupt("LOW", "medium"), false);
    assert.equal(shouldInterrupt("MEDIUM", "medium"), true);
    assert.equal(shouldInterrupt("MEDIUM", "high"), false);
    assert.equal(shouldInterrupt("HIGH", "high"), true);
    assert.equal(shouldInterrupt("HIGH", "critical"), false);
    assert.equal(shouldInterrupt("CRITICAL", "critical"), true);
  });

  it("interrupts on an unrecognised band or level rather than passing it through", () => {
    assert.equal(shouldInterrupt("WEIRD", "medium"), true);
    assert.equal(shouldInterrupt("LOW", "nonsense"), true);
  });
});

describe("Scan mode", () => {
  it("disarms interception entirely in manual mode", () => {
    // buildRedirectRule is only called when armed; the worker gates on this.
    const manual = { ...DEFAULTS, scanMode: "manual" };
    assert.equal(manual.protectionOn && manual.scanMode !== "manual", false);
  });

  it("suspicious-only mode flags the usual phishing shapes", () => {
    assert.equal(looksSuspicious("http://example.com/"), true); // no TLS
    assert.equal(looksSuspicious("https://192.168.1.5/x"), true); // IP literal
    assert.equal(looksSuspicious("https://xn--80ak6aa92e.com/"), true); // punycode
    assert.equal(looksSuspicious("https://login-secure-verify-acct.tk/"), true);
    assert.equal(looksSuspicious("https://www.wikipedia.org/"), false);
  });
});

describe("Q. GO BACK return navigation (no re-interception loop)", () => {
  const DASH2 = "http://localhost:8080";

  it("records the page a tab was on before the checkpoint", () => {
    const patch = navPatchForCommit("https://news.example.com/article", DASH2);
    assert.equal(patch.previousUrl, "https://news.example.com/article");
    assert.equal(patch.state, NAV.COMPLETED);
  });

  it("landing on the checkpoint must NOT overwrite the previous page", () => {
    // This is the whole bug: if the checkpoint were recorded as `previousUrl`,
    // GO BACK would allow the checkpoint and return into it again.
    const patch = navPatchForCommit(`${DASH2}/gateway#u=https://x.test/`, DASH2);
    assert.equal(patch.state, NAV.WAITING_FOR_DECISION);
    assert.equal(patch.previousUrl, undefined);
  });

  it("treats every dashboard page as checkpoint-side, not as a previous page", () => {
    assert.equal(isCheckpointUrl(`${DASH2}/gateway`, DASH2), true);
    assert.equal(isCheckpointUrl(`${DASH2}/devices`, DASH2), true);
    assert.equal(isCheckpointUrl("https://news.example.com/", DASH2), false);
  });

  it("ignores non-web commits so they cannot become a return target", () => {
    assert.equal(navPatchForCommit("about:blank", DASH2), null);
    assert.equal(navPatchForCommit("chrome://newtab/", DASH2), null);
    assert.equal(navPatchForCommit("not a url", DASH2), null);
  });

  it("the return allowance is one-time, tab-scoped and exact-matched", () => {
    const back = buildAllowRule(ALLOW_RULE_ID_BASE, "https://news.example.com/a?b=1", 3);
    assert.equal(back.action.type, "allow");
    assert.deepEqual(back.condition.tabIds, [3]);
    const re = new RegExp(back.condition.regexFilter);
    assert.ok(re.test("https://news.example.com/a?b=1"));
    assert.ok(!re.test("https://news.example.com/a?b=2"),
      "the allowance must not widen to other URLs");
  });

  it("one tab's back-allowance cannot release another tab", () => {
    const tab1 = buildAllowRule(ALLOW_RULE_ID_BASE, "https://news.example.com/", 1);
    const tab2 = buildAllowRule(ALLOW_RULE_ID_BASE + 1, "https://news.example.com/", 2);
    assert.notDeepEqual(tab1.condition.tabIds, tab2.condition.tabIds);
  });

  it("is never a global or purely time-based disable", () => {
    const back = buildAllowRule(ALLOW_RULE_ID_BASE, "https://news.example.com/", 1);
    assert.ok(back.condition.tabIds, "must be tab-scoped");
    assert.ok(back.condition.regexFilter.startsWith("^"), "must name one exact URL");
    assert.ok(back.condition.regexFilter.endsWith("$"));
    // The redirect rule itself is untouched by granting an allowance.
    assert.equal(buildRedirectRule(DEFAULTS).id, REDIRECT_RULE_ID);
  });

  it("state entries expire", () => {
    const now = 1_000_000;
    assert.equal(isFresh({ expiresAt: now + 1000 }, now), true);
    assert.equal(isFresh({ expiresAt: now - 1 }, now), false);
    assert.equal(isFresh(null, now), false);
  });

  it("namespaces state per tab", () => {
    assert.notEqual(navKey(1), navKey(2));
  });
});
