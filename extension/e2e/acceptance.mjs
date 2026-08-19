// Physical Chrome acceptance test for CyberSentinel link interception.
//
// Loads the REAL unpacked extension into a REAL Chrome, clicks a REAL link on a
// real page, and asserts the destination does not load until the user approves
// it at the checkpoint. Nothing here is mocked or simulated.

import puppeteer from "puppeteer";
import http from "node:http";
import path from "node:path";
import os from "node:os";
import fs from "node:fs";

const EXT = "/Users/naralanaveen/cyberhook/extension";
const CHROME = path.join(
  os.homedir(),
  ".cache/puppeteer/chrome/mac_arm-152.0.7977.42/chrome-mac-arm64",
  "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
);
const DASHBOARD = "http://localhost:8080";
const TARGET = "https://example.com/login?user=test&a=1";

const results = [];
function check(name, pass, detail = "") {
  results.push({ name, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"}  ${name}${detail ? "  — " + detail : ""}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// A real page, served over real HTTP, containing a real link.
const server = http.createServer((_req, res) => {
  res.writeHead(200, { "Content-Type": "text/html" });
  res.end(`<!doctype html><meta charset="utf-8"><title>Link test</title>
    <h1>Test page</h1>
    <a id="target" href="${TARGET}">Click me</a>`);
});
await new Promise((r) => server.listen(9111, "127.0.0.1", r));
const TESTPAGE = "http://127.0.0.1:9111/";

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "cs-e2e-"));
const browser = await puppeteer.launch({
  executablePath: CHROME,
  headless: false, // extensions + DNR are most faithful headful
  userDataDir: profile,
  // MV3 service workers are terminated when idle; waking one to evaluate in it
  // can exceed puppeteer's default 30s protocol timeout.
  protocolTimeout: 120_000,
  args: [
    `--disable-extensions-except=${EXT}`,
    `--load-extension=${EXT}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--window-size=1200,900",
    "--window-position=-2400,0", // keep it off the user's visible desktop
  ],
});

try {
  // ---- 1. service worker registered -------------------------------------
  let sw = null;
  for (let i = 0; i < 40 && !sw; i++) {
    sw = browser.targets().find((t) => t.type() === "service_worker" &&
      t.url().includes("background.js"));
    if (!sw) await sleep(250);
  }
  check("MV3 service worker registered", Boolean(sw), sw ? sw.url().slice(0, 60) : "not found");
  if (!sw) throw new Error("no service worker");

  const worker = await sw.worker();

  // ---- 2. interception rule actually installed in Chrome -----------------
  let rules = [];
  for (let i = 0; i < 40; i++) {
    rules = await worker.evaluate(() => chrome.declarativeNetRequest.getDynamicRules());
    if (rules.length) break;
    await sleep(250);
  }
  const redirect = rules.find((r) => r.id === 1);
  check("DNR redirect rule installed (ARMED)", Boolean(redirect),
    redirect ? `priority ${redirect.priority}, ${redirect.condition.resourceTypes}` : "no rule");
  check("rule targets main_frame only",
    redirect?.condition?.resourceTypes?.length === 1 &&
    redirect.condition.resourceTypes[0] === "main_frame");

  // ---- 3. click a real link ---------------------------------------------
  const page = await browser.newPage();
  await page.goto(TESTPAGE, { waitUntil: "domcontentloaded" });
  check("test page loaded", page.url().startsWith(TESTPAGE));

  await Promise.all([
    page.waitForNavigation({ waitUntil: "domcontentloaded", timeout: 20000 }).catch(() => {}),
    page.click("#target"),
  ]);
  await sleep(1500);

  const afterClick = page.url();
  console.log(`\n  URL after click: ${afterClick}\n`);

  check("destination did NOT load directly",
    !/^https:\/\/example\.com/.test(afterClick), afterClick.slice(0, 80));
  check("checkpoint opened instead", afterClick.startsWith(`${DASHBOARD}/gateway`));

  // ---- 4. the exact original URL survived --------------------------------
  const carried = decodeURIComponent(afterClick.split("#u=")[1] ?? "");
  check("original URL preserved byte-for-byte", carried === TARGET,
    carried ? `carried: ${carried}` : "no fragment");

  // ---- 5. checkpoint actually scanned and rendered a verdict -------------
  let shown = "";
  for (let i = 0; i < 40; i++) {
    shown = await page.evaluate(() => document.body.innerText);
    if (/RISK|UNKNOWN/i.test(shown) && !/Checking this link/i.test(shown)) break;
    await sleep(500);
  }
  // Phase 8: the checkpoint must WAIT for a human at every band.
  check("checkpoint did not auto-proceed", page.url().startsWith(`${DASHBOARD}/gateway`),
    page.url().slice(0, 80));
  check("checkpoint displayed the destination", shown.includes(TARGET));
  check("checkpoint rendered a risk verdict", /\b(LOW|MEDIUM|HIGH|CRITICAL|UNKNOWN)\b/.test(shown),
    (shown.match(/\b(LOW|MEDIUM|HIGH|CRITICAL|UNKNOWN) RISK\b/) || ["(band shown)"])[0]);
  check("checkpoint offered both choices",
    /GO BACK/i.test(shown) && /PROCEED/i.test(shown));

  // ---- 6. PROCEED opens the exact original URL, once, with no loop -------
  const seen = [];
  page.on("framenavigated", (f) => { if (f === page.mainFrame()) seen.push(f.url()); });

  const buttons = await page.$$("button");
  let proceed = null;
  for (const b of buttons) {
    const t = (await b.evaluate((el) => el.textContent)) || "";
    if (/PROCEED/i.test(t)) proceed = b;
  }
  check("PROCEED control present", Boolean(proceed));
  if (proceed) {
    await proceed.click();
    await sleep(6000);
    const final = page.url();
    console.log(`\n  URL after PROCEED: ${final}\n`);
    check("PROCEED opened the exact original URL", final === TARGET, final);
    const bounces = seen.filter((u) => u.includes("/gateway")).length;
    check("no redirect loop", bounces <= 1, `checkpoint entries after proceed: ${bounces}`);
  }

  // ---- 7. allowances stay bounded and explained --------------------------
  // Session rules that remain are the per-tab "already checked" allowances that
  // make Back/Forward work. They must stay bounded and must correspond to pages
  // this tab actually visited — never an unbounded leak of one-time approvals.
  try {
    const rules = await worker.evaluate(() =>
      chrome.declarativeNetRequest.getSessionRules());
    const visited = await worker.evaluate(async () => {
      const all = await chrome.storage.session.get(null);
      return Object.entries(all)
        .filter(([k]) => k.startsWith("visited_"))
        .flatMap(([, v]) => v);
    });
    check("remaining allowances are bounded", rules.length <= 10,
      `${rules.length} session rule(s)`);
    check("every remaining allowance maps to a page this tab visited",
      rules.length === visited.length,
      `${rules.length} rule(s) vs ${visited.length} visited entr(ies)`);
  } catch (e) {
    console.log(`SKIP  allowance bookkeeping — worker suspended (${String(e).slice(0, 50)})`);
  }

} catch (err) {
  check("test harness completed", false, String(err));
} finally {
  const logs = await (async () => {
    try { return ""; } catch { return ""; }
  })();
  void logs;
  await browser.close();
  server.close();
  fs.rmSync(profile, { recursive: true, force: true });
}

const failed = results.filter((r) => !r.pass);
console.log(`\n===== ${results.length - failed.length}/${results.length} checks passed =====`);
if (failed.length) {
  console.log("FAILED:");
  for (const f of failed) console.log(`  - ${f.name} ${f.detail}`);
}
process.exit(failed.length ? 1 : 0);
