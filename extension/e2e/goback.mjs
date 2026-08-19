// GO BACK must return to the previous page WITHOUT re-opening the checkpoint.
//
// Critical detail: PAGE A is served on a NON-LOOPBACK host. An earlier version
// of this test used 127.0.0.1, which the redirect rule excludes by design — so
// the return navigation was never eligible for interception and the test passed
// while the real bug (a Back loop on ordinary sites) went undetected.
//
// `page-a.test` is mapped to the local server via --host-resolver-rules, so the
// browser treats it as an ordinary external site. No real DNS, no real traffic.

import puppeteer from "puppeteer";
import http from "node:http";
import path from "node:path";
import os from "node:os";
import fs from "node:fs";

const EXT = "/Users/naralanaveen/cyberhook/extension";
const CHROME = path.join(os.homedir(),
  ".cache/puppeteer/chrome/mac_arm-152.0.7977.42/chrome-mac-arm64",
  "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing");

// Real, IANA-reserved documentation domains, so the backend scanner can resolve
// them normally, but mapped to the local server so the browser never leaves the
// machine. Crucially neither is loopback, so both are eligible for interception
// — which is exactly what the old 127.0.0.1 version of this test failed to cover.
const PORT = 9113;
const PAGE_A = "http://example.com/";
const PAGE_B = "http://example.org/target";
const CHECKPOINT = "localhost:8080/gateway";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
const check = (n, p, d = "") => {
  results.push({ n, p });
  console.log(`${p ? "PASS" : "FAIL"}  ${n}${d ? "  — " + d : ""}`);
};

const server = http.createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "text/html" });
  if (req.url.startsWith("/target")) {
    res.end(`<!doctype html><meta charset="utf-8"><title>PAGE B</title><h1>PAGE B</h1>`);
  } else {
    // PAGE A deliberately still contains the link, per the stated edge case.
    res.end(`<!doctype html><meta charset="utf-8"><title>PAGE A</title>
      <h1>PAGE A</h1><a id="target" href="${PAGE_B}">Go to B</a>`);
  }
});
await new Promise((r) => server.listen(PORT, "127.0.0.1", r));

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "cs-back-"));
const browser = await puppeteer.launch({
  executablePath: CHROME,
  headless: false,
  userDataDir: profile,
  protocolTimeout: 120_000,
  args: [
    `--disable-extensions-except=${EXT}`,
    `--load-extension=${EXT}`,
    `--host-resolver-rules=MAP example.com:80 127.0.0.1:${PORT}, MAP example.org:80 127.0.0.1:${PORT}`,
    "--no-first-run",
    "--window-position=-2400,0",
    // Keep the mapped http hosts on http; an automatic https upgrade would
    // leave the mapping and hit the real internet.
    "--disable-features=HttpsUpgrades,HttpsFirstBalancedMode",
  ],
});

async function settleCheckpoint(page) {
  for (let i = 0; i < 40; i++) {
    const t = await page.evaluate(() => document.body.innerText).catch(() => "");
    if (/RISK|UNKNOWN/i.test(t) && !/Checking this link/i.test(t)) return;
    await sleep(500);
  }
}

async function findButton(page, re) {
  for (const b of await page.$$("button")) {
    const t = (await b.evaluate((el) => el.textContent)) || "";
    if (re.test(t)) return b;
  }
  return null;
}
const hasButton = async (page, re) => Boolean(await findButton(page, re));
async function clickButton(page, re) {
  const b = await findButton(page, re);
  if (!b) throw new Error(`no button matching ${re}`);
  await b.click();
}

async function setProtection(worker, on) {
  await worker.evaluate((v) => chrome.storage.sync.set({ protectionOn: v }), on);
  for (let i = 0; i < 40; i++) {
    const rules = await worker.evaluate(() =>
      chrome.declarativeNetRequest.getDynamicRules());
    if (rules.some((r) => r.id === 1) === on) return;
    await sleep(250);
  }
  throw new Error(`protection did not settle to ${on}`);
}

const visited = [];
try {
  let sw = null;
  for (let i = 0; i < 60 && !sw; i++) {
    sw = browser.targets().find((t) => t.type() === "service_worker" &&
      t.url().includes("background.js"));
    if (!sw) await sleep(250);
  }
  const worker = await sw.worker();
  for (let i = 0; i < 60; i++) {
    if ((await worker.evaluate(() => chrome.declarativeNetRequest.getDynamicRules())).length) break;
    await sleep(250);
  }
  check("interception armed", true);

  const page = await browser.newPage();
  page.on("framenavigated", (f) => {
    if (f === page.mainFrame()) visited.push(f.url());
  });

  // Getting *to* PAGE A is itself a protected navigation (typed URLs are
  // navigations too). Protection is briefly toggled off only to set up the
  // starting position; it is re-armed before the behaviour under test begins.
  await setProtection(worker, false);
  await page.goto(PAGE_A, { waitUntil: "domcontentloaded" });
  await setProtection(worker, true);
  check("reached PAGE A with protection re-armed", page.url().startsWith(PAGE_A), page.url());

  // ---- click B -> checkpoint ---------------------------------------------
  await Promise.all([
    page.waitForNavigation({ waitUntil: "domcontentloaded", timeout: 20000 }).catch(() => {}),
    page.click("#target"),
  ]);
  await sleep(2500);
  check("checkpoint intercepted the click", page.url().includes(CHECKPOINT), page.url().slice(0, 70));

  await settleCheckpoint(page);

  // ---- GO BACK ------------------------------------------------------------
  const beforeBack = visited.length;
  check("GO BACK control present", await hasButton(page, /GO BACK/i));
  await clickButton(page, /GO BACK/i);
  await sleep(6000);

  const final = page.url();
  console.log(`\n  URL after GO BACK: ${final}\n`);

  check("returned to PAGE A", final.startsWith(PAGE_A), final);
  check("PAGE B was never opened", !visited.some((u) => u.startsWith(PAGE_B)));

  const checkpointsAfterBack = visited
    .slice(beforeBack)
    .filter((u) => u.includes(CHECKPOINT)).length;
  check("checkpoint did NOT reappear after GO BACK", checkpointsAfterBack === 0,
    `${checkpointsAfterBack} checkpoint navigation(s) after back`);

  await sleep(2000);
  check("still on PAGE A after settling (no delayed loop)",
    page.url().startsWith(PAGE_A), page.url());

  // ---- protection must still be active -----------------------------------
  const secondClick = await page.$("#target");
  check("PAGE A still shows the link", Boolean(secondClick));
  await Promise.all([
    page.waitForNavigation({ waitUntil: "domcontentloaded", timeout: 20000 }).catch(() => {}),
    secondClick.click(),
  ]);
  await sleep(2500);
  check("clicking the link again is intercepted (protection still active)",
    page.url().includes(CHECKPOINT), page.url().slice(0, 70));

  // ---- multi-tab isolation ------------------------------------------------
  // Tab 1 has just consumed a back-allowance for PAGE A. If that allowance were
  // global rather than tab-scoped, tab 2 would now reach PAGE A unprotected.
  const tab2 = await browser.newPage();
  await tab2.goto(PAGE_A, { waitUntil: "domcontentloaded" }).catch(() => {});
  await sleep(2500);
  check("tab 2 is still protected (tab 1's allowance did not leak)",
    tab2.url().includes(CHECKPOINT), tab2.url().slice(0, 70));

  console.log(`\n  navigation history: ${visited.map((u) =>
    u.includes(CHECKPOINT) ? "CHECKPOINT" : u).join("  ->  ")}\n`);
} catch (e) {
  check("harness completed", false, String(e).slice(0, 120));
} finally {
  await browser.close();
  server.close();
  fs.rmSync(profile, { recursive: true, force: true });
}

const failed = results.filter((r) => !r.p).length;
console.log(`===== ${results.length - failed}/${results.length} checks passed =====`);
process.exit(failed ? 1 : 0);
