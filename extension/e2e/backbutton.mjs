// Regression: the browser's own Back/Forward buttons must not re-open the
// checkpoint, while genuinely new navigations must still be checked.
//
// Two distinct causes were behind the original bug:
//   1. the checkpoint occupied a history entry, so Back landed on it;
//   2. a history traversal issues a real main-frame request, which DNR cannot
//      distinguish from a fresh click, so the destination was re-intercepted.

import puppeteer from "puppeteer";
import http from "node:http";
import path from "node:path";
import os from "node:os";
import fs from "node:fs";

const EXT = "/Users/naralanaveen/cyberhook/extension";
const CHROME = path.join(os.homedir(),
  ".cache/puppeteer/chrome/mac_arm-152.0.7977.42/chrome-mac-arm64",
  "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing");
const PORT = 9114;
const PAGE_A = "http://example.com/";
const PAGE_B = "http://example.org/target";
const CP = "localhost:8080/gateway";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const label = (u) => (u.includes(CP) ? "CHECKPOINT" : u);
const results = [];
const check = (n, p, d = "") => {
  results.push({ n, p });
  console.log(`${p ? "PASS" : "FAIL"}  ${n}${d ? "  — " + d : ""}`);
};

const server = http.createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "text/html" });
  res.end(req.url.startsWith("/target")
    ? `<!doctype html><title>PAGE B</title><h1>PAGE B</h1>`
    : `<!doctype html><title>PAGE A</title><h1>PAGE A</h1><a id="target" href="${PAGE_B}">B</a>`);
});
await new Promise((r) => server.listen(PORT, "127.0.0.1", r));

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "cs-again-"));
const browser = await puppeteer.launch({
  executablePath: CHROME, headless: false, userDataDir: profile, protocolTimeout: 120_000,
  args: [
    `--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`,
    `--host-resolver-rules=MAP example.com:80 127.0.0.1:${PORT}, MAP example.org:80 127.0.0.1:${PORT}, MAP example.net:80 127.0.0.1:${PORT}`,
    "--no-first-run", "--window-position=-2400,0",
    "--disable-features=HttpsUpgrades,HttpsFirstBalancedMode",
  ],
});

async function settle(page) {
  for (let i = 0; i < 40; i++) {
    const t = await page.evaluate(() => document.body.innerText).catch(() => "");
    if (/RISK|UNKNOWN/i.test(t) && !/Checking this link/i.test(t)) return;
    await sleep(500);
  }
}
async function clickBtn(page, re) {
  for (const b of await page.$$("button")) {
    const t = (await b.evaluate((el) => el.textContent)) || "";
    if (re.test(t)) { await b.click(); return true; }
  }
  return false;
}
async function setProtection(worker, on) {
  await worker.evaluate((v) => chrome.storage.sync.set({ protectionOn: v }), on);
  for (let i = 0; i < 40; i++) {
    const r = await worker.evaluate(() => chrome.declarativeNetRequest.getDynamicRules());
    if (r.some((x) => x.id === 1) === on) return;
    await sleep(250);
  }
}

try {
  let sw = null;
  for (let i = 0; i < 60 && !sw; i++) {
    sw = browser.targets().find((t) => t.type() === "service_worker" && t.url().includes("background.js"));
    if (!sw) await sleep(250);
  }
  const worker = await sw.worker();
  await sleep(1500);

  const page = await browser.newPage();
  await setProtection(worker, false);
  await page.goto(PAGE_A, { waitUntil: "domcontentloaded" });
  await setProtection(worker, true);
  console.log(`start: ${page.url()}`);

  // --- SCENARIO 1: PROCEED, then browser Back -----------------------------
  await Promise.all([
    page.waitForNavigation({ timeout: 20000 }).catch(() => {}),
    page.click("#target"),
  ]);
  await sleep(2000);
  await settle(page);
  console.log(`after click : ${label(page.url())}`);
  const histAtCheckpoint = await page.evaluate(() => history.length);
  console.log(`history.length at checkpoint = ${histAtCheckpoint}`);

  await clickBtn(page, /PROCEED/i);
  await sleep(5000);
  console.log(`after proceed: ${label(page.url())}  (history.length=${await page.evaluate(() => history.length)})`);

  console.log("\n>>> pressing browser BACK <<<");
  await page.goBack({ waitUntil: "domcontentloaded" }).catch(() => {});
  await sleep(4000);
  console.log(`after back 1 : ${label(page.url())}`);
  check("Back returns to PAGE A without re-opening the checkpoint",
    page.url().startsWith(PAGE_A), page.url());

  console.log("\n>>> pressing browser BACK again <<<");
  await page.goBack({ waitUntil: "domcontentloaded" }).catch(() => {});
  await sleep(4000);
  console.log(`after back 2 : ${label(page.url())}`);
  check("a second Back does not re-open the checkpoint either",
    !page.url().includes(CP), page.url());

  console.log("\n>>> pressing FORWARD <<<");
  await page.goForward({ waitUntil: "domcontentloaded" }).catch(() => {});
  await sleep(4000);
  check("Forward does not re-open the checkpoint",
    !page.url().includes(CP), page.url());

  // Protection must still be real: a URL this tab has never visited is checked.
  console.log("\n>>> navigating somewhere new <<<");
  await page.goto("http://example.net/fresh", { waitUntil: "domcontentloaded" }).catch(() => {});
  await sleep(3000);
  check("a never-visited URL is still intercepted (protection intact)",
    page.url().includes(CP), page.url().slice(0, 70));

  // And another tab must not inherit this tab's allowances.
  const tab2 = await browser.newPage();
  await tab2.goto(PAGE_A, { waitUntil: "domcontentloaded" }).catch(() => {});
  await sleep(3000);
  check("a different tab is checked independently",
    tab2.url().includes(CP), tab2.url().slice(0, 70));

} catch (e) {
  check("harness completed", false, String(e).slice(0, 120));
} finally {
  await browser.close();
  server.close();
  fs.rmSync(profile, { recursive: true, force: true });
}

const failed = results.filter((r) => !r.p).length;
console.log(`\n===== ${results.length - failed}/${results.length} checks passed =====`);
process.exit(failed ? 1 : 0);
