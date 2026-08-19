// UNKNOWN destinations must offer a real choice, not a dead end.
import puppeteer from "puppeteer";
import path from "node:path"; import os from "node:os"; import fs from "node:fs";
const EXT = "/Users/naralanaveen/cyberhook/extension";
const CHROME = path.join(os.homedir(),
  ".cache/puppeteer/chrome/mac_arm-152.0.7977.42/chrome-mac-arm64",
  "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing");
const CP = "localhost:8080/gateway";
const TARGET = "http://localhost:8080/healthz";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
const check = (n,p,d="") => { results.push({n,p}); console.log(`${p?"PASS":"FAIL"}  ${n}${d?"  — "+d:""}`); };

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "cs-unk-"));
const browser = await puppeteer.launch({
  executablePath: CHROME, headless: false, userDataDir: profile, protocolTimeout: 120_000,
  args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`,
         "--no-first-run", "--window-position=-2400,0"],
});
try {
  let sw=null;
  for (let i=0;i<60&&!sw;i++){ sw=browser.targets().find(t=>t.type()==="service_worker"&&t.url().includes("background.js")); if(!sw) await sleep(250); }
  await sw.worker(); await sleep(1500);

  const page = await browser.newPage();
  // Drive the checkpoint directly for an unscannable destination.
  await page.goto(`http://localhost:8080/gateway#u=${TARGET}`, { waitUntil: "domcontentloaded" });
  for (let i=0;i<40;i++){
    const t = await page.evaluate(()=>document.body.innerText).catch(()=> "");
    if (/UNKNOWN/i.test(t) && !/Checking this link/i.test(t)) break;
    await sleep(500);
  }
  const text = await page.evaluate(()=>document.body.innerText);
  check("shows UNKNOWN", /UNKNOWN/i.test(text));
  check("explains why it could not be checked", /cannot reach it|private or reserved|could not be resolved/i.test(text),
    (text.match(/(local or intranet[^\n]*)/i)||[""])[0].slice(0,70));
  check("gives a recommendation", /Continue only if you/i.test(text));
  check("does NOT claim maximum risk", !/100\s*\/\s*100/.test(text));

  const btns = [];
  for (const b of await page.$$("button")) btns.push(((await b.evaluate(e=>e.textContent))||"").trim());
  check("offers GO BACK", btns.some(t=>/GO BACK/i.test(t)), btns.join(" | "));
  check("offers PROCEED ANYWAY", btns.some(t=>/PROCEED/i.test(t)), btns.join(" | "));

  for (const b of await page.$$("button")) {
    const t = ((await b.evaluate(e=>e.textContent))||"");
    if (/PROCEED/i.test(t)) { await b.click(); break; }
  }
  await sleep(5000);
  check("PROCEED opens the destination", page.url().startsWith(TARGET), page.url());
  check("no checkpoint loop", !page.url().includes(CP+"?") , page.url().slice(0,60));
} catch(e){ check("harness", false, String(e).slice(0,110)); }
finally { await browser.close(); fs.rmSync(profile,{recursive:true,force:true}); }
const failed = results.filter(r=>!r.p).length;
console.log(`\n===== ${results.length-failed}/${results.length} checks passed =====`);
process.exit(failed?1:0);
