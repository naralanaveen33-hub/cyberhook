const DEFAULTS = { protectionOn: true, dashboardUrl: "http://localhost:8080" };

async function render() {
  const { protectionOn, dashboardUrl } = await chrome.storage.sync.get(DEFAULTS);
  const { lastScan } = await chrome.storage.local.get({ lastScan: null });

  const dot = document.getElementById("dot");
  const statusText = document.getElementById("statusText");
  dot.className = "dot " + (protectionOn ? "on" : "off");
  statusText.textContent = protectionOn ? "ACTIVE" : "OFF";

  const lastDomain = document.getElementById("lastDomain");
  const lastRisk = document.getElementById("lastRisk");
  if (lastScan) {
    lastDomain.textContent = lastScan.domain;
    const band = lastScan.risk?.band ?? "UNKNOWN";
    const score = lastScan.risk?.score;
    lastRisk.textContent = score != null ? `${score}% ${band}` : band;
    lastRisk.className = "risk " + band;
  } else {
    lastDomain.textContent = "No scans yet";
    lastRisk.textContent = "—";
  }

  document.getElementById("openDashboard").onclick = () => chrome.tabs.create({ url: dashboardUrl });
}

document.getElementById("toggleProtection").addEventListener("click", async () => {
  const { protectionOn } = await chrome.storage.sync.get(DEFAULTS);
  await chrome.storage.sync.set({ protectionOn: !protectionOn });
  render();
});
document.getElementById("openOptions").addEventListener("click", () => chrome.runtime.openOptionsPage());

render();
