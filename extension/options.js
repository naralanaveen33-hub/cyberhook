const DEFAULTS = {
  protectionOn: true,
  scanMode: "all",
  warningLevel: "medium",
  dashboardUrl: "http://localhost:8080",
};

async function load() {
  const s = await chrome.storage.sync.get(DEFAULTS);
  document.getElementById("protectionOn").checked = s.protectionOn;
  document.querySelector(`input[name=scanMode][value="${s.scanMode}"]`).checked = true;
  document.querySelector(`input[name=warningLevel][value="${s.warningLevel}"]`).checked = true;
  document.getElementById("dashboardUrl").value = s.dashboardUrl;
}

document.getElementById("save").addEventListener("click", async () => {
  const protectionOn = document.getElementById("protectionOn").checked;
  const scanMode = document.querySelector("input[name=scanMode]:checked").value;
  const warningLevel = document.querySelector("input[name=warningLevel]:checked").value;
  let dashboardUrl = document.getElementById("dashboardUrl").value.trim().replace(/\/$/, "");
  try {
    new URL(dashboardUrl);
  } catch {
    dashboardUrl = DEFAULTS.dashboardUrl;
  }
  await chrome.storage.sync.set({ protectionOn, scanMode, warningLevel, dashboardUrl });
  const saved = document.getElementById("saved");
  saved.style.opacity = "1";
  setTimeout(() => (saved.style.opacity = "0"), 1200);
});

load();
