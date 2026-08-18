// Runs only on the CyberSentinel gateway page (dashboardUrl + "/gateway").
// Relays the scan result / decision the page posts to itself into a
// runtime message the background worker can act on. Reads only what
// Gateway.tsx explicitly broadcasts — no page content is scraped.

window.addEventListener("message", (event) => {
  if (event.source !== window) return;
  const data = event.data;
  if (!data || data.source !== "cybersentinel-ext") return;
  chrome.runtime.sendMessage(data);
});
