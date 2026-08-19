// Runs only on the CyberSentinel dashboard's own origin.
//
// Two jobs, both narrow:
//   1. Announce that the extension is installed, so the dashboard can report a
//      real protection status instead of a decorative label.
//   2. Relay the checkpoint's own postMessage events to the service worker.
//
// It reads nothing from the page beyond the messages the checkpoint explicitly
// broadcasts to itself. No page content, form data, or credentials are touched.

(function () {
  function announce() {
    try {
      document.documentElement.setAttribute("data-cybersentinel-active", "true");
    } catch {
      /* document not ready */
    }
  }

  /** Report whether Chrome is actually holding the interception rule, so the
   *  dashboard can distinguish "installed and working" from "installed but not
   *  protecting" instead of assuming the former. */
  function reportArmed() {
    chrome.runtime.sendMessage({ source: "cybersentinel-ext", type: "presence_ping" }, (res) => {
      void chrome.runtime.lastError;
      try {
        document.documentElement.setAttribute(
          "data-cybersentinel-armed",
          res && res.armed ? "true" : "false",
        );
      } catch {
        /* document not ready */
      }
    });
  }

  announce();
  reportArmed();
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", announce);
  }
  setInterval(reportArmed, 5000);

  window.addEventListener("message", (event) => {
    // Same-window *and* same-origin: the checkpoint only ever messages itself,
    // so anything arriving from another frame or origin is not ours to relay.
    if (event.source !== window) return;
    if (event.origin !== window.location.origin) return;
    const data = event.data;
    if (!data || data.source !== "cybersentinel-ext") return;

    // The checkpoint asks the worker to perform approved navigation itself, so
    // the allow-rule is committed before the request is issued. The reply tells
    // the page whether the worker took over; if it did not, the page falls back
    // to navigating on its own.
    chrome.runtime.sendMessage(data, (response) => {
      void chrome.runtime.lastError; // extension reloading mid-flight — not fatal
      if (data.type !== "decision") return;
      window.postMessage(
        {
          source: "cybersentinel-page",
          type: "decision_ack",
          handled: Boolean(response && response.ok),
        },
        window.location.origin,
      );
    });
  });
})();
