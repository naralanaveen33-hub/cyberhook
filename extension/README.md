# CyberSentinel Link Guard (browser extension)

Intercepts link navigation and routes it through the CyberSentinel security
interstitial (`/gateway`) before the destination loads. Talks only to the
CyberSentinel dashboard's own origin — no separate backend integration to
configure beyond the dashboard URL.

## Load it (Chrome / Edge)

1. `chrome://extensions` (or `edge://extensions`)
2. Enable **Developer mode**
3. **Load unpacked** → select this `extension/` folder
4. Click the CyberSentinel icon → **Settings** and confirm the dashboard URL
   matches where CyberSentinel is running (default `http://localhost:8080`)

## What it does

- `background.js` listens for top-level `http(s)` navigations
  (`chrome.webNavigation.onBeforeNavigate`) and, unless the target is the
  dashboard itself, redirects the tab to
  `<dashboardUrl>/gateway?u=<base64url(destination)>&src=extension&dev=<device label>`
  instead of letting it load.
- The existing `Gateway.tsx` page (unchanged endpoint, `GET /api/v1/gateway`)
  scans the URL, shows the risk card, and records BACK/PROCEED through the
  existing `POST /api/v1/gateway/decision` endpoint.
- On **Proceed**, the page `postMessage`s the decision to a content script
  (`content-gateway.js`), which relays it to the background worker. The
  worker allow-lists that exact destination for that tab for 20 seconds so
  the resulting navigation isn't re-intercepted, then lets it through.
- Every intercepted view and decision is tagged `source=extension` and a
  per-install device label in the audit log — visible in the dashboard's
  existing Audit/Timeline views alongside manual scans.

## What it does not do

- Never reads page content, form fields, cookies, or credentials — only the
  destination URL of a navigation.
- Never navigates anywhere itself; it only redirects to the interstitial and,
  after an explicit user choice, allows the browser's own navigation through.
- Requests only `webNavigation`, `tabs`, `storage`, `scripting` — no
  `<all_urls>` host permission, no content-script injection outside the
  dashboard's own `/gateway` page.

## Settings

Popup → **Settings**, or `chrome://extensions` → Details → Extension options.

- **Protection**: on/off kill switch.
- **Scan mode**: all links / suspicious-looking links only (a cheap client
  heuristic — punycode, IP-literal hosts, `user@host`, non-HTTPS — used only
  to decide whether to pause you, never to judge safety) / manual (no
  auto-interception).
- **Warning level**: the minimum risk band that pauses navigation. Bands
  below it still get scanned and logged, just without the interstitial.
  `UNKNOWN` always pauses.
- **Dashboard URL**: where CyberSentinel is running.

Skipped: Firefox support (Chromium-only for now, per the request) and a
packaged `.crx`/Web Store listing — load unpacked for this demo. Add a build
step if this needs to ship beyond a controlled demo.
