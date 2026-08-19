# CyberSentinel Link Guard (browser extension)

Routes link navigation through the CyberSentinel security checkpoint **before**
the destination loads. Chrome / Edge, Manifest V3.

## Load it (macOS, Chrome or Edge)

1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode** (top right).
3. **Remove any older CyberSentinel copies first** — two copies both installing
   a redirect rule is a real source of confusing behaviour.
4. **Load unpacked** → select this `extension/` directory:
   `/Users/naralanaveen/cyberhook/extension`
5. Click **service worker** → **Inspect** on the extension card. The console
   must show:
   ```
   [CyberSentinel] EXTENSION BUILD: 1.1.0
   [CyberSentinel] SERVICE WORKER STARTED
   [CyberSentinel] interception ARMED -> http://localhost:8080/gateway
   ```
   If you do not see `ARMED`, protection is **not** running — see Troubleshooting.
6. Confirm there are **no red "Errors" badge** on the extension card.

After editing any extension file, press **Reload** (↻) on the extension card.
Extension changes never require a Docker rebuild.

## How interception works

```
Browser issues a main-frame request
        ↓
declarativeNetRequest dynamic rule (network layer, before the request goes out)
        ↓
redirected to  <dashboard>/gateway?src=extension&dev=…&warn=…#u=<original URL>
        ↓
checkpoint scans via the existing backend engine, shows risk + evidence
        ↓
user chooses GO BACK or PROCEED
        ↓
PROCEED → worker installs a one-time, tab-scoped allow rule, then navigates
        ↓
original URL loads exactly once; the allow rule is retired on commit
```

**Why declarativeNetRequest, not webNavigation.** `webNavigation.onBeforeNavigate`
can only *observe* a navigation — it cannot cancel one. In MV3, DNR is the
mechanism for redirecting a main-frame request before it is issued. This
extension uses `webNavigation` solely for logging and for retiring approvals.

**Why the rule is dynamic, not a static `rules.json`.** A dynamic rule is
persisted by Chrome across service-worker termination and browser restarts, and
it is rebuilt from your actual settings — so the **Dashboard URL** setting is
genuinely honoured and the checkpoint can never redirect into itself. A static
ruleset would hardcode `localhost:8080` and silently ignore that setting.

**URL transport.** The original URL travels in the **fragment** (`#u=…`), not a
query parameter. A destination like `https://example.com/login?user=test&a=1`
placed in a query parameter would have its own `?` and `&` re-split the
checkpoint's query string and truncate the URL. A fragment is opaque to URL
parsing, so the destination survives byte-for-byte; it is never sent to the
server, and the checkpoint (a client-side route) reads it and calls the API
itself. A `?u=` query — plain or base64url — is still accepted for
manually-pasted links.

**Loop prevention.** Three independent guards: the dashboard's own host is in
`excludedRequestDomains`; PROCEED installs an `allow` rule at priority 100
(above the redirect rule's priority 1) exact-matched to the destination via an
escaped regex and pinned to one `tabId`; and that rule is removed as soon as the
navigation commits, or after 30s if it never does. Because the rule is committed
*before* the worker navigates the tab, there is no race between approval and
request.

## What it does not do

- Never reads page content, form fields, cookies, or credentials. The only
  content script runs on the dashboard's own origin and reads only the messages
  the checkpoint broadcasts to itself.
- Never navigates anywhere the user did not approve.
- Permissions are `declarativeNetRequest`, `webNavigation`, `storage`, plus
  `http://*/*` + `https://*/*` host access — the last is unavoidable, since DNR
  needs host access to redirect a request to an arbitrary site. `tabs` and
  `scripting` are **not** requested.

## Settings

Popup → **Settings**.

- **Protection** — on/off. Off removes the DNR rule entirely.
- **Scan mode** — *all links* / *suspicious only* (a local heuristic that decides
  only whether to interrupt you, never whether a link is safe) / *manual*
  (no interception; the manual Scanner page still works).
- **Warning level** — the minimum band that stops you. Lower bands are still
  scanned and still audited, they just are not interrupted. **UNKNOWN always
  interrupts** — absent evidence is never treated as safety.
- **Dashboard URL** — where CyberSentinel runs. Changing it rebuilds the rule.

## Status reporting

The popup and the dashboard's Overview banner both report status read back from
**Chrome's own rule store**, not from a settings flag:

- 🟢 **ACTIVE** — extension present *and* the redirect rule is installed.
- 🟡 **DEGRADED** — extension present, rule missing (protection is not running).
- ⚪ **UNKNOWN** — the dashboard cannot detect the extension at all.

The dashboard never claims ACTIVE merely because the page loaded.

## Troubleshooting (macOS)

| Symptom | Cause / fix |
|---|---|
| No `ARMED` line in the service-worker console | Rule failed to install. Check the Errors badge on the extension card. |
| Links open directly, no checkpoint | Confirm you loaded **this** directory and removed older copies; check `chrome://extensions` for a second CyberSentinel. |
| Checkpoint shows a truncated URL | You are running a stale build — reload the extension; build must read 1.1.0. |
| Checkpoint loops | Confirm **Dashboard URL** matches where CyberSentinel actually runs. |
| Everything is UNKNOWN risk | Backend unreachable; the checkpoint deliberately refuses to call an unscannable link safe. |

Verify the DNR rule directly from the service-worker console:

```js
chrome.declarativeNetRequest.getDynamicRules().then(console.log)
```

## Tests

```bash
node --test extension/lib.test.js
```

33 tests covering DNR rule validity, main-frame-only matching, self-exclusion,
URL transport round-tripping (including query-heavy and percent-encoded URLs),
one-time approval scoping, rule-id collisions, loop prevention, warning-level
gating, and malformed input.
