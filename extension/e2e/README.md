# Physical Chrome acceptance tests

These drive a **real Chrome** with the **real unpacked extension** loaded, click
a **real link** on a real page, and assert the destination does not load until
the user approves it. Nothing is mocked.

## Requirements

- The CyberSentinel stack running (`docker compose up -d`), dashboard on :8080
- A Chrome binary + puppeteer. If you don't have one:
  `npx puppeteer browsers install chrome`
- Set `CHROME` inside the scripts if your Chrome lives elsewhere.

## Run

```bash
node extension/e2e/acceptance.mjs   # interception → checkpoint → PROCEED
node extension/e2e/goback.mjs       # interception → checkpoint → GO BACK
```

`acceptance.mjs` asserts: MV3 service worker registers, the DNR rule is actually
installed in Chrome, it matches main_frame only, the destination does **not**
load on click, the checkpoint opens instead, the original URL survives
byte-for-byte (query string included), the checkpoint does **not** auto-proceed,
a risk verdict renders, PROCEED opens the exact original URL, there is no
redirect loop, and the one-time approval is retired afterwards.

`goback.mjs` asserts GO BACK returns to the originating page and that the
destination never loads at any point in the navigation history.

Chrome is launched off-screen (`--window-position=-2400,0`) into a throwaway
profile that is deleted afterwards.
