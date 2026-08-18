"""Static reference data for lexical analysis.

Deliberately small and readable: this is an academic deployment, and a short
curated list is auditable in a way a scraped 10k-entry blob is not.
"""
from __future__ import annotations

SUSPICIOUS_TLDS: dict[str, float] = {
    "tk": 0.9, "ml": 0.9, "ga": 0.9, "cf": 0.9, "gq": 0.9,
    "zip": 0.8, "mov": 0.7, "top": 0.7, "xyz": 0.6, "click": 0.7,
    "link": 0.5, "work": 0.5, "loan": 0.7, "review": 0.5, "country": 0.6,
    "kim": 0.5, "cam": 0.6, "rest": 0.4, "buzz": 0.5, "surf": 0.5,
}

PHISH_KEYWORDS = frozenset({
    "login", "log-in", "signin", "sign-in", "verify", "verification", "secure", "security",
    "account", "update", "confirm", "billing", "payment", "invoice", "password", "credential",
    "unlock", "suspended", "recover", "wallet", "authenticate", "validate", "banking",
})

#: Brands commonly impersonated. Similarity against these drives the typosquat signal.
BRAND_DOMAINS = frozenset({
    "google.com", "microsoft.com", "apple.com", "amazon.com", "paypal.com", "netflix.com",
    "facebook.com", "instagram.com", "whatsapp.com", "linkedin.com", "twitter.com", "x.com",
    "github.com", "dropbox.com", "adobe.com", "office365.com", "outlook.com", "icloud.com",
    "chase.com", "wellsfargo.com", "bankofamerica.com", "hsbc.com", "barclays.co.uk",
    "sbi.co.in", "icicibank.com", "hdfcbank.com", "axisbank.com", "paytm.com", "phonepe.com",
    "binance.com", "coinbase.com", "steam.com", "roblox.com", "spotify.com",
})

URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "bl.ink", "s.id", "t.ly", "shorte.st",
})

#: ASN organisations that operate anonymising infrastructure. Their presence is
#: scored as *infrastructure*, and never as a statement about a person.
ANONYMISER_HINTS = (
    "tor ", "torservers", "privateinternetaccess", "nordvpn", "expressvpn", "mullvad",
    "protonvpn", "cyberghost", "surfshark", "vpn", "anonymous", "relay",
)

FREE_HOSTING_HINTS = (
    "000webhost", "weebly", "wixsite", "blogspot", "github.io", "netlify.app",
    "vercel.app", "pages.dev", "repl.co", "glitch.me", "firebaseapp.com", "web.app",
)
