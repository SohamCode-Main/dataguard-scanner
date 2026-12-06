"""DataGuard scanner engine (v2).

Static GDPR-hygiene checks for a website: HTTPS, privacy policy, cookie consent,
pre-consent trackers, cookie flags and security headers.

Note: this is a static scan (no JavaScript execution). Banners injected purely by
JS may be missed; consent-platform detection reduces false negatives.
"""
import datetime
import ipaddress
import json
import re
import socket
import sqlite3
from contextlib import closing
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

DB_PATH = "scans.db"
USER_AGENT = "DataGuardScanner/2.0 (+https://github.com/SohamCode-Main/dataguard-scanner)"
TIMEOUT = 10
MAX_BYTES = 2_000_000
MAX_REDIRECTS = 5

PRIVACY_WORDS = ("privacy", "datenschutz", "privacidad", "privacidade", "confidentialit")

BANNER_RE = re.compile(r"cookie|consent|gdpr", re.I)

# Signature (lowercase substring of page HTML) -> consent platform name
CMP_SIGNATURES = {
    "cookiebot": "Cookiebot",
    "cdn.cookielaw.org": "OneTrust",
    "onetrust": "OneTrust",
    "complianz": "Complianz",
    "usercentrics": "Usercentrics",
    "termly": "Termly",
    "iubenda": "iubenda",
    "cookieyes": "CookieYes",
    "cookie-law-info": "CookieYes",
    "osano": "Osano",
    "trustarc": "TrustArc",
    "quantcast": "Quantcast Choice",
    "cookieconsent": "CookieConsent (Osano)",
    "klaro": "Klaro",
}

# Domain found in script/iframe/img src -> tracker name
TRACKER_DOMAINS = {
    "google-analytics.com": "Google Analytics",
    "googletagmanager.com": "Google Tag Manager",
    "connect.facebook.net": "Meta Pixel",
    "doubleclick.net": "Google Ads / DoubleClick",
    "hotjar.com": "Hotjar",
    "clarity.ms": "Microsoft Clarity",
    "analytics.tiktok.com": "TikTok Pixel",
    "snap.licdn.com": "LinkedIn Insight Tag",
    "static.ads-twitter.com": "X (Twitter) Ads",
}

# Marker found in inline script code -> tracker name
INLINE_TRACKERS = {
    "gtag(": "Google Analytics (gtag)",
    "fbq(": "Meta Pixel",
    "_gaq.push": "Google Analytics (legacy)",
    "hj(": "Hotjar",
}


class UnsafeURLError(ValueError):
    """Raised when a URL is malformed or points somewhere we refuse to fetch."""


# ---------------------------------------------------------------- database ---
def init_db():
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT,
                scan_date TEXT,
                https_secure BOOLEAN,
                privacy_found BOOLEAN,
                cookie_found BOOLEAN,
                score INTEGER
            )
            """
        )
        # Lightweight migration: add the full-report column to old databases.
        cols = {row[1] for row in conn.execute("PRAGMA table_info(history)")}
        if "report_json" not in cols:
            conn.execute("ALTER TABLE history ADD COLUMN report_json TEXT")


def save_scan(report):
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        cur = conn.execute(
            """
            INSERT INTO history
                (url, scan_date, https_secure, privacy_found, cookie_found, score, report_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report["target_url"],
                report["scanned_at"],
                report["is_secure_https"],
                report["found_privacy_policy"],
                report["found_cookie_notice"],
                report["compliance_score"],
                json.dumps(report),
            ),
        )
        return cur.lastrowid


def get_scan_history(limit=10):
    with closing(sqlite3.connect(DB_PATH)) as conn:
        rows = conn.execute(
            "SELECT id, url, scan_date, https_secure, score FROM history ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "id": r[0],
            "url": r[1],
            "date": r[2],
            "passed": r[3] == 1,
            "score": r[4] if r[4] is not None else 0,
        }
        for r in rows
    ]


def get_scan(scan_id):
    with closing(sqlite3.connect(DB_PATH)) as conn:
        row = conn.execute("SELECT report_json FROM history WHERE id = ?", (scan_id,)).fetchone()
    if not row or not row[0]:
        return None
    return json.loads(row[0])


# ------------------------------------------------------------ safe fetching ---
def normalize_url(raw):
    raw = (raw or "").strip()
    if not raw:
        raise UnsafeURLError("URL is empty")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise UnsafeURLError("Only http and https URLs are allowed")
    if not parsed.hostname:
        raise UnsafeURLError("URL has no hostname")
    return raw


def assert_public_host(hostname):
    """Refuse hosts that resolve to private, loopback or link-local addresses (SSRF guard)."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        raise UnsafeURLError(f"Could not resolve host: {hostname}")
    for info in infos:
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise UnsafeURLError("Target resolves to a non-public address")


def safe_get(url):
    """Fetch a page, validating every redirect hop and capping the body size."""
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    set_cookies = []

    for _ in range(MAX_REDIRECTS + 1):
        assert_public_host(urlparse(url).hostname)
        resp = session.get(url, timeout=TIMEOUT, allow_redirects=False, stream=True)

        try:
            set_cookies.extend(resp.raw.headers.getlist("Set-Cookie"))
        except AttributeError:
            value = resp.headers.get("Set-Cookie")
            if value:
                set_cookies.append(value)

        if resp.is_redirect and resp.headers.get("Location"):
            nxt = urljoin(url, resp.headers["Location"])
            resp.close()
            if urlparse(nxt).scheme not in ("http", "https"):
                raise UnsafeURLError("Redirected to an unsupported URL scheme")
            url = nxt
            continue

        body = bytearray()
        for chunk in resp.iter_content(65536):
            body.extend(chunk)
            if len(body) > MAX_BYTES:
                break
        resp.close()
        return {
            "final_url": url,
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "html": bytes(body).decode("utf-8", errors="replace"),
            "set_cookies": set_cookies,
        }

    raise UnsafeURLError("Too many redirects")


# ----------------------------------------------------------------- analysis ---
COOKIE_PATH_SEGMENTS = {"cookies", "cookie", "cookie-policy", "cookie-notice", "cookie-settings", "cookies-policy"}


def _looks_like_cookie_policy_link(text, href):
    """Footer-style links only: short link text mentioning cookies, or a URL whose last
    path segment is a cookie-policy page. Avoids matching articles that merely mention cookies."""
    if "cookie" in text and len(text.split()) <= 5:
        return True
    last_segment = urlparse(href).path.rstrip("/").split("/")[-1]
    return last_segment in COOKIE_PATH_SEGMENTS


def analyze_page(html, final_url, headers, set_cookies):
    """Pure function: turn fetched content into a dict of facts (easy to unit test)."""
    soup = BeautifulSoup(html, "html.parser")
    html_lower = html.lower()
    h = {k.lower(): v for k, v in headers.items()}

    privacy_url = None
    cookie_policy_url = None
    for a in soup.find_all("a", href=True):
        text = a.get_text(" ", strip=True).lower()
        href = a["href"].lower()
        if privacy_url is None and any(w in text or w in href for w in PRIVACY_WORDS):
            privacy_url = urljoin(final_url, a["href"])
        if cookie_policy_url is None and _looks_like_cookie_policy_link(text, href):
            cookie_policy_url = urljoin(final_url, a["href"])

    consent_platforms = sorted({name for sig, name in CMP_SIGNATURES.items() if sig in html_lower})
    cookie_banner = bool(
        consent_platforms or soup.find(id=BANNER_RE) or soup.find(class_=BANNER_RE)
    )

    trackers = set()
    for tag in soup.find_all(["script", "iframe", "img"], src=True):
        # type="text/plain" scripts are the usual way consent tools block scripts until opt-in
        if tag.name == "script" and tag.get("type", "").lower() == "text/plain":
            continue
        src = tag["src"].lower()
        for domain, name in TRACKER_DOMAINS.items():
            if domain in src:
                trackers.add(name)
    for script in soup.find_all("script", src=False):
        if script.get("type", "").lower() == "text/plain":
            continue
        code = (script.string or script.get_text() or "").lower()
        for marker, name in INLINE_TRACKERS.items():
            if marker in code:
                trackers.add(name)

    cookies = []
    for raw in set_cookies:
        parts = [p.strip() for p in raw.split(";")]
        attrs = [p.lower() for p in parts[1:]]
        cookies.append(
            {
                "name": parts[0].split("=", 1)[0],
                "secure": "secure" in attrs,
                "httponly": "httponly" in attrs,
                "samesite": any(a.startswith("samesite") for a in attrs),
            }
        )

    csp = h.get("content-security-policy", "").lower()
    security_headers = {
        "hsts": "strict-transport-security" in h,
        "csp": bool(csp),
        "x_content_type_options": "x-content-type-options" in h,
        "clickjacking_protection": "x-frame-options" in h or "frame-ancestors" in csp,
        "referrer_policy": "referrer-policy" in h,
    }

    return {
        "https": final_url.lower().startswith("https"),
        "privacy_policy_url": privacy_url,
        "cookie_policy_url": cookie_policy_url,
        "cookie_banner": cookie_banner,
        "consent_platforms": consent_platforms,
        "trackers": sorted(trackers),
        "cookies": cookies,
        "security_headers": security_headers,
    }


def score_report(f):
    """Return (score 0-100, findings list). Weights: HTTPS 20, privacy 20, consent 15,
    trackers 20, headers 25."""
    score = 0
    findings = []

    def add(severity, title, detail, fix):
        findings.append({"severity": severity, "title": title, "detail": detail, "fix": fix})

    if f["https"]:
        score += 20
    else:
        add("high", "Site is not served over HTTPS",
            "Traffic (including personal data) can be intercepted.",
            "Install a TLS certificate (e.g. free via Let's Encrypt) and redirect HTTP to HTTPS.")

    if f["privacy_policy_url"]:
        score += 20
    else:
        add("high", "No privacy policy link found",
            "GDPR Art. 13 requires clear information about how personal data is processed.",
            "Publish a privacy policy and link it from the footer of every page.")

    if f["cookie_banner"]:
        score += 15
    else:
        add("medium", "No cookie consent mechanism detected",
            "Static scan found no consent platform or banner markup. Banners injected by JavaScript, or shown only in some countries, can't be seen by this scan.",
            "Add a consent tool (Cookiebot, CookieYes, Complianz...) that supports opt-in.")

    if not f["trackers"]:
        score += 20
    elif f["consent_platforms"]:
        score += 10
        add("info", "Trackers present alongside a consent platform",
            f"Detected: {', '.join(f['trackers'])}. A static scan cannot confirm they are blocked until consent.",
            "Verify in a browser that these only load after the visitor opts in.")
    else:
        add("high", "Trackers load with no consent platform",
            f"Detected: {', '.join(f['trackers'])}. Analytics/ad trackers generally need prior opt-in under GDPR/ePrivacy.",
            "Load them only after consent (e.g. via a consent platform or Consent Mode).")

    if f["cookies"] and not f["cookie_banner"]:
        add("medium", "Cookies set on first response without a consent mechanism",
            f"{len(f['cookies'])} cookie(s) set: {', '.join(c['name'] for c in f['cookies'][:5])}.",
            "Only set strictly necessary cookies before consent.")
    if f["https"] and any(not c["secure"] for c in f["cookies"]):
        add("low", "Some cookies lack the Secure flag", "They could be sent over plain HTTP.",
            "Add the Secure attribute to cookies.")

    hdr = f["security_headers"]
    header_info = [
        ("hsts", 8, "Strict-Transport-Security (HSTS) missing", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        ("csp", 6, "Content-Security-Policy missing", "Add a CSP to limit where scripts and resources can load from."),
        ("x_content_type_options", 4, "X-Content-Type-Options missing", "Add X-Content-Type-Options: nosniff"),
        ("clickjacking_protection", 4, "No clickjacking protection", "Add X-Frame-Options or CSP frame-ancestors."),
        ("referrer_policy", 3, "Referrer-Policy missing", "Add Referrer-Policy: strict-origin-when-cross-origin"),
    ]
    for key, points, title, fix in header_info:
        if hdr[key]:
            score += points
        else:
            add("low", title, "Security header not set on the response.", fix)

    return min(score, 100), findings


# ------------------------------------------------------------- main entry ---
def audit_website(raw_url):
    report = {
        "target_url": raw_url,
        "final_url": None,
        "scanned_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        # Keys the existing frontend already uses:
        "is_secure_https": False,
        "found_privacy_policy": False,
        "found_cookie_notice": False,
        "security_headers_count": 0,
        "compliance_score": 0,
        "scan_status": "Processing",
        # New in v2:
        "privacy_policy_url": None,
        "cookie_policy_url": None,
        "consent_platforms": [],
        "trackers": [],
        "cookies": [],
        "security_headers": {},
        "findings": [],
        "notes": ["Static scan: JavaScript-rendered banners may not be detected."],
    }

    try:
        url = normalize_url(raw_url)
        report["target_url"] = url
        fetched = safe_get(url)
        facts = analyze_page(
            fetched["html"], fetched["final_url"], fetched["headers"], fetched["set_cookies"]
        )
        score, findings = score_report(facts)

        report.update(
            final_url=fetched["final_url"],
            is_secure_https=facts["https"],
            found_privacy_policy=bool(facts["privacy_policy_url"]),
            found_cookie_notice=facts["cookie_banner"],
            # Count over the original three headers so existing UI like "x/3" still works
            security_headers_count=sum(
                facts["security_headers"][k]
                for k in ("hsts", "x_content_type_options", "clickjacking_protection")
            ),
            compliance_score=score,
            privacy_policy_url=facts["privacy_policy_url"],
            cookie_policy_url=facts["cookie_policy_url"],
            consent_platforms=facts["consent_platforms"],
            trackers=facts["trackers"],
            cookies=facts["cookies"],
            security_headers=facts["security_headers"],
            findings=findings,
            scan_status="Success",
        )
        report["scan_id"] = save_scan(report)

    except UnsafeURLError as error:
        report["scan_status"] = f"Failed: {error}"
    except requests.exceptions.Timeout:
        report["scan_status"] = "Failed: the site took too long to respond"
    except requests.exceptions.RequestException as error:
        report["scan_status"] = f"Failed: could not reach the site ({type(error).__name__})"
    except Exception as error:  # keep the API alive on unexpected parse/db errors
        report["scan_status"] = f"Failed: unexpected error ({type(error).__name__})"

    return report
