# 🛡️ DataGuard: GDPR Website Check

DataGuard scans a website and reports on the basics of GDPR compliance: HTTPS, privacy policy, cookie consent, trackers and security headers. Every problem comes with a plain-language explanation and a suggested fix.

Live demo: https://dataguard-scanner.vercel.app

## Features

- **Score out of 100** with a per-category breakdown (HTTPS 20, privacy policy 20, cookie consent 15, trackers 20, security headers 25).
- **Findings with fixes**, sorted by severity, filterable by category.
- **Tracker detection** for Google Analytics, Meta Pixel, Hotjar, TikTok, LinkedIn and more, ignoring scripts a consent tool has blocked.
- **Consent platform detection** (Cookiebot, OneTrust, CookieYes, Complianz and others).
- **Cookie flags** (Secure, HttpOnly, SameSite) for cookies set on first load.
- **Scan history** with saved reports.
- **SSRF protection**: private, loopback and link-local addresses are refused, including on redirects.
- **Rate limiting** (10 scans per minute per client).

## How it works

- **Backend:** Python, FastAPI, Requests, BeautifulSoup, SQLite.
- **Frontend:** a single `dataguard-frontend/index.html` (vanilla HTML, CSS and JavaScript).

## Run locally

Use two terminals.

```bash
# Terminal 1: backend (project root)
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload

# Terminal 2: frontend
cd dataguard-frontend
npm install
npm run dev
```

Open the address Vite prints (usually http://localhost:5173). If it uses a different port, start the backend with
`ALLOWED_ORIGINS="http://localhost:PORT" uvicorn main:app --reload`.

Run the tests with `pytest -q`.

## Deploy

- **Backend:** Render web service. Build command `pip install -r requirements.txt`, start command `uvicorn main:app --host 0.0.0.0 --port $PORT`.
- **Frontend:** Vercel. Set the backend address in the `API` constant at the top of the script in `index.html`.
- Set `ALLOWED_ORIGINS` on the backend to your frontend's address if it differs from the default.

## Limits

- **Static scan only.** DataGuard reads the HTML the server sends and does not run JavaScript. Cookie banners and trackers added by scripts, or shown only in some countries, can be missed, so "not detected" is not proof that something is absent.
- Scan history is stored in SQLite and resets when a free-tier host restarts.
- This is an automated screening tool and not legal advice.

## Roadmap

- Browser-based scanning (Playwright) to see cookies and trackers before and after consent
- EU and UK specific checks
- AI assistant to explain findings and suggest fixes