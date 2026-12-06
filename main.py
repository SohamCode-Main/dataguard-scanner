import os
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware

from scanner import audit_website, get_scan, get_scan_history, init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="DataGuard: GDPR Compliance Auditor", version="2.0.0", lifespan=lifespan)

# Set ALLOWED_ORIGINS="https://your-frontend.com,http://localhost:5173" in your environment.
origins = [
    o.strip()
    for o in os.getenv(
        "ALLOWED_ORIGINS", "http://localhost:5173,https://dataguard-scanner.vercel.app"
    ).split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["*"],
)

# --- Tiny in-memory rate limiter (per client IP). Use Redis/slowapi if you scale out. ---
RATE_LIMIT = 10  # scans
WINDOW_SECONDS = 60
_hits = defaultdict(deque)


def check_rate_limit(ip: str):
    now = time.monotonic()
    q = _hits[ip]
    while q and now - q[0] > WINDOW_SECONDS:
        q.popleft()
    if len(q) >= RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Too many scans, try again in a minute.")
    q.append(now)


def client_ip(request: Request) -> str:
    # Behind Render's proxy the real client IP arrives in X-Forwarded-For (best effort, can be spoofed).
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


@app.get("/")
def read_root():
    return {"status": "Online", "message": "DataGuard API", "version": app.version}


@app.get("/audit")
def run_scan(request: Request, url: str = Query(..., min_length=3, max_length=2048)):
    check_rate_limit(client_ip(request))
    return audit_website(url)


@app.get("/history")
def read_history(limit: int = Query(10, ge=1, le=50)):
    return {"history": get_scan_history(limit)}


@app.get("/history/{scan_id}")
def read_scan(scan_id: int):
    report = get_scan(scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return report