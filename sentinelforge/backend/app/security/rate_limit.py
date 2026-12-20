"""Bounded single-API-process rate limiting for public authentication routes."""
import time
from threading import Lock
from fastapi import HTTPException, Request
from app.core.config import settings

_lock = Lock()
_windows = {}
MAX_CLIENTS = 4096
WINDOW = 60.0

def reset_rate_limits():
    """For isolated tests; not exposed through an endpoint."""
    with _lock:
        _windows.clear()

def limit_auth(request: Request):
    # Ignore spoofable X-Forwarded-For unless the deployment explicitly trusts
    # and configures a proxy. For local single-process use the direct peer.
    peer = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with _lock:
        for key, (until, _) in list(_windows.items()):
            if until <= now:
                _windows.pop(key, None)
        if peer not in _windows and len(_windows) >= MAX_CLIENTS:
            raise HTTPException(429, "Too many requests. Try again later.", headers={"Retry-After": "60"})
        until, count = _windows.get(peer, (now + WINDOW, 0))
        if count >= settings.RATE_LIMIT_PER_MINUTE:
            raise HTTPException(429, "Too many authentication requests. Try again later.", headers={"Retry-After": str(max(1, int(until-now)+1))})
        _windows[peer] = (until, count+1)
