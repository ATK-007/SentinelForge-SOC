"""Security middleware for SentinelForge.

Provides:
- Security headers (HSTS, X-Content-Type-Options, X-Frame-Options, CSP, Referrer-Policy)
- Rate limiting (in-memory via Redis when available, simple sliding window)
- Request size limiting
- Sensitive-path authentication enforcement
"""

import time
from collections import defaultdict
from typing import Callable, Optional
from uuid import uuid4

from fastapi import Request, Response, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import get_settings, Settings

settings = get_settings()

# In-memory rate limit store: {client_ip: [(timestamp, ...), ...]}
# In production this should be backed by Redis.
_rate_limit_store: dict[str, list[float]] = defaultdict(list)

# Sensitive paths that require authentication
SENSITIVE_PATHS = [
    "/api/v1/incidents",
    "/api/v1/alerts",
    "/api/v1/evidence",
    "/api/v1/soar",
    "/api/v1/approvals",
    "/api/v1/users",
    "/api/v1/audit",
    "/api/v1/connectors",
]

# Paths that are always public (no auth required)
PUBLIC_PATHS = [
    "/api/v1/auth/login",
    "/api/v1/auth/refresh",
    "/health",
    "/health/ready",
    "/health/ingestion",
    "/docs",
    "/redoc",
    "/api/v1/openapi.json",
]


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers to every response."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)

        # Prevent MIME-type sniffing
        response.headers["X-Content-Type-Options"] = "nosniff"
        # Prevent clickjacking
        response.headers["X-Frame-Options"] = "DENY"
        # Referrer policy
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        # Content Security Policy (restrictive)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        # HSTS (only in production/HTTPS)
        if not settings.DEBUG:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        # Remove server version info (MutableHeaders doesn't support pop)
        if "server" in response.headers:
            del response.headers["server"]

        return response


class RateLimitingMiddleware(BaseHTTPMiddleware):
    """Simple sliding-window rate limiter.

    Default: 100 requests per minute per IP. Auth endpoints: 10 per minute.
    Uses in-memory store (Redis-backed in production).
    """

    def __init__(self, app, requests_per_minute: int = 100):
        super().__init__(app)
        self.requests_per_minute = requests_per_minute
        self.window_seconds = 60

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()

        # Clean old entries for this IP
        window_start = now - self.window_seconds
        recent = [
            t
            for t in _rate_limit_store.get(client_ip, [])
            if t > window_start
        ]

        # Stricter limit on auth endpoints
        path = request.url.path
        limit = self.requests_per_minute
        if "/auth/" in path:
            limit = 10

        if len(recent) >= limit:
            retry_after = int(self.window_seconds - (now - recent[0])) + 1
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Try again later.",
                headers={"Retry-After": str(max(retry_after, 1))},
            )

        # Record this request
        recent.append(now)
        _rate_limit_store[client_ip] = recent

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(
            max(limit - len(recent), 0)
        )
        return response


class RequestSizeMiddleware(BaseHTTPMiddleware):
    """Limit request body size to prevent abuse."""

    def __init__(self, app, max_size_mb: int = 10):
        super().__init__(app)
        self.max_size_bytes = max_size_mb * 1024 * 1024

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        content_length = request.headers.get("content-length")
        if content_length and int(content_length) > self.max_size_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Request body too large",
            )
        return await call_next(request)


class SensitivePathMiddleware(BaseHTTPMiddleware):
    """Ensure sensitive paths require authentication.

    This is a defense-in-depth check. The actual authorization is enforced
    by route dependencies (require_role / require_permission).
    """

    def __init__(self, app):
        super().__init__(app)

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path

        # Always allow public paths
        if any(path == p or path.startswith(p + "/") for p in PUBLIC_PATHS):
            return await call_next(request)

        # Check if path is sensitive
        is_sensitive = any(
            path == p or path.startswith(p + "/") for p in SENSITIVE_PATHS
        )

        if is_sensitive:
            auth_header = request.headers.get("authorization", "")
            if not auth_header.startswith("Bearer "):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required for this endpoint",
                )

        return await call_next(request)
