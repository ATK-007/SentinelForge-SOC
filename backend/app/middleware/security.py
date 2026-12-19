"""Security middleware: headers, rate limiting, request size, sensitive-path enforcement."""

import time
from collections import defaultdict
from typing import Callable, Dict, List, Optional

from fastapi import Request, Response, status
from starlette.middleware.base import BaseHTTPMiddleware

# In-memory rate-limiter (per-IP, sliding window). For production, replace with Redis.
_RATE_LIMITS: Dict[str, List[float]] = defaultdict(list)


def reset_rate_limit_store() -> None:
    """Reset the in-memory rate-limit store (test helper)."""
    _RATE_LIMITS.clear()


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Adds defensive HTTP security headers to every response."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'"
        )
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=()"
        )
        # Remove server fingerprinting headers where possible
        if "server" in response.headers:
            del response.headers["server"]
        return response


class RateLimitingMiddleware(BaseHTTPMiddleware):
    """Simple per-IP rate limiter.

    Default: 100 requests per minute per IP.
    Auth endpoints: 10 requests per minute per IP.
    """

    def __init__(
        self,
        app,
        general_limit: int = 100,
        general_window: int = 60,
        auth_limit: int = 10,
        auth_window: int = 60,
        auth_paths: Optional[List[str]] = None,
    ):
        super().__init__(app)
        self.general_limit = general_limit
        self.general_window = general_window
        self.auth_limit = auth_limit
        self.auth_window = auth_window
        self.auth_paths = auth_paths or ["/api/v1/auth/login", "/api/v1/auth/refresh"]

    def _client_key(self, request: Request) -> str:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
        client = request.client
        return client.host if client else "unknown"

    def _is_auth_path(self, path: str) -> bool:
        return any(path.startswith(p) for p in self.auth_paths)

    def _check_limit(self, key: str, limit: int, window: int) -> bool:
        now = time.time()
        timestamps = _RATE_LIMITS[key]
        # Prune old entries
        _RATE_LIMITS[key] = [t for t in timestamps if now - t < window]
        if len(_RATE_LIMITS[key]) >= limit:
            return False
        _RATE_LIMITS[key].append(now)
        return True

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        key = self._client_key(request)
        path = request.url.path

        if self._is_auth_path(path):
            allowed = self._check_limit(key, self.auth_limit, self.auth_window)
            limit = self.auth_limit
        else:
            allowed = self._check_limit(key, self.general_limit, self.general_window)
            limit = self.general_limit

        if not allowed:
            return Response(
                content='{"error":"rate_limited","message":"Too many requests. Try again later."}',
                media_type="application/json",
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                headers={"Retry-After": "60"},
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(limit)
        return response


class RequestSizeMiddleware(BaseHTTPMiddleware):
    """Rejects requests with a body larger than the configured limit (default 10 MB)."""

    def __init__(self, app, max_size: int = 10 * 1024 * 1024):
        super().__init__(app)
        self.max_size = max_size

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        content_length = request.headers.get("content-length")
        if content_length and int(content_length) > self.max_size:
            return Response(
                content='{"error":"request_too_large","message":"Request body exceeds allowed size."}',
                media_type="application/json",
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
        return await call_next(request)


class SensitivePathMiddleware(BaseHTTPMiddleware):
    """Ensures sensitive paths (incidents, evidence, config, containment) require auth.

    Delegates actual authorization to route-level dependencies; this middleware
    only logs and marks sensitive-path access for audit tracing.
    """

    SENSITIVE_PATH_PREFIXES = (
        "/api/v1/incidents",
        "/api/v1/evidence",
        "/api/v1/soar",
        "/api/v1/connectors",
        "/api/v1/audit-logs",
    )

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path
        is_sensitive = any(path.startswith(p) for p in self.SENSITIVE_PATH_PREFIXES)
        request.state.sensitive_path = is_sensitive
        return await call_next(request)
