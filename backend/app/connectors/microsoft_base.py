"""Shared Microsoft identity and HTTP helpers for Microsoft connectors.

Implements the Azure AD OAuth2 client-credentials flow used by both the
Microsoft Sentinel and Microsoft Defender XDR connectors.

Live Microsoft integration is opt-in and disabled by default. A connector is
never marked 'live' unless a real authentication + API call against the actual
Microsoft cloud succeeds.
"""

import asyncio
import time
from typing import Any, Dict, Optional

import httpx


class MicrosoftAuth:
    """Azure AD OAuth2 client-credentials authentication.

    Obtains a bearer token from the Microsoft identity platform and refreshes
    it before expiry.
    """

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        resource: str = "https://management.azure.com/",
        timeout: float = 10.0,
    ):
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.resource = resource
        self.timeout = timeout
        self._token: Optional[str] = None
        self._expires_at: float = 0.0  # epoch seconds

    @property
    def token_url(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"

    async def get_token(self, client: httpx.AsyncClient) -> Optional[str]:
        """Return a valid bearer token, refreshing if needed."""
        now = time.time()
        if self._token and now < self._expires_at - 60:
            return self._token

        try:
            resp = await client.post(
                self.token_url,
                data={
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "scope": f"{self.resource.rstrip('/')}/.default",
                    "grant_type": "client_credentials",
                },
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            self._token = data.get("access_token")
            expires_in = int(data.get("expires_in", 3600))
            self._expires_at = now + expires_in
            return self._token
        except Exception:
            return None

    def auth_headers(self, token: str) -> Dict[str, str]:
        return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


class MicrosoftHttpClient:
    """HTTP client with retry, rate-limit handling, and structured errors for Microsoft APIs."""

    def __init__(self, auth: MicrosoftAuth, timeout: float = 30.0, max_retries: int = 3):
        self.auth = auth
        self.timeout = timeout
        self.max_retries = max_retries

    async def request_with_retry(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        params: Optional[Dict[str, Any]] = None,
    ) -> Optional[httpx.Response]:
        """Perform an authenticated request with retries and 429 rate-limit handling."""
        token = await self.auth.get_token(client)
        if token is None:
            return None

        last_exc: Optional[Exception] = None
        for attempt in range(self.max_retries):
            try:
                resp = await client.request(
                    method,
                    url,
                    headers=self.auth.auth_headers(token),
                    params=params,
                    timeout=self.timeout,
                )

                # Rate limited (429): honor Retry-After if present.
                if resp.status_code == 429:
                    retry_after = resp.headers.get("Retry-After")
                    delay = float(retry_after) if retry_after else (2 ** attempt)
                    await asyncio.sleep(delay)
                    # Re-fetch token in case it expired while waiting
                    token = await self.auth.get_token(client)
                    if token is None:
                        return None
                    continue

                # Auth failure: refresh token once and retry.
                if resp.status_code in (401, 403):
                    token = await self.auth.get_token(client)
                    if token is None:
                        return resp
                    resp = await client.request(
                        method,
                        url,
                        headers=self.auth.auth_headers(token),
                        params=params,
                        timeout=self.timeout,
                    )
                    if resp.status_code < 500:
                        return resp
                    continue

                # Server errors: retry.
                if resp.status_code >= 500:
                    await asyncio.sleep(2 ** attempt)
                    token = await self.auth.get_token(client)
                    if token is None:
                        return resp
                    continue

                return resp
            except (httpx.TransportError, httpx.TimeoutException) as exc:
                last_exc = exc
                await asyncio.sleep(2 ** attempt)

        if last_exc:
            raise last_exc
        return None
