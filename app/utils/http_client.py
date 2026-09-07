"""
Shared async HTTP client for outbound calls.

Provides a single httpx.AsyncClient instance managed by the app lifespan
(connection reuse across requests, no fresh TCP/TLS handshake per call).

Usage:
    from app.utils.http_client import fetch_json

    data = await fetch_json(
        service_name="google",
        method="POST",
        url="https://oauth2.googleapis.com/token",
        json_body={"code": "...", ...},
    )

Or use the raw client directly:
    from app.utils.http_client import get_client

    client = get_client()
    resp = await client.get("https://example.com/api")
"""

import asyncio

import httpx

from app.core.config import settings

_RETRYABLE_STATUS_CODES = {500, 502, 503, 504}

_client: httpx.AsyncClient | None = None


# ─── Lifecycle (called from main.py lifespan) ─────────────────────────────────


async def startup_http_client() -> None:
    """Create the shared httpx.AsyncClient on app startup."""
    global _client
    _client = httpx.AsyncClient(timeout=httpx.Timeout(settings.HTTP_CLIENT_TIMEOUT))


async def shutdown_http_client() -> None:
    """Close the shared httpx.AsyncClient on app shutdown."""
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None


def get_client() -> httpx.AsyncClient:
    """Return the shared client. Falls back to creating one if startup was skipped."""
    global _client
    if _client is None:
        _client = httpx.AsyncClient(timeout=httpx.Timeout(settings.HTTP_CLIENT_TIMEOUT))
    return _client


# ─── High-level fetch helper ───────────────────────────────────────────────────


async def fetch_json(
    *,
    service_name: str,
    method: str,
    url: str,
    params: dict | None = None,
    headers: dict | None = None,
    json_body: dict | None = None,
    timeout: float | None = None,
) -> dict:
    """
    Make an HTTP call and return the parsed JSON body.

    Retries transient failures (timeouts, network errors, 5xx) with
    exponential backoff, up to HTTP_CLIENT_MAX_RETRIES additional attempts.
    Raises httpx.HTTPError on total failure.

    Args:
        service_name: Label for log lines (e.g. "google_oauth", "ambee").
        method: HTTP method ("GET", "POST", etc.).
        url: Full URL to call.
        params: Query parameters.
        headers: Request headers.
        json_body: JSON request body.
        timeout: Override the default timeout for this call only.

    Returns:
        Parsed JSON response body as a dict.

    Raises:
        httpx.HTTPError: On non-retryable errors or exhausted retries.
    """
    client = get_client()
    call_timeout = httpx.Timeout(timeout) if timeout else httpx.Timeout(settings.HTTP_CLIENT_TIMEOUT)
    max_attempts = settings.HTTP_CLIENT_MAX_RETRIES + 1
    last_error: Exception | None = None

    for attempt in range(1, max_attempts + 1):
        try:
            response = await client.request(
                method,
                url,
                params=params,
                headers=headers,
                json=json_body,
                timeout=call_timeout,
            )

            if response.status_code in _RETRYABLE_STATUS_CODES:
                last_error = httpx.HTTPStatusError(
                    f"{service_name} returned {response.status_code}",
                    request=response.request,
                    response=response,
                )
            else:
                response.raise_for_status()
                return response.json()

        except (httpx.TimeoutException, httpx.RequestError) as exc:
            last_error = exc

        if attempt < max_attempts:
            await asyncio.sleep(0.5 * (2 ** (attempt - 1)))

    raise last_error  # type: ignore[misc]
