from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from .config import settings


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    # Swagger UI (/docs) and ReDoc (/redoc) load their JS/CSS from
    # cdn.jsdelivr.net — the strict CSP below would silently block that,
    # leaving you with a blank page. Skip the CSP header on those paths only.
    DOCS_PATHS = ("/docs", "/redoc", "/docs/oauth2-redirect")

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(self), camera=(), microphone=()"
        if getattr(settings, "ENV", "prod") != "dev":
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"

        if request.url.path not in self.DOCS_PATHS:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; img-src 'self' data: https:; "
                "script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "connect-src 'self'"
            )
        else:
            # Swagger UI and ReDoc pages contain an inline bootstrap script
            # (e.g. SwaggerUIBundle({...})) and load their bundle from the
            # swagger-ui-dist CDN — both must be allowed here, nothing broader.
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "img-src 'self' data: https:; "
                "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "connect-src 'self'"
            )
        return response


def configure_cors(app: FastAPI) -> None:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.ALLOWED_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )
