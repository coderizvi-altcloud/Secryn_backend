import logging

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from .config import settings

logger = logging.getLogger("sahaay")


class AppException(Exception):
    status_code: int = status.HTTP_400_BAD_REQUEST
    detail: str = "Something went wrong"

    def __init__(self, detail: str | None = None, headers: dict[str, str] | None = None) -> None:
        if detail:
            self.detail = detail
        self.headers = headers
        super().__init__(self.detail)


class NotFoundException(AppException):
    status_code = status.HTTP_404_NOT_FOUND
    detail = "Resource not found"


class AlreadyExistsException(AppException):
    status_code = status.HTTP_409_CONFLICT
    detail = "Resource already exists"


class AuthenticationException(AppException):
    status_code = status.HTTP_401_UNAUTHORIZED
    detail = "Authentication failed"


class PermissionDeniedException(AppException):
    status_code = status.HTTP_403_FORBIDDEN
    detail = "You do not have permission to perform this action"


class ValidationException(AppException):
    status_code = status.HTTP_422_UNPROCESSABLE_CONTENT
    detail = "Invalid input"


class TooManyRequestsException(AppException):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    detail = "Too many requests"


class ExternalServiceException(AppException):
    status_code = status.HTTP_502_BAD_GATEWAY
    detail = "An upstream service failed to respond"


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppException)
    async def app_exception_handler(request: Request, exc: AppException) -> JSONResponse:
        logger.warning(
            "%s: %s (%s %s)", exc.__class__.__name__, exc.detail, request.method, request.url.path
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=exc.headers,
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        detail = "Internal server error"
        if settings.DEBUG:
            detail = f"{exc.__class__.__name__}: {exc}"
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": detail},
        )
