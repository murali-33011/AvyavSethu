"""Contract-shaped error types and FastAPI handlers."""

from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse


class AgentServiceError(Exception):
    """Structured HTTP error following the Agent Contract section 7 format."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message

    def to_payload(self) -> dict[str, dict[str, str]]:
        """Serialize error into the contract response envelope."""
        return {"error": {"code": self.code, "message": self.message}}


async def agent_service_error_handler(_: Request, exc: AgentServiceError) -> JSONResponse:
    """Render AgentServiceError instances as contract-compliant JSON."""
    return JSONResponse(status_code=exc.status_code, content=exc.to_payload())


async def unhandled_error_handler(_: Request, __: Exception) -> JSONResponse:
    """Render unexpected internal errors without leaking request data."""
    return JSONResponse(
        status_code=500,
        content={"error": {"code": "INTERNAL_ERROR", "message": "Internal agents service error"}},
    )

