"""HTTP API wrapper for the RiskRadar passive DNS inspection engine."""
from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from starlette.responses import JSONResponse

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.inspection_engine.passive.dns.service import inspect_domain  # noqa: E402

SERVICE_NAME = "riskradar-dns-api"
API_TOKEN = os.getenv("TIP_API_TOKEN", "")
ALLOWED_ORIGINS = [
    item.strip()
    for item in os.getenv("ALLOWED_ORIGINS", "https://listechhub.github.io").split(",")
    if item.strip()
]

app = FastAPI(
    title="RiskRadar DNS Discovery and Validation API",
    version="0.1.0",
    description="Passive DNS inspection, validation, resolver comparison and DNSSEC evidence.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key"],
)


class InspectRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=253)
    dkim_selectors: list[str] = Field(default_factory=list, max_length=10)


def require_api_key(x_api_key: str | None) -> None:
    # The basic process health check is public; all DNS API routes require a shared secret.
    if not API_TOKEN:
        raise HTTPException(status_code=503, detail="DNS API is not configured.")
    if not x_api_key or not secrets.compare_digest(x_api_key, API_TOKEN):
        raise HTTPException(status_code=401, detail="Unauthorized")


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"ok": True, "service": SERVICE_NAME}


@app.get("/")
async def root() -> dict[str, str]:
    return {"service": SERVICE_NAME, "health": "/health", "docs": "/docs"}


@app.exception_handler(ValueError)
async def value_error_handler(_: Request, exc: ValueError) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": str(exc)})


@app.get("/api/dns/health")
async def dns_health(x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
    """Authenticated health check used to verify Worker-to-Render connectivity."""
    require_api_key(x_api_key)
    return {"ok": True, "service": SERVICE_NAME, "authenticated": True}


@app.post("/api/dns/inspect")
async def inspect(request: InspectRequest, x_api_key: str | None = Header(default=None)) -> Any:
    require_api_key(x_api_key)
    result = await inspect_domain(request.domain, request.dkim_selectors or None)
    return result.model_dump(mode="json")


async def _inspect_domain(domain: str, x_api_key: str | None) -> Any:
    require_api_key(x_api_key)
    result = await inspect_domain(domain)
    return result.model_dump(mode="json")


@app.get("/api/dns/records/{domain:path}")
async def records(domain: str, x_api_key: str | None = Header(default=None)) -> Any:
    result = await _inspect_domain(domain, x_api_key)
    return {"domain": result["domain"], "inspected_at": result["inspected_at"], "records": result["records"]}


@app.get("/api/dns/validation/{domain:path}")
async def validation(domain: str, x_api_key: str | None = Header(default=None)) -> Any:
    result = await _inspect_domain(domain, x_api_key)
    return {"domain": result["domain"], "validations": result["validations"]}


@app.get("/api/dns/findings/{domain:path}")
async def findings(domain: str, x_api_key: str | None = Header(default=None)) -> Any:
    result = await _inspect_domain(domain, x_api_key)
    return {"domain": result["domain"], "findings": result["findings"]}


@app.get("/api/dns/propagation/{domain:path}")
async def propagation(domain: str, x_api_key: str | None = Header(default=None)) -> Any:
    result = await _inspect_domain(domain, x_api_key)
    return {"domain": result["domain"], "resolver_comparison": result["resolver_comparison"]}


@app.get("/api/dns/dnssec/{domain:path}")
async def dnssec(domain: str, x_api_key: str | None = Header(default=None)) -> Any:
    result = await _inspect_domain(domain, x_api_key)
    return {"domain": result["domain"], "dnssec": result["dnssec"]}
