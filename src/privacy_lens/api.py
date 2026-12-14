"""FastAPI entry point for the local, single-operator firewall."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import os
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Path as PathParam, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from privacy_lens.audit import AuditEntry, AuditIntegrityError
from privacy_lens.detector import BenchmarkReport, evaluate_detector
from privacy_lens.firewall import Firewall
from privacy_lens.presets import Preset, get_presets
from privacy_lens.rag_store import IngestRequest, IngestResult, SearchSummary
from privacy_lens.schemas import (
    AuditVerification, DeletionCertificate, Identifier, RedactionRequest, RedactionResponse,
    RehydrationRequest, RehydrationResponse, SearchRequest,
)


def _service(request: Request) -> Firewall:
    return request.app.state.firewall


Service = Annotated[Firewall, Depends(_service)]


def create_app(directory: str | Path | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.firewall = Firewall(directory or os.getenv("PRIVACY_LENS_HOME", ".privacy-lens"))
        yield

    app = FastAPI(title="Privacy Lens", lifespan=lifespan)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])

    @app.middleware("http")
    async def no_store(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RequestValidationError)
    async def bad_request(request: Request, error: RequestValidationError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": "Invalid request fields"})

    @app.exception_handler(AuditIntegrityError)
    async def bad_ledger(request: Request, error: AuditIntegrityError) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": "Audit ledger integrity check failed"})

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/presets")
    def presets() -> tuple[Preset, ...]:
        return get_presets()

    @app.post("/redact")
    def redact(request: RedactionRequest, service: Service) -> RedactionResponse:
        return service.redact(request)

    @app.post("/rehydrate")
    def rehydrate(request: RehydrationRequest, service: Service) -> RehydrationResponse:
        return service.rehydrate(request)

    @app.post("/rag/ingest", status_code=201)
    def ingest(request: IngestRequest, service: Service) -> IngestResult:
        try:
            return service.ingest(request)
        except ValueError as error:
            raise HTTPException(status_code=422, detail="Invalid document batch") from error

    @app.post("/rag/query")
    def query(request: SearchRequest, service: Service) -> SearchSummary:
        return service.query(request)

    @app.delete("/principals/{principal_id}/erase")
    def erase(principal_id: Annotated[Identifier, PathParam()], service: Service) -> DeletionCertificate:
        return service.erase(principal_id)

    @app.get("/audit/logs")
    def audit_logs(service: Service, limit: Annotated[int, Query(ge=1, le=200)] = 50) -> tuple[AuditEntry, ...]:
        return service.audit.recent(limit)

    @app.get("/audit/verify")
    def audit_verify(service: Service) -> AuditVerification:
        return service.audit.verify_audit_chain()

    @app.get("/benchmark")
    def benchmark() -> BenchmarkReport:
        return evaluate_detector()

    return app


app = create_app()
