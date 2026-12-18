"""HospitalShield FastAPI entrypoint with security headers, sanitized errors, and v1 routers."""

import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1 import (
    audit,
    auth,
    backups,
    break_glass,
    documents,
    patients,
    records,
    security,
    simulations,
    users,
)
from app.core.config import get_settings

settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    get_settings().validate_startup_secrets()
    yield


app = FastAPI(
    title="HospitalShield API",
    description="Intelligent Hospital Records Protection, Cybersecurity & Threat Detection Platform (VTU 1BCP308 Prototype)",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
)


@app.middleware("http")
async def security_headers_and_request_id(request: Request, call_next):
    request_id = f"req_{uuid.uuid4().hex[:12]}"
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(Exception)
async def sanitized_unhandled_exception_handler(request: Request, _exc: Exception):
    request_id = getattr(request.state, "request_id", "req_unknown")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "detail": "An internal error occurred. Contact a HospitalShield administrator with the request ID.",
            "error_code": "INTERNAL_ERROR",
            "request_id": request_id,
        },
    )


@app.get(f"{settings.API_V1_PREFIX}/health", tags=["Health"])
def health_check():
    return {"status": "ok", "app": settings.APP_NAME, "environment": settings.APP_ENV}


for router in (
    auth.router,
    users.router,
    patients.router,
    records.router,
    documents.router,
    break_glass.router,
    security.router,
    audit.router,
    backups.router,
    simulations.router,
):
    app.include_router(router, prefix=settings.API_V1_PREFIX)
