"""Starlette ASGI app exposing REST v1, health/readiness, pairing, and worker callbacks."""

from __future__ import annotations

import json
import re
from contextlib import asynccontextmanager
from typing import Any

from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from hatchgate.adapters.http_worker import HttpWorkerAdapter
from hatchgate.config.models import GatewayConfig
from hatchgate.core.models import GatewayError
from hatchgate.core.task_service import TaskService
from hatchgate.security.auth import AuthService
from hatchgate.storage.db import GatewayDatabase

_PREFER_WAIT_RE = re.compile(r"(?:^|[,\s;])wait\s*=\s*(\d{1,3})\b", re.IGNORECASE)
_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]", "testserver"})
_PROXY_HEADERS = (
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "cf-connecting-ip",
)


class _UnsafeDevLocalLockoutMiddleware(BaseHTTPMiddleware):
    """Reject proxied traffic and non-localhost Host/Origin in unsafe dev mode."""

    def __init__(self, app: Any, *, unsafe_dev_no_sandbox: bool) -> None:
        super().__init__(app)
        self._unsafe = unsafe_dev_no_sandbox

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if not self._unsafe:
            return await call_next(request)

        for hdr in _PROXY_HEADERS:
            if hdr in request.headers:
                return JSONResponse(
                    {
                        "error": {
                            "code": "unsafe_dev_proxy_forbidden",
                            "message": (
                                "Proxied requests are forbidden in --unsafe-dev-no-sandbox mode"
                            ),
                        }
                    },
                    status_code=403,
                )

        host_hdr = (request.headers.get("host") or "").split(":", 1)[0].lower()
        if host_hdr and host_hdr not in _LOCAL_HOSTS:
            return JSONResponse(
                {
                    "error": {
                        "code": "unsafe_dev_host_forbidden",
                        "message": "Non-localhost Host forbidden in --unsafe-dev-no-sandbox mode",
                    }
                },
                status_code=403,
            )

        origin_hdr = request.headers.get("origin")
        if origin_hdr:
            origin_host = origin_hdr.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
            if origin_host not in _LOCAL_HOSTS:
                return JSONResponse(
                    {
                        "error": {
                            "code": "unsafe_dev_origin_forbidden",
                            "message": (
                                "Non-localhost Origin forbidden in --unsafe-dev-no-sandbox mode"
                            ),
                        }
                    },
                    status_code=403,
                )

        return await call_next(request)


def _error_response(exc: GatewayError) -> JSONResponse:
    return JSONResponse(
        {"error": {"code": exc.code, "message": exc.message}},
        status_code=exc.status_code,
    )


def _parse_prefer_wait(prefer_header: str | None) -> int:
    if not prefer_header:
        return 0
    match = _PREFER_WAIT_RE.search(prefer_header)
    if not match:
        return 0
    return max(0, int(match.group(1)))


async def _read_json_object(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if len(raw) > 1_048_576:
        raise GatewayError(413, "payload_too_large", "Request body exceeds 1 MiB limit")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise GatewayError(400, "invalid_json", "Request body must be valid JSON") from exc
    if not isinstance(parsed, dict):
        raise GatewayError(400, "invalid_json", "Request body must be a JSON object")
    return parsed


def create_app(
    *,
    cfg: GatewayConfig,
    db: GatewayDatabase,
    auth: AuthService,
    tasks: TaskService,
    unsafe_dev_no_sandbox: bool = False,
) -> Starlette:
    """Construct the Starlette ASGI application."""

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> Any:
        yield

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "profile": cfg.profile,
                "sandbox_bypassed": unsafe_dev_no_sandbox,
            }
        )

    async def readyz(_request: Request) -> JSONResponse:
        try:
            with db.read_tx() as conn:
                conn.execute("SELECT 1").fetchone()
            return JSONResponse({"status": "ready", "db": "ok"})
        except Exception as exc:
            return JSONResponse({"status": "not_ready", "error": str(exc)}, status_code=503)

    async def pair_redeem(request: Request) -> JSONResponse:
        try:
            body = await _read_json_object(request)
            source_ip = request.client.host if request.client else "127.0.0.1"
            result = auth.redeem_pairing_ticket(body, source_ip=source_ip)
            return JSONResponse(result, status_code=200)
        except GatewayError as exc:
            return _error_response(exc)

    async def auth_refresh(request: Request) -> JSONResponse:
        try:
            body = await _read_json_object(request)
            raw_ref = body.get("refresh_token")
            if not isinstance(raw_ref, str) or not raw_ref:
                raise GatewayError(400, "invalid_request", "refresh_token is required")
            source_ip = request.client.host if request.client else "127.0.0.1"
            result = auth.refresh_access_token(raw_ref, source_ip=source_ip)
            return JSONResponse(result, status_code=200)
        except GatewayError as exc:
            return _error_response(exc)

    async def submit_task(request: Request) -> JSONResponse:
        try:
            principal = auth.resolve_bearer_token(request.headers.get("authorization"))
            body = await _read_json_object(request)
            idem_key = request.headers.get("idempotency-key")
            wait_secs = _parse_prefer_wait(request.headers.get("prefer"))
            outcome = await tasks.submit_task(
                principal=principal,
                body=body,
                idempotency_key=idem_key,
                provider_id="rest",
                wait_seconds=wait_secs,
            )
            status_code = 200 if outcome.completed_inline else 202
            headers: dict[str, str] = {
                "Location": f"/v1/tasks/{outcome.snapshot.task_id}",
            }
            if outcome.replayed:
                headers["Idempotency-Replayed"] = "true"
            if wait_secs > 0 and outcome.completed_inline:
                headers["Preference-Applied"] = (
                    f"wait={min(wait_secs, cfg.quotas.default_max_sync_wait_seconds)}"
                )
            return JSONResponse(
                outcome.snapshot.to_dict(), status_code=status_code, headers=headers
            )
        except GatewayError as exc:
            return _error_response(exc)

    async def list_tasks(request: Request) -> JSONResponse:
        try:
            principal = auth.resolve_bearer_token(request.headers.get("authorization"))
            raw_limit = request.query_params.get("limit", "20")
            try:
                limit = int(raw_limit)
            except ValueError as exc:
                raise GatewayError(400, "invalid_limit", "limit must be an integer") from exc
            items = tasks.list_tasks(principal=principal, limit=limit)
            return JSONResponse({"tasks": [t.to_dict() for t in items]})
        except GatewayError as exc:
            return _error_response(exc)

    async def get_task(request: Request) -> JSONResponse:
        try:
            principal = auth.resolve_bearer_token(request.headers.get("authorization"))
            task_id = str(request.path_params["task_id"])
            snap = tasks.get_task(principal=principal, task_id=task_id)
            return JSONResponse(snap.to_dict())
        except GatewayError as exc:
            return _error_response(exc)

    async def cancel_task(request: Request) -> JSONResponse:
        try:
            principal = auth.resolve_bearer_token(request.headers.get("authorization"))
            task_id = str(request.path_params["task_id"])
            raw = await request.body()
            reason = "operator_requested"
            if raw:
                body = json.loads(raw.decode("utf-8"))
                if isinstance(body, dict) and isinstance(body.get("reason"), str):
                    reason = body["reason"]
            snap = await tasks.cancel_task(principal=principal, task_id=task_id, reason=reason)
            return JSONResponse(snap.to_dict())
        except GatewayError as exc:
            return _error_response(exc)

    async def worker_callback(request: Request) -> JSONResponse:
        try:
            worker_id = str(request.path_params["worker_id"])
            adapter = tasks.get_adapter(f"http-worker:{worker_id}")
            if not isinstance(adapter, HttpWorkerAdapter):
                raise GatewayError(404, "worker_not_found", f"Unknown worker {worker_id!r}")
            raw_body = await request.body()
            if len(raw_body) > 1_048_576:
                raise GatewayError(413, "payload_too_large", "Callback exceeds 1 MiB")
            path_and_query = request.url.path
            if request.url.query:
                path_and_query = f"{path_and_query}?{request.url.query}"
            cb_obj, duplicate = adapter.verify_inbound_callback(
                method=request.method,
                path_and_query=path_and_query,
                headers=dict(request.headers),
                raw_body=raw_body,
            )
            if duplicate:
                return JSONResponse({"accepted": True, "duplicate": True})
            result = tasks.apply_http_worker_callback(worker_id=worker_id, callback_obj=cb_obj)
            return JSONResponse(result)
        except GatewayError as exc:
            return _error_response(exc)

    routes = [
        Route("/healthz", healthz, methods=["GET"]),
        Route("/readyz", readyz, methods=["GET"]),
        Route("/v1/pair/redeem", pair_redeem, methods=["POST"]),
        Route("/v1/auth/refresh", auth_refresh, methods=["POST"]),
        Route("/v1/tasks", submit_task, methods=["POST"]),
        Route("/v1/tasks", list_tasks, methods=["GET"]),
        Route("/v1/tasks/{task_id}", get_task, methods=["GET"]),
        Route("/v1/tasks/{task_id}/cancel", cancel_task, methods=["POST"]),
        Route("/v1/adapters/http-worker/{worker_id}/callbacks", worker_callback, methods=["POST"]),
    ]
    app = Starlette(routes=routes, lifespan=lifespan)
    app.add_middleware(
        _UnsafeDevLocalLockoutMiddleware, unsafe_dev_no_sandbox=unsafe_dev_no_sandbox
    )
    return app
