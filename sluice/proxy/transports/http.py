from __future__ import annotations

import json

import structlog
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, StreamingResponse

from sluice.config.schema import SluiceConfig
from sluice.proxy.forwarder import HTTPUpstream
from sluice.proxy.models import JSONRPCRequest, JSONRPCResponse
from sluice.proxy.pipeline import Pipeline
from sluice.proxy.router import Router, new_session_id
from sluice.proxy.transports.streamable_http import SSESessionManager

log = structlog.get_logger()


def create_app(pipeline: Pipeline, router: Router, cfg: SluiceConfig | None = None) -> FastAPI:
    from sluice import __version__

    app = FastAPI(title="Sluice", version=__version__, description="Local MCP gate.")
    sse_manager = SSESessionManager(
        buffer_size=cfg.transports.streamable_http.session_buffer if cfg else 512,
        idle_seconds=cfg.transports.streamable_http.session_idle_seconds if cfg else 300,
    )

    def _upstream_http(name: str) -> HTTPUpstream | None:
        resolved = router.resolve_upstream(name)
        return router.http_upstream(resolved)

    def _client_ip(request: Request) -> str | None:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
        if request.client:
            return request.client.host
        return None

    def _check_api_token(request: Request) -> None:
        """Gate MCP calls with a dashboard-minted Bearer token.

        Rules: if auth is off, pass. If no live tokens have been minted yet,
        pass (so setup works on first boot). Otherwise require a valid Bearer.
        """
        if not (cfg and cfg.dashboard.enabled and cfg.dashboard.auth.enabled):
            return
        dash_app = getattr(app.state, "_sluice_dashboard", None)
        if dash_app is None:
            return
        conn = getattr(dash_app.state, "state_conn", None)
        if conn is None:
            return
        from sluice.dashboard import tokens as tokens_mod

        if not tokens_mod.any_live(conn):
            return
        auth_h = request.headers.get("Authorization", "")
        raw = auth_h[7:].strip() if auth_h.lower().startswith("bearer ") else ""
        if not raw or tokens_mod.verify_raw(conn, raw) is None:
            raise HTTPException(
                status_code=401,
                detail="Missing or invalid Bearer token. Mint one in the dashboard.",
            )

    def _check_authority_hop(request: Request) -> None:
        """Lock Sluice to calls coming through the authority gate.

        A no-op unless ``adap.trusted_hop_header`` is set. Returns 403 when
        the call did not carry the expected shared secret, so an agent cannot
        skip the authority hop by hitting Sluice directly on :8080.
        """

        if cfg is None:
            return
        from sluice.adap.ingress import authority_hop_blocked

        headers = {k: v for k, v in request.headers.items()}
        reason = authority_hop_blocked(cfg.adap, headers)
        if reason is not None:
            raise HTTPException(status_code=403, detail=f"Authority hop required: {reason}")

    async def _handle_proxy(upstream_name: str, request: Request) -> JSONResponse:
        _check_api_token(request)
        _check_authority_hop(request)
        session_id = request.headers.get("Mcp-Session-Id") or new_session_id()
        client_ip = _client_ip(request)
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        rpc = JSONRPCRequest.model_validate(body)
        raw = json.dumps(body)
        resolved = router.resolve_upstream(upstream_name)

        clean_raw, violation = await pipeline.inspect_request(
            raw, session_id=session_id, upstream=resolved, client_ip=client_ip
        )

        if violation and violation.action == "block":
            return JSONResponse(
                content=JSONRPCResponse(
                    id=rpc.id,
                    error={"code": -32600, "message": violation.detail},
                ).model_dump(exclude_none=True),
                headers={"Mcp-Session-Id": session_id},
            )

        if violation and violation.action == "redact":
            body = json.loads(clean_raw)
            rpc = JSONRPCRequest.model_validate(body)

        try:
            upstream_response = await router.dispatch(upstream_name, rpc, session_id)
        except Exception as e:
            log.error("forward_failed", error=str(e), upstream=upstream_name)
            raise HTTPException(status_code=502, detail="Upstream MCP server unreachable")

        resp_raw = json.dumps(upstream_response.model_dump(exclude_none=True))
        req_tool = None
        if rpc.method == "tools/call" and rpc.params:
            name = rpc.params.get("name")
            req_tool = name if isinstance(name, str) else None
        clean_resp, resp_violation = await pipeline.inspect_response(
            resp_raw,
            session_id=session_id,
            upstream=resolved,
            method=rpc.method,
            tool=req_tool,
            client_ip=client_ip,
        )

        if resp_violation and resp_violation.action == "block":
            return JSONResponse(
                content=JSONRPCResponse(
                    id=rpc.id,
                    error={"code": -32600, "message": "Upstream response failed policy."},
                ).model_dump(exclude_none=True),
                headers={"Mcp-Session-Id": session_id},
            )

        content = (
            json.loads(clean_resp)
            if resp_violation and resp_violation.action == "redact"
            else upstream_response.model_dump(exclude_none=True)
        )
        return JSONResponse(content=content, headers={"Mcp-Session-Id": session_id})

    @app.post("/")
    async def proxy_default(request: Request) -> JSONResponse:
        return await _handle_proxy("", request)

    @app.post("/u/{upstream_name}")
    async def proxy_upstream(upstream_name: str, request: Request) -> JSONResponse:
        if not router.has(upstream_name):
            raise HTTPException(status_code=404, detail=f"Unknown upstream: {upstream_name}")
        return await _handle_proxy(upstream_name, request)

    @app.get("/u/{upstream_name}")
    async def proxy_sse(upstream_name: str, request: Request):
        _check_api_token(request)
        if not router.has(upstream_name):
            raise HTTPException(status_code=404, detail=f"Unknown upstream: {upstream_name}")

        session_id = request.headers.get("Mcp-Session-Id") or new_session_id()
        last_event_id = int(request.headers.get("Last-Event-Id", "0") or "0")
        resolved = router.resolve_upstream(upstream_name)
        http_up = _upstream_http(upstream_name)
        client_ip = _client_ip(request)

        async def event_stream():
            for replay in await sse_manager.replay_after(session_id, last_event_id):
                yield f"id: {replay.id}\ndata: {replay.data}\n\n"

            if http_up and http_up.is_streamable:
                try:
                    async for data in http_up.stream_events(
                        session_id, last_event_id=last_event_id
                    ):
                        clean, violation = await pipeline.inspect_response(
                            data,
                            session_id=session_id,
                            upstream=resolved,
                            method=None,
                            client_ip=client_ip,
                        )
                        if violation and violation.action == "block":
                            continue
                        payload = clean if violation and violation.action == "redact" else data
                        event_id = await sse_manager.append(session_id, payload)
                        yield f"id: {event_id}\ndata: {payload}\n\n"
                except Exception as e:
                    log.error("sse_proxy_failed", error=str(e), upstream=upstream_name)
                    err = json.dumps({"error": "upstream_sse_failed"})
                    event_id = await sse_manager.append(session_id, err)
                    yield f"id: {event_id}\ndata: {err}\n\n"
            else:
                payload = json.dumps({"type": "session", "session_id": session_id})
                event_id = await sse_manager.append(session_id, payload)
                yield f"id: {event_id}\ndata: {payload}\n\n"

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={
                "Mcp-Session-Id": session_id,
                "Cache-Control": "no-cache",
                "MCP-Protocol-Version": "2025-03-26",
            },
        )

    @app.get("/health")
    async def health():
        return {"status": "ok", "service": "sluice", "version": __version__}

    @app.get("/")
    async def browser_root():
        if cfg and cfg.dashboard.enabled:
            path = cfg.dashboard.path.rstrip("/") or "/_sluice"
            return RedirectResponse(url=f"{path}/")
        return JSONResponse(
            {
                "service": "sluice",
                "hint": "POST JSON-RPC here. Dashboard is off. Health: GET /health",
            }
        )

    if cfg and cfg.dashboard.enabled:
        from sluice.dashboard.app import create_dashboard

        dashboard_app = create_dashboard(cfg, pipeline._audit)
        mount_path = cfg.dashboard.path.rstrip("/") or "/_sluice"
        app.mount(mount_path, dashboard_app)
        app.state._sluice_dashboard = dashboard_app

    return app


class HTTPTransport:
    def __init__(
        self,
        host: str,
        port: int,
        pipeline: Pipeline,
        router: Router,
        cfg: SluiceConfig | None = None,
    ):
        self._host = host
        self._port = port
        self._pipeline = pipeline
        self._router = router
        self._cfg = cfg
        self._server = None

    async def run(self, pipeline: Pipeline, router: Router) -> None:
        import uvicorn

        app = create_app(pipeline, router, self._cfg)
        config = uvicorn.Config(app, host=self._host, port=self._port, log_level="info")
        server = uvicorn.Server(config)
        self._server = server
        await server.serve()

    async def shutdown(self) -> None:
        if self._server:
            self._server.should_exit = True
        await self._router.aclose()
