"""
proxy.py -- Unified AgentRouter compatibility proxy for both
Claude Code (/v1/messages) and Codex (/v1/responses).
"""

from __future__ import annotations

import argparse
from contextlib import asynccontextmanager
import os
from pathlib import Path
import time
from typing import Any, AsyncIterator

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse


def _load_env() -> None:
    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.is_file():
        return
    try:
        with env_path.open("r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k, v = k.strip(), v.strip().strip("\"'")
                if k:
                    os.environ.setdefault(k, v)
    except OSError:
        pass


_load_env()

import claude_engine  # noqa: E402
import codex_engine  # noqa: E402
import model_discovery  # noqa: E402

LISTEN_HOST = claude_engine.LISTEN_HOST
PORT = claude_engine.PORT

_CODEX_HTTP: dict[str, int] = {
    "http_requests": 0,
    "http_successful": 0,
    "http_failed": 0,
    "http_4xx": 0,
    "http_5xx": 0,
}


def _record_codex_duration(msg: str, elapsed_s: float) -> None:
    claude_engine.record_event(msg)
    if claude_engine._EVENTS:
        claude_engine._EVENTS[-1].setdefault("seconds", round(elapsed_s, 2))


def _record_codex_outcome(status_code: int, elapsed_s: float) -> None:
    if 200 <= status_code < 300:
        _CODEX_HTTP["http_successful"] += 1
        _record_codex_duration(f"non-stream response OK ({elapsed_s:.1f}s)  [codex]", elapsed_s)
    elif 400 <= status_code < 500:
        _CODEX_HTTP["http_failed"] += 1
        _CODEX_HTTP["http_4xx"] += 1
        claude_engine.record_event(f"HTTP {status_code} [codex]")
    elif status_code >= 500:
        _CODEX_HTTP["http_failed"] += 1
        _CODEX_HTTP["http_5xx"] += 1
        claude_engine.record_event(f"HTTP {status_code} [codex]")


def _wrap_codex_stream(resp: StreamingResponse, started_at: float) -> StreamingResponse:
    orig_iter = resp.body_iterator

    async def _tracked_iter() -> AsyncIterator[bytes | str]:
        frames = 0
        failed = False
        try:
            async for chunk in orig_iter:
                frames += 1
                yield chunk
        except BaseException as exc:
            failed = True
            _CODEX_HTTP["http_failed"] += 1
            claude_engine.record_event(f"post-commit stream interrupted ({type(exc).__name__})  [codex]")
            raise
        finally:
            if not failed:
                elapsed = time.monotonic() - started_at
                _CODEX_HTTP["http_successful"] += 1
                _record_codex_duration(f"stream complete: {frames} frames in {elapsed:.1f}s  [codex]", elapsed)

    return StreamingResponse(
        _tracked_iter(),
        status_code=resp.status_code,
        headers=dict(resp.headers),
        media_type=resp.media_type,
        background=resp.background,
    )


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    claude_engine._install_proactor_teardown_guard()
    codex_engine._install_proactor_teardown_guard()
    try:
        yield
    finally:
        await claude_engine.close_shared_client()
        if getattr(codex_engine, "_SHARED_CLIENT", None) and not codex_engine._SHARED_CLIENT.is_closed:
            try:
                await codex_engine._SHARED_CLIENT.aclose()
            except Exception:
                pass


app = FastAPI(title="AgentRouter Unified Proxy", docs_url=None, redoc_url=None, lifespan=_lifespan)


@app.get("/_health")
@app.get("/health")
async def health() -> JSONResponse:
    return JSONResponse({
        "status": "ok",
        "proxy": "agentrouter-proxy",
        "port": claude_engine.PORT,
        "listen": f"{claude_engine.LISTEN_HOST}:{claude_engine.PORT}",
        "upstream": claude_engine.UPSTREAM_SAFE,
        "stream_mode": claude_engine.STREAM_MODE,
        "max_attempts": claude_engine.MAX_ATTEMPTS,
        "dns_fallback_active": True,
        "claude": {
            "endpoint": "/v1/messages",
            "stream_mode": claude_engine.STREAM_MODE,
            "max_attempts": claude_engine.MAX_ATTEMPTS,
            "sse_heartbeat_s": claude_engine.SSE_HEARTBEAT_INTERVAL_S,
            "max_images_per_request": claude_engine.MAX_IMAGES_PER_REQUEST,
        },
        "codex": {
            "endpoint": "/v1/responses",
            "max_images_per_request": codex_engine.MAX_IMAGES_PER_REQUEST,
            "stats": codex_engine.STATS,
        },
    })


@app.get("/_stats")
async def stats() -> JSONResponse:
    c_stats = dict(claude_engine.STATS)
    codex_merged = {**codex_engine.STATS, **_CODEX_HTTP}
    codex_retries = int(codex_engine.STATS.get("transport_retries", 0)) + int(
        codex_engine.STATS.get("stream_precommit_retries", 0)
    )
    payload: dict[str, Any] = {
        **c_stats,
        "total_requests": c_stats.get("total_requests", 0) + _CODEX_HTTP["http_requests"],
        "successful_requests": c_stats.get("successful_requests", 0) + _CODEX_HTTP["http_successful"],
        "failed_requests": c_stats.get("failed_requests", 0) + _CODEX_HTTP["http_failed"],
        "retries": c_stats.get("retries", 0) + codex_retries,
        "upstream_4xx": c_stats.get("upstream_4xx", 0) + _CODEX_HTTP["http_4xx"],
        "upstream_5xx": c_stats.get("upstream_5xx", 0) + _CODEX_HTTP["http_5xx"],
        "uptime_seconds": round(time.time() - claude_engine._STARTED_AT, 1),
        "upstream": claude_engine.UPSTREAM_SAFE,
        "max_attempts": claude_engine.MAX_ATTEMPTS,
        "backoff_base_ms": claude_engine.BACKOFF_BASE_MS,
        "prime_timeout_s": claude_engine.PRIME_TIMEOUT_S,
        "stream_mode": claude_engine.STREAM_MODE,
        "reliable_max_bytes": claude_engine.RELIABLE_MAX_BYTES,
        "claude": c_stats,
        "codex": codex_merged,
    }
    if claude_engine._LAST_BLOCKED is not None:
        payload["last_content_blocked_at"] = claude_engine._LAST_BLOCKED.get("timestamp")
    return JSONResponse(payload)


@app.get("/_recovery")
async def recovery() -> JSONResponse:
    return JSONResponse(claude_engine.recovery_state())


@app.get("/_events")
async def events(after: int = 0, limit: int = 200) -> JSONResponse:
    return await claude_engine.events(after=after, limit=limit)


@app.get("/_models")
async def models_discovery(refresh: bool = False) -> JSONResponse:
    data = await model_discovery.discover_models(
        upstream=claude_engine.UPSTREAM,
        upstream_safe=claude_engine.UPSTREAM_SAFE,
        client_getter=claude_engine.get_shared_client,
        refresh=refresh,
    )
    return JSONResponse(data)


@app.get("/_ui", response_class=HTMLResponse)
async def ui() -> HTMLResponse:
    return await claude_engine.ui()


@app.get("/")
async def root() -> JSONResponse:
    return JSONResponse({
        "status": "running",
        "proxy": "agentrouter-proxy",
        "upstream": claude_engine.UPSTREAM_SAFE,
        "endpoints": [
            "/v1/messages",
            "/v1/responses",
            "/v1/models",
            "/_health",
            "/_stats",
            "/_recovery",
            "/_events",
            "/_models",
            "/_ui",
        ],
    })


@app.post("/v1/responses")
@app.post("/responses")
async def responses_route(request: Request) -> Response:
    model_discovery.observe_auth_headers(request.headers)
    _CODEX_HTTP["http_requests"] += 1
    path = request.url.path.lstrip("/")
    claude_engine.record_event(f"{request.method} /{path} -> {claude_engine.UPSTREAM_SAFE}/{path}  [codex]")
    started_at = time.monotonic()
    try:
        resp = await codex_engine.handle_responses(request)
    except Exception as exc:
        _CODEX_HTTP["http_failed"] += 1
        claude_engine.record_event(f"final failure ({type(exc).__name__})  [codex]")
        raise
    if isinstance(resp, StreamingResponse) and 200 <= resp.status_code < 300:
        return _wrap_codex_stream(resp, started_at)
    _record_codex_outcome(resp.status_code, time.monotonic() - started_at)
    return resp


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def catch_all(request: Request, path: str) -> Response:
    model_discovery.observe_auth_headers(request.headers)
    return await claude_engine.proxy(request, path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AgentRouter Unified Proxy (Claude + Codex)")
    parser.add_argument("--host", default=claude_engine.DEFAULT_LISTEN_HOST)
    parser.add_argument("--port", type=int, default=claude_engine.PORT)
    args = parser.parse_args()
    claude_engine.LISTEN_HOST = args.host.strip() or claude_engine.DEFAULT_LISTEN_HOST
    claude_engine.PORT = args.port
    codex_engine.LISTEN_HOST = claude_engine.LISTEN_HOST
    codex_engine.PORT = claude_engine.PORT
    LISTEN_HOST, PORT = claude_engine.LISTEN_HOST, claude_engine.PORT

    import uvicorn
    claude_engine.log(f"Starting AgentRouter Unified Proxy on http://{LISTEN_HOST}:{PORT} -> {claude_engine.UPSTREAM_SAFE}")
    uvicorn.run(app, host=LISTEN_HOST, port=PORT, timeout_keep_alive=600, log_level="warning", no_access_log=True)
