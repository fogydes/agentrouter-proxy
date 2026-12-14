"""
model_discovery.py -- Cached upstream + local-catalog model discovery for AgentRouter Unified Proxy.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import time
from typing import Any, Callable, Mapping

import httpx

CACHE_TTL_S = 60.0
_MAX_OBSERVED_KEYS = 4
_USER_AGENT = "claude-cli/2.1.326 (external, cli)"

_OBSERVED_KEYS: list[str] = []
_CACHE: dict[str, Any] = {"checked_at": 0.0, "payload": None}
_CACHE_LOCK = asyncio.Lock()


def observe_auth_headers(headers: Mapping[str, str]) -> None:
    """Remember distinct client credentials in memory (never persisted or exposed)."""
    token = ""
    auth = headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    if not token:
        token = (headers.get("x-api-key") or "").strip()
    if not token or token in _OBSERVED_KEYS:
        return
    _OBSERVED_KEYS.insert(0, token)
    if len(_OBSERVED_KEYS) > _MAX_OBSERVED_KEYS:
        del _OBSERVED_KEYS[_MAX_OBSERVED_KEYS:]


def _read_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    try:
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip("\"'")
            if k and v:
                out[k] = v
    except OSError:
        pass
    return out


def _collect_credentials() -> list[tuple[str, str]]:
    """Return deduplicated (source_label, secret_value) candidates in priority order."""
    seen: set[str] = set()
    creds: list[tuple[str, str]] = []

    def add(source: str, val: str) -> None:
        cleaned = (val or "").strip()
        if not cleaned or cleaned in seen:
            return
        seen.add(cleaned)
        creds.append((source, cleaned))

    for idx, key in enumerate(_OBSERVED_KEYS):
        add(f"runtime:{idx + 1}", key)

    for var in (
        "AGENTROUTER_API_KEY",
        "CODEX_GATEWAY_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_API_KEY",
    ):
        add(f"env:{var}", os.environ.get(var, ""))

    codex_env = _read_env_file(Path.home() / ".codex" / ".env")
    for var in ("AGENTROUTER_API_KEY", "CODEX_GATEWAY_API_KEY"):
        add(f"codex_env:{var}", codex_env.get(var, ""))

    settings_path = Path.home() / ".claude" / "settings.json"
    if settings_path.is_file():
        try:
            data = json.loads(settings_path.read_text(encoding="utf-8", errors="replace"))
            env_map = data.get("env") or {}
            base_url = str(env_map.get("ANTHROPIC_BASE_URL") or "").lower()
            if "agentrouter" in base_url or "8787" in base_url:
                for var in ("ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"):
                    add(f"claude_settings:{var}", str(env_map.get(var) or ""))
        except Exception:
            pass

    return creds


def _read_local_catalog() -> dict[str, dict[str, Any]]:
    path = Path.home() / ".codex" / "agentrouter-models.json"
    out: dict[str, dict[str, Any]] = {}
    if not path.is_file():
        return out
    try:
        raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        for item in raw.get("models") or []:
            if not isinstance(item, dict):
                continue
            mid = str(item.get("slug") or item.get("id") or "").strip()
            if not mid:
                continue
            out[mid] = {
                "id": mid,
                "display_name": item.get("display_name") or mid,
                "context_window": item.get("context_window"),
                "description": item.get("description") or "",
            }
    except Exception:
        pass
    return out


def _normalize_upstream_entry(item: Any) -> dict[str, Any] | None:
    if isinstance(item, str):
        mid = item.strip()
        return {"id": mid, "display_name": mid, "owned_by": "", "endpoints": [], "created": None} if mid else None
    if not isinstance(item, dict):
        return None
    mid = str(item.get("id") or item.get("slug") or item.get("name") or "").strip()
    if not mid:
        return None
    endpoints = item.get("supported_endpoint_types") or item.get("endpoints") or []
    if not isinstance(endpoints, list):
        endpoints = []
    return {
        "id": mid,
        "display_name": str(item.get("display_name") or mid),
        "owned_by": str(item.get("owned_by") or ""),
        "endpoints": [str(ep) for ep in endpoints if ep],
        "created": item.get("created"),
        "context_window": item.get("context_window"),
    }


def _extract_models_list(payload: Any) -> list[dict[str, Any]]:
    raw_items: list[Any] = []
    if isinstance(payload, dict):
        if isinstance(payload.get("data"), list):
            raw_items = payload["data"]
        elif isinstance(payload.get("models"), list):
            raw_items = payload["models"]
    elif isinstance(payload, list):
        raw_items = payload
    out: list[dict[str, Any]] = []
    for item in raw_items:
        norm = _normalize_upstream_entry(item)
        if norm:
            out.append(norm)
    return out


def _reset_cache_for_tests() -> None:
    _CACHE["checked_at"] = 0.0
    _CACHE["payload"] = None
    _OBSERVED_KEYS.clear()


async def discover_models(
    upstream: str,
    upstream_safe: str,
    client_getter: Callable[[], httpx.AsyncClient],
    refresh: bool = False,
) -> dict[str, Any]:
    now = time.time()
    if not refresh and _CACHE["payload"] is not None and (now - _CACHE["checked_at"]) < CACHE_TTL_S:
        cached_copy = dict(_CACHE["payload"])
        cached_copy["cached"] = True
        return cached_copy

    async with _CACHE_LOCK:
        now = time.time()
        if not refresh and _CACHE["payload"] is not None and (now - _CACHE["checked_at"]) < CACHE_TTL_S:
            cached_copy = dict(_CACHE["payload"])
            cached_copy["cached"] = True
            return cached_copy

        creds = _collect_credentials()
        local_catalog = _read_local_catalog()
        upstream_models: dict[str, dict[str, Any]] = {}
        upstream_status: int | None = None
        upstream_error = ""
        used_sources: list[str] = []

        if not creds:
            upstream_error = "No AgentRouter API key found in env, ~/.codex/.env, or live traffic yet."
        else:
            client = client_getter()
            url = f"{upstream.rstrip('/')}/v1/models"
            for source, secret in creds[:3]:
                for attempt in range(2):
                    req = client.build_request(
                        "GET",
                        url,
                        headers={
                            "Authorization": f"Bearer {secret}",
                            "User-Agent": _USER_AGENT,
                            "accept-encoding": "identity",
                        },
                    )
                    resp: httpx.Response | None = None
                    retryable = False
                    try:
                        resp = await client.send(req, stream=False)
                        body = await resp.aread()
                        upstream_status = resp.status_code
                        if resp.status_code == 200:
                            used_sources.append(source)
                            parsed = json.loads(body.decode("utf-8", errors="replace"))
                            for entry in _extract_models_list(parsed):
                                existing = upstream_models.get(entry["id"])
                                if existing is None:
                                    upstream_models[entry["id"]] = entry
                                elif entry.get("endpoints") and not existing.get("endpoints"):
                                    existing["endpoints"] = entry["endpoints"]
                        elif resp.status_code in (502, 503, 504) and attempt == 0:
                            retryable = True
                        else:
                            msg = body.decode("utf-8", errors="replace").strip()[:220]
                            if not used_sources:
                                upstream_error = f"HTTP {resp.status_code}: {msg}" if msg else f"HTTP {resp.status_code}"
                    except Exception as exc:
                        if attempt == 0:
                            retryable = True
                        elif not used_sources:
                            upstream_error = f"{type(exc).__name__}: {exc}".strip(": ")
                    finally:
                        if resp is not None:
                            try:
                                await resp.aclose()
                            except Exception:
                                pass
                    if not retryable:
                        break
                    await asyncio.sleep(0.25)

        if not used_sources and _CACHE["payload"] is not None:
            prev_models = [
                m for m in (_CACHE["payload"].get("models") or [])
                if m.get("source") in ("upstream", "both")
            ]
            for pm in prev_models:
                upstream_models[pm["id"]] = pm

        merged: list[dict[str, Any]] = []
        for mid, entry in upstream_models.items():
            cat = local_catalog.get(mid)
            merged.append({
                "id": mid,
                "display_name": entry.get("display_name") or (cat["display_name"] if cat else mid),
                "owned_by": entry.get("owned_by") or "",
                "endpoints": entry.get("endpoints") or [],
                "context_window": entry.get("context_window") or (cat["context_window"] if cat else None),
                "description": cat["description"] if cat else "",
                "created": entry.get("created"),
                "source": "both" if cat else "upstream",
            })

        for mid, cat in local_catalog.items():
            if mid in upstream_models:
                continue
            merged.append({
                "id": mid,
                "display_name": cat["display_name"],
                "owned_by": "",
                "endpoints": ["codex-catalog"],
                "context_window": cat.get("context_window"),
                "description": cat.get("description") or "",
                "created": None,
                "source": "local_catalog",
            })

        status = "ok" if used_sources else ("no_key" if not creds else "error")
        payload: dict[str, Any] = {
            "status": status,
            "upstream": upstream_safe,
            "upstream_status": upstream_status,
            "upstream_error": "" if used_sources else upstream_error,
            "checked_at": round(time.time(), 1),
            "ttl_seconds": int(CACHE_TTL_S),
            "cached": False,
            "credential_sources": used_sources or [s for s, _ in creds[:1]],
            "upstream_count": len(upstream_models),
            "local_catalog_count": len(local_catalog),
            "catalog_file": "agentrouter-models.json" if local_catalog else "",
            "models": merged,
        }
        _CACHE["checked_at"] = time.time()
        _CACHE["payload"] = payload
        return dict(payload)
