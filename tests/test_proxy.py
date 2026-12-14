import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import claude_engine as ce  # noqa: E402
import codex_engine as xe  # noqa: E402
import model_discovery as md  # noqa: E402
import proxy as p  # noqa: E402


class _FakeResp:
    def __init__(self, status_code: int, headers: dict[str, str], chunks: list[bytes]) -> None:
        self.status_code = status_code
        self.headers = httpx.Headers(headers)
        self._chunks = chunks

    async def aread(self) -> bytes:
        return b"".join(self._chunks)

    async def aiter_bytes(self):
        for c in self._chunks:
            yield c

    async def aiter_raw(self):
        for c in self._chunks:
            yield c

    async def aclose(self) -> None:
        return None


class _FakeClient:
    def __init__(self, script: list[tuple[int, dict[str, str], list[bytes]]]) -> None:
        self.script = list(script)
        self.requests: list[dict[str, Any]] = []
        self.is_closed = False

    def build_request(self, method: str, url: str, headers=None, content=None, params=None):
        body = content or b""
        self.requests.append({"method": method, "url": url, "headers": dict(headers or {}), "body": body})
        return httpx.Request(method, url, headers=headers, content=body)

    async def send(self, request: httpx.Request, stream: bool = False):
        status, hdrs, chunks = self.script.pop(0)
        return _FakeResp(status, hdrs, chunks)

    async def aclose(self) -> None:
        self.is_closed = True


def _valid_claude_sse(text: str = "ok") -> list[bytes]:
    return [
        'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[],"model":"claude-opus-5","stop_reason":null,"usage":{"input_tokens":1,"output_tokens":0}}}\n\n'.encode(),
        'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'.encode(),
        f'event: content_block_delta\ndata: {{"type":"content_block_delta","index":0,"delta":{{"type":"text_delta","text":"{text}"}}}}\n\n'.encode(),
        'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}\n\n'.encode(),
        'event: message_stop\ndata: {"type":"message_stop"}\n\n'.encode(),
    ]


def test_unified_health_and_stats() -> None:
    client = TestClient(p.app)
    r = client.get("/_health")
    assert r.status_code == 200
    d = r.json()
    assert d["proxy"] == "agentrouter-proxy"
    assert d["claude"]["endpoint"] == "/v1/messages"
    assert d["codex"]["endpoint"] == "/v1/responses"

    s = client.get("/_stats")
    assert s.status_code == 200
    assert "codex" in s.json()


def test_claude_messages_route_and_502_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ce, "BACKOFF_BASE_MS", 1)
    fake = _FakeClient([
        (502, {"content-type": "application/json"}, [b"bad gateway"]),
        (200, {"content-type": "text/event-stream"}, _valid_claude_sse("ar-claude-ok")),
    ])
    monkeypatch.setattr(ce, "_SHARED_CLIENT", fake)

    client = TestClient(p.app)
    r = client.post(
        "/v1/messages",
        headers={"authorization": "Bearer sk-ar-test"},
        json={"model": "claude-opus-5", "max_tokens": 16, "stream": True, "messages": [{"role": "user", "content": "hi"}]},
    )
    assert r.status_code == 200
    assert b"ar-claude-ok" in r.content
    assert len(fake.requests) == 2


def test_codex_responses_resource_mismatch_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(xe, "RETRY_DELAY_MS", 1)
    mismatch = b'{"error":{"message":"The requested item was created under a different **** OpenAI resource."}}'
    ok_sse = b'data: {"type":"response.created","response":{"id":"resp_1"}}\n\ndata: {"type":"response.completed","response":{"id":"resp_1"}}\n\n'
    fake = _FakeClient([
        (400, {"content-type": "application/json"}, [mismatch]),
        (200, {"content-type": "text/event-stream"}, [ok_sse]),
    ])
    monkeypatch.setattr(xe, "_SHARED_CLIENT", fake)

    client = TestClient(p.app)
    r = client.post(
        "/v1/responses",
        headers={"authorization": "Bearer sk-ar-codex"},
        json={
            "model": "gpt-6-astra",
            "previous_response_id": "resp_old",
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello"}]}],
            "stream": True,
        },
    )
    assert r.status_code == 200
    assert b"response.completed" in r.content
    assert len(fake.requests) == 2
    retried_body = json.loads(fake.requests[1]["body"])
    assert "previous_response_id" not in retried_body


def test_codex_telemetry_and_model_discovery_panel(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    md._reset_cache_for_tests()
    monkeypatch.setattr(md.Path, "home", lambda: tmp_path)
    for var in ("AGENTROUTER_API_KEY", "CODEX_GATEWAY_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AGENTROUTER_API_KEY", "sk-ar-discovery-secret-test")
    monkeypatch.setattr(md, "_read_local_catalog", lambda: {
        "gpt-6.2-sol": {"id": "gpt-6.2-sol", "display_name": "gpt-6.2-sol", "context_window": 272000, "description": ""},
        "gpt-6-astra": {"id": "gpt-6-astra", "display_name": "gpt-6-astra", "context_window": 272000, "description": ""},
    })
    fake_ar = _FakeClient([
        (200, {"content-type": "application/json"}, [b'{"data":[{"id":"deepseek-v4.1-flash","owned_by":"custom","supported_endpoint_types":["openai","anthropic"]}],"success":true}']),
        (200, {"content-type": "application/json"}, [b'{"data":[{"id":"deepseek-v4.1-flash","owned_by":"custom","supported_endpoint_types":["openai","anthropic"]},{"id":"gpt-6.2-sol","owned_by":"custom","supported_endpoint_types":["openai"]}],"success":true}']),
    ])
    monkeypatch.setattr(ce, "_SHARED_CLIENT", fake_ar)

    ok_sse = b'data: {"type":"response.created","response":{"id":"resp_2"}}\n\ndata: {"type":"response.completed","response":{"id":"resp_2"}}\n\n'
    fake_codex = _FakeClient([
        (200, {"content-type": "text/event-stream"}, [ok_sse]),
    ])
    monkeypatch.setattr(xe, "_SHARED_CLIENT", fake_codex)

    client = TestClient(p.app)
    h = client.get("/_health").json()
    assert h["stream_mode"] == ce.STREAM_MODE

    before_req = client.get("/_stats").json()["total_requests"]
    r_codex = client.post(
        "/v1/responses",
        headers={"authorization": "Bearer sk-ar-codex-live"},
        json={"model": "gpt-6.2-sol", "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "ping"}]}], "stream": True},
    )
    assert r_codex.status_code == 200
    stats_after = client.get("/_stats").json()
    assert stats_after["total_requests"] == before_req + 1
    assert stats_after["codex"]["http_requests"] >= 1
    assert stats_after["codex"]["http_successful"] >= 1
    evs = client.get("/_events").json()["events"]
    assert any("[codex]" in ev["text"] and isinstance(ev.get("seconds"), (int, float)) for ev in evs)

    md._reset_cache_for_tests()
    m1 = client.get("/_models")
    assert m1.status_code == 200
    d1 = m1.json()
    assert d1["status"] == "ok"
    assert d1["upstream_count"] == 1
    assert d1["cached"] is False
    assert "sk-ar-discovery-secret-test" not in m1.text

    m2 = client.get("/_models")
    assert m2.json()["cached"] is True
    assert len(fake_ar.requests) == 1

    m3 = client.get("/_models?refresh=1")
    d3 = m3.json()
    assert d3["cached"] is False
    assert d3["upstream_count"] == 2
    assert len(fake_ar.requests) == 2

    ui_html = client.get("/_ui").text
    assert "Model discovery" in ui_html
    assert "/_models" in ui_html
