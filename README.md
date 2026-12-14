# AgentRouter Unified Proxy

Local loopback compatibility and resilience proxy for `https://agentrouter.org` (`http://127.0.0.1:8787`), serving both **Claude Code** (`/v1/messages`) and **Codex** (`/v1/responses`) through one process and live telemetry dashboard.

## Features

- **Claude Code (`/v1/messages`)**
  - Pre-commit SSE priming, empty-200 / `5xx` retries, and exponential backoff.
  - Junk SSE frame filtering, historical image pruning (`35` latest), SSE `: ping` keepalives, recovery checkpoints, and resilient DNS fallback.
- **Codex (`/v1/responses`)**
  - Automatic recovery on cross-resource Azure/OpenAI `400` mismatch errors via sanitized stateless payload fallback.
  - Pre-commit SSE priming, rate-limit stagger, keep-alive connection pooling, and static DNS fallback.
- **Monitoring UI (`/_ui`) & Discovery (`/_models`)**
  - Live request counters, event feed, blocked-turn recovery status, and merged upstream + local model catalog without exposing credentials.

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Point your clients at `http://127.0.0.1:8787`:

- **Claude Code** (`~/.claude/settings.json`):
  - `"ANTHROPIC_BASE_URL": "http://127.0.0.1:8787"`
- **Codex** (`~/.codex/config.toml`):
  - `base_url = "http://127.0.0.1:8787/v1"`

## Running & Tests

- Foreground / Background: `.\start-proxy.ps1` or `.\start-proxy.ps1 -Background`
- Windows logon autostart: `.\install-autostart.ps1` (`AgentRouterProxy` scheduled task) / `.\uninstall-autostart.ps1`
- Endpoints: `/_health`, `/_stats`, `/_recovery`, `/_events`, `/_models`, `/_ui`
- Tests: `.\.venv\Scripts\python.exe -m pytest tests\test_proxy.py -v`
