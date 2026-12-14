r"""
service.py -- Headless background supervisor for AgentRouter Unified Proxy (Claude + Codex).
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parent
_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _load_env(repo_root: Path) -> None:
    env_path = repo_root / ".env"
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


class RotatingFileLogger:
    def __init__(self, log_path: Path, max_kb: int = 2048) -> None:
        self.log_path = log_path
        self.max_bytes = max(64, max_kb) * 1024
        self._lock = threading.Lock()
        self._count = 0
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def _rotate_if_needed(self) -> None:
        try:
            if self.log_path.is_file() and self.log_path.stat().st_size > self.max_bytes:
                backup = Path(f"{self.log_path}.1")
                if backup.exists():
                    backup.unlink(missing_ok=True)
                self.log_path.replace(backup)
        except OSError:
            pass

    def write(self, level: str, message: str) -> None:
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._append(f"{stamp} [{level}] {message}\n")

    def write_raw(self, raw_line: str) -> None:
        clean = raw_line.rstrip("\r\n")
        if not clean:
            return
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._append(f"{stamp} {clean}\n")

    def _append(self, line: str) -> None:
        with self._lock:
            if self._count % 50 == 0:
                self._rotate_if_needed()
            self._count += 1
            try:
                with self.log_path.open("a", encoding="utf-8", errors="replace") as fh:
                    fh.write(line)
            except OSError:
                pass


def _resolve_worker_python() -> str:
    if sys.platform == "win32":
        venv_py = ROOT / ".venv" / "Scripts" / "python.exe"
        if venv_py.is_file():
            return str(venv_py)
        sibling = Path(sys.executable).with_name("python.exe")
        if sibling.is_file():
            return str(sibling)
    else:
        venv_py = ROOT / ".venv" / "bin" / "python"
        if venv_py.is_file():
            return str(venv_py)
    return sys.executable


def _probe_connect_host(bind_host: str) -> str:
    cleaned = (bind_host or "").strip().strip("[]")
    if cleaned in ("", "0.0.0.0", "*"):
        return "127.0.0.1"
    if cleaned in ("::", "::0"):
        return "::1"
    return cleaned


def _format_url_host(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _probe_our_health(port: int, host: str = "127.0.0.1", timeout_s: float = 3.0) -> bool:
    url = f"http://{_format_url_host(_probe_connect_host(host))}:{port}/_health"
    try:
        with urllib.request.urlopen(url, timeout=timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return data.get("status") == "ok" and data.get("proxy") == "agentrouter-proxy"
    except (urllib.error.URLError, OSError, ValueError):
        return False


def _is_port_busy(port: int, host: str = "127.0.0.1") -> bool:
    connect_host = _probe_connect_host(host)
    family = socket.AF_INET6 if ":" in connect_host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            return s.connect_ex((connect_host, port)) == 0
    except OSError:
        return False


def _stop_child(proc: Optional[subprocess.Popen[Any]]) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=3.0)
        except Exception:
            pass
    except Exception:
        pass


def main(argv: Optional[list[str]] = None) -> int:
    _load_env(ROOT)
    parser = argparse.ArgumentParser(description="Headless supervisor for AgentRouter Unified Proxy.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PROXY_PORT", "8787")))
    parser.add_argument("--max-log-kb", type=int, default=2048)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    args.host = (args.host or "").strip() or "127.0.0.1"

    os.environ["PROXY_PORT"] = str(args.port)
    if args.verbose:
        os.environ["PROXY_VERBOSE"] = "1"
    os.environ.setdefault("PYTHONIOENCODING", "utf-8:replace")

    logger = RotatingFileLogger(ROOT / "logs" / "proxy.log", max_kb=args.max_log_kb)
    pid_path = ROOT / "logs" / "service.pid"

    if _is_port_busy(args.port, args.host):
        if _probe_our_health(args.port, args.host):
            logger.write("ok   ", f"proxy already healthy on {args.host}:{args.port} -- exiting cleanly")
            return 0
        logger.write("fail ", f"port {args.port} occupied by another process -- leaving untouched")
        return 2

    worker_python = _resolve_worker_python()
    try:
        pid_path.parent.mkdir(parents=True, exist_ok=True)
        pid_path.write_text(f"{os.getpid()}\n", encoding="utf-8")
    except OSError:
        pass

    stop_event = threading.Event()
    child_lock = threading.Lock()
    active_child: dict[str, Optional[subprocess.Popen[Any]]] = {"proc": None}

    def handle_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()
        with child_lock:
            _stop_child(active_child["proc"])

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, handle_signal)
            except (ValueError, OSError):
                pass

    backoff = 2
    max_backoff = 30
    rapid_failures = 0

    try:
        while not stop_event.is_set():
            started_at = time.monotonic()
            cmd = [
                worker_python, "-m", "uvicorn", "proxy:app",
                "--host", args.host, "--port", str(args.port),
                "--timeout-keep-alive", "600", "--log-level", "warning", "--no-access-log",
            ]
            kwargs: dict[str, Any] = {
                "cwd": str(ROOT),
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.PIPE,
                "stderr": subprocess.STDOUT,
                "text": True,
                "encoding": "utf-8",
                "errors": "replace",
                "bufsize": 1,
            }
            if _CREATE_NO_WINDOW:
                kwargs["creationflags"] = _CREATE_NO_WINDOW

            logger.write("start", f"starting headless uvicorn on {args.host}:{args.port}")
            proc = subprocess.Popen(cmd, **kwargs)
            with child_lock:
                active_child["proc"] = proc

            try:
                assert proc.stdout is not None
                for line in proc.stdout:
                    logger.write_raw(line)
                    if stop_event.is_set():
                        break
            finally:
                with child_lock:
                    _stop_child(proc)
                    active_child["proc"] = None

            if stop_event.is_set():
                break

            code = proc.returncode if proc.returncode is not None else "unknown"
            ran_for = time.monotonic() - started_at
            logger.write("warn ", f"uvicorn exited with code {code} after {ran_for:.0f}s")

            if _is_port_busy(args.port, args.host):
                logger.write("fail ", f"port {args.port} occupied while restarting -- stopping")
                return 2

            if ran_for >= 60.0:
                backoff = 2
                rapid_failures = 0
            else:
                rapid_failures += 1

            if rapid_failures >= 10:
                logger.write("fail ", f"uvicorn failed {rapid_failures} times rapidly -- exiting")
                return 1

            logger.write("warn ", f"restarting in {backoff}s (rapid failures: {rapid_failures})")
            if stop_event.wait(backoff):
                break
            backoff = min(backoff * 2, max_backoff)
        return 0
    finally:
        stop_event.set()
        with child_lock:
            _stop_child(active_child["proc"])
        try:
            if pid_path.is_file() and pid_path.read_text(encoding="utf-8").strip() == str(os.getpid()):
                pid_path.unlink(missing_ok=True)
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
