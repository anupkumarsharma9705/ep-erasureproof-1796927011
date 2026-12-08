"""Start and health-check an application process for a local sandbox."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import IO, Any

import httpx

from ..util import truncate


class AppStartError(RuntimeError):
    pass


class AppProcess:
    def __init__(
        self,
        command: list[str],
        *,
        cwd: str | Path,
        base_url: str,
        health_path: str = "/healthz",
        env: dict[str, str] | None = None,
        log_path: str | Path | None = None,
        startup_timeout: float = 30.0,
    ):
        self.command = command
        self.cwd = Path(cwd)
        self.base_url = base_url.rstrip("/")
        self.health_path = health_path
        self.env = {**os.environ, **(env or {})}
        self.log_path = Path(log_path) if log_path else self.cwd / "app-process.log"
        self.startup_timeout = startup_timeout
        self.process: subprocess.Popen[bytes] | None = None
        self._log_handle: IO[bytes] | None = None

    @property
    def url(self) -> str:
        return self.base_url

    def start(self) -> AppProcess:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_handle = self.log_path.open("ab")
        self.process = subprocess.Popen(
            self.command,
            cwd=self.cwd,
            env=self.env,
            stdout=self._log_handle,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
        return self

    def wait_until_healthy(self) -> dict[str, Any]:
        deadline = time.monotonic() + self.startup_timeout
        last_error: str | None = None
        while time.monotonic() < deadline:
            if self.process and self.process.poll() is not None:
                raise AppStartError(
                    f"app exited with code {self.process.returncode}. "
                    f"Log tail: {self.log_tail()}"
                )
            try:
                response = httpx.get(self.base_url + self.health_path, timeout=2.0)
                if response.status_code < 500:
                    return {"status": response.status_code, "body": truncate(response.text)}
                last_error = f"health returned {response.status_code}"
            except httpx.HTTPError as exc:
                last_error = str(exc)
            time.sleep(0.25)
        raise AppStartError(
            f"app did not become healthy within {self.startup_timeout:.0f}s: {last_error}. "
            f"Log tail: {self.log_tail()}"
        )

    def log_tail(self, lines: int = 40) -> str:
        try:
            content = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            return "\n".join(content[-lines:])
        except OSError:
            return "(no log)"

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.process = None
        if self._log_handle is not None:
            self._log_handle.close()
            self._log_handle = None

    def __enter__(self) -> AppProcess:
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()


def python_app_command(script: Path, *args: str) -> list[str]:
    return [sys.executable, str(script), *args]
