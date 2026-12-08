"""Run one app instance through the full ErasureProof pipeline."""

from __future__ import annotations

import socket
from dataclasses import dataclass
from pathlib import Path

from ..config import load_config
from ..pipeline import Console, Pipeline, RunResult
from ..sandbox import AppProcess, CaptureServer, python_app_command
from ..store import Store
from .stage import reset_data_dir, write_demo_files


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@dataclass
class ExecuteResult:
    run: RunResult
    base_url: str
    app_dir: Path
    data_dir: Path


def execute_app_run(
    *,
    store: Store,
    workspace: Path,
    app_dir: Path,
    data_dir: Path,
    label: str,
    parent_run_id: str | None = None,
    config_path: Path | None = None,
    console: Console | None = None,
) -> ExecuteResult:
    """Boot the app, drive the canary suite, and tear everything down."""
    workspace = workspace.resolve()
    app_dir = app_dir.resolve()
    console = console or Console()
    reset_data_dir(data_dir, workspace)
    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    if config_path is None:
        config_path = write_demo_files(
            workspace,
            data_dir=data_dir,
            base_url=base_url,
            config_name=f"erasureproof.{label}.yaml",
        )
    capture = CaptureServer(data_dir / "egress.jsonl")
    log_path = workspace / "logs" / f"{label}-app.log"
    capture.start()
    process = AppProcess(
        python_app_command(
            app_dir / "app.py",
            "--port",
            str(port),
            "--data-dir",
            str(data_dir),
            "--tracker-url",
            capture.url,
        ),
        cwd=app_dir,
        base_url=base_url,
        health_path="/healthz",
        log_path=log_path,
        startup_timeout=30,
    )
    try:
        process.start()
        health = process.wait_until_healthy()
        console.step(f"app healthy on {base_url} ({health['status']})")
        loaded = load_config(config_path)
        # The caller may only know the port at run time; the booted process is
        # the source of truth, so pin the in-memory config to it.
        loaded.config.app.base_url = base_url
        pipeline = Pipeline(
            store,
            loaded,
            parent_run_id=parent_run_id,
            console=console,
        )
        run = pipeline.run()
        return ExecuteResult(run=run, base_url=base_url, app_dir=app_dir, data_dir=data_dir)
    finally:
        process.stop()
        capture.stop()
