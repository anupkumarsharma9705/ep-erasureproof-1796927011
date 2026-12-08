"""Codex CLI wrapper with schema-bound outputs and a replay cache.

`codex exec` writes the final message with -o/--output-last-message. We
validate the JSON shape, cache it by input hash, and record every call so a
demo can be replayed without network or model latency.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..models import CodexCall
from ..store import Store
from ..util import json_dumps, new_id, sha256_text, truncate, utcnow_iso


class CodexError(RuntimeError):
    pass


class CodexUnavailable(CodexError):
    pass


@dataclass
class CodexResult:
    data: dict[str, Any]
    output_path: Path
    cached: bool
    model: str | None
    duration_ms: int
    stdout_tail: str = ""


class CodexRunner:
    def __init__(
        self,
        store: Store,
        cache_dir: str | Path,
        *,
        executable: str = "codex",
        model: str | None = None,
        timeout_seconds: int = 300,
        max_calls: int = 20,
    ):
        self.store = store
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.executable = executable
        self.model = model or os.environ.get("EP_CODEX_MODEL")
        self.timeout_seconds = timeout_seconds
        self.max_calls = max_calls
        self.calls = 0

    @property
    def available(self) -> bool:
        return shutil.which(self.executable) is not None

    def version(self) -> str | None:
        if not self.available:
            return None
        try:
            result = subprocess.run(
                [self.executable, "--version"],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            return result.stdout.strip() or None
        except (OSError, subprocess.TimeoutExpired):
            return None

    def _repo_head(self, workdir: Path) -> str:
        try:
            result = subprocess.run(
                ["git", "-C", str(workdir), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            return result.stdout.strip() if result.returncode == 0 else ""
        except OSError:
            return ""

    def run(
        self,
        *,
        run_id: str | None,
        role: str,
        prompt: str,
        schema_path: str | Path,
        workdir: str | Path,
        output_path: str | Path,
        sandbox: str = "read-only",
        cache: bool = True,
    ) -> CodexResult:
        if not self.available:
            raise CodexUnavailable(
                "the `codex` CLI is not on PATH; use replay mode or install Codex"
            )
        self.calls += 1
        if self.calls > self.max_calls:
            raise CodexError(f"per-run Codex call budget exhausted ({self.max_calls})")
        workdir = Path(workdir).resolve()
        output_path = Path(output_path)
        schema_path = Path(schema_path).resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        input_hash = sha256_text(
            json_dumps(
                {
                    "role": role,
                    "prompt": prompt,
                    "schema": schema,
                    "sandbox": sandbox,
                    "head": self._repo_head(workdir),
                }
            )
        )
        cache_file = self.cache_dir / f"{role}-{input_hash}.json"
        if cache and cache_file.exists():
            output_path.write_text(cache_file.read_text(encoding="utf-8"), encoding="utf-8")
            data = json.loads(output_path.read_text(encoding="utf-8"))
            self.store.log_codex_call(
                CodexCall(
                    id=new_id("codex"),
                    run_id=run_id,
                    role=role,
                    schema_name=schema_path.name,
                    input_hash=input_hash,
                    output_path=str(output_path),
                    cached=True,
                    status="cached",
                    created_at=utcnow_iso(),
                )
            )
            return CodexResult(
                data=data,
                output_path=output_path,
                cached=True,
                model=self.model,
                duration_ms=0,
            )

        command = [
            self.executable,
            "exec",
            "--skip-git-repo-check",
            "--sandbox",
            sandbox,
            "--cd",
            str(workdir),
            "--output-schema",
            str(schema_path),
            "--output-last-message",
            str(output_path),
            prompt,
        ]
        if self.model:
            command[3:3] = ["--model", self.model]
        started = time.perf_counter()
        try:
            process = subprocess.run(
                command,
                cwd=workdir,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            self.store.log_codex_call(
                CodexCall(
                    id=new_id("codex"),
                    run_id=run_id,
                    role=role,
                    schema_name=schema_path.name,
                    input_hash=input_hash,
                    output_path=None,
                    cached=False,
                    status="timeout",
                    created_at=utcnow_iso(),
                )
            )
            raise CodexError(f"codex {role} timed out after {self.timeout_seconds}s") from exc
        duration_ms = int((time.perf_counter() - started) * 1000)
        if process.returncode != 0:
            self.store.log_codex_call(
                CodexCall(
                    id=new_id("codex"),
                    run_id=run_id,
                    role=role,
                    schema_name=schema_path.name,
                    input_hash=input_hash,
                    output_path=None,
                    cached=False,
                    status=f"exit-{process.returncode}",
                    created_at=utcnow_iso(),
                )
            )
            raise CodexError(
                f"codex {role} failed with exit {process.returncode}: "
                f"{truncate(process.stderr or process.stdout or '', 500)}"
            )
        if not output_path.exists():
            raise CodexError(f"codex {role} produced no output at {output_path}")
        try:
            data = json.loads(output_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise CodexError(f"codex {role} output is not JSON: {exc}") from exc
        required = schema.get("required", [])
        missing = [key for key in required if key not in data]
        if missing:
            raise CodexError(f"codex {role} output missing required keys: {missing}")
        if cache:
            cache_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
        self.store.log_codex_call(
            CodexCall(
                id=new_id("codex"),
                run_id=run_id,
                role=role,
                schema_name=schema_path.name,
                input_hash=input_hash,
                output_path=str(output_path),
                cached=False,
                status="ok",
                created_at=utcnow_iso(),
            )
        )
        return CodexResult(
            data=data,
            output_path=output_path,
            cached=False,
            model=self.model,
            duration_ms=duration_ms,
            stdout_tail=truncate(process.stdout or "", 500),
        )
