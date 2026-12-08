"""Config-driven HTTP flow driver.

The harness does not trust a canary until the application has actually been
exercised. This driver signs a synthetic principal up, drives the real user
journeys, captures identifiers the app returns, and triggers errors.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from ..canary import CanaryIndex
from ..config import FlowsConfig, FlowStep
from ..util import truncate

TEMPLATE_RE = re.compile(r"\$\{([a-zA-Z0-9_]+)\}")


class FlowError(RuntimeError):
    def __init__(self, step: str, message: str):
        self.step = step
        super().__init__(f"flow step '{step}' failed: {message}")


@dataclass
class StepResult:
    name: str
    method: str
    url: str
    status: int | None
    ok: bool
    duration_ms: int
    error: str | None = None
    response_excerpt: str = ""


@dataclass
class FlowReport:
    steps: list[StepResult] = field(default_factory=list)
    values: dict[str, str] = field(default_factory=dict)
    ok: bool = True
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "error": self.error,
            "values": self.values,
            "steps": [step.__dict__ for step in self.steps],
        }


def render_value(value: Any, context: dict[str, str]) -> Any:
    if isinstance(value, str):
        return TEMPLATE_RE.sub(lambda match: context.get(match.group(1), match.group(0)), value)
    if isinstance(value, dict):
        return {key: render_value(item, context) for key, item in value.items()}
    if isinstance(value, list):
        return [render_value(item, context) for item in value]
    return value


def _extract_path(payload: Any, path: str) -> Any:
    current = payload
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            current = current[index] if index < len(current) else None
        else:
            return None
    return current


class HttpDriver:
    kind = "http"

    def __init__(
        self,
        flows: FlowsConfig,
        *,
        base_url: str,
        index: CanaryIndex,
        timeout_seconds: float = 30.0,
        verify_ssl: bool = False,
    ):
        self.flows = flows
        self.base_url = base_url.rstrip("/")
        self.index = index
        self.timeout_seconds = timeout_seconds
        self.verify_ssl = verify_ssl
        self.context: dict[str, str] = index.values()
        self.report = FlowReport(values=self.context)
        # One client keeps the synthetic principal's session cookies across
        # signup, order, support and erase steps.
        self.client = httpx.Client(
            timeout=self.timeout_seconds,
            verify=self.verify_ssl,
            follow_redirects=True,
        )

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> HttpDriver:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _url(self, path: str) -> str:
        if path.startswith(("http://", "https://")):
            return path
        return self.base_url + "/" + path.lstrip("/")

    def _record_capture(self, step: FlowStep, response: httpx.Response) -> None:
        if not step.capture:
            return
        try:
            payload = response.json()
        except ValueError:
            payload = None
        for name, expression in step.capture.items():
            value: Any = None
            if expression == "status":
                value = response.status_code
            elif expression.startswith("json.") and payload is not None:
                value = _extract_path(payload, expression[5:])
            elif expression.startswith("header."):
                value = response.headers.get(expression[7:])
            elif expression.startswith("cookie."):
                value = response.cookies.get(expression[7:])
            elif expression == "text":
                value = response.text
            if value is not None:
                self.context[name] = str(value)
                self.report.values[name] = str(value)

    def run_step(self, name: str, *, raise_on_failure: bool = True) -> StepResult:
        step = self.flows.steps.get(name)
        if step is None:
            error = f"no such flow step '{name}' in config"
            result = StepResult(name=name, method="?", url="?", status=None, ok=False, duration_ms=0, error=error)
            self.report.steps.append(result)
            self.report.ok = False
            self.report.error = error
            if raise_on_failure:
                raise FlowError(name, error)
            return result

        method = step.method.upper()
        path = render_value(step.path, self.context)
        url = self._url(path)
        json_payload = render_value(step.body, self.context) if step.body is not None else None
        form_payload = render_value(step.form, self.context) if step.form else None
        headers = render_value(step.headers, self.context)
        params = render_value(step.params, self.context)
        started = time.perf_counter()
        try:
            response = self.client.request(
                method,
                url,
                json=json_payload,
                data=form_payload,
                headers=headers,
                params=params,
            )
            duration_ms = int((time.perf_counter() - started) * 1000)
            if response.status_code not in step.expected_status:
                excerpt = truncate(response.text)
                result = StepResult(
                    name=name,
                    method=method,
                    url=url,
                    status=response.status_code,
                    ok=False,
                    duration_ms=duration_ms,
                    error=f"unexpected status {response.status_code}; expected {step.expected_status}",
                    response_excerpt=excerpt,
                )
            else:
                self._record_capture(step, response)
                result = StepResult(
                    name=name,
                    method=method,
                    url=url,
                    status=response.status_code,
                    ok=True,
                    duration_ms=duration_ms,
                    response_excerpt=truncate(response.text),
                )
        except httpx.HTTPError as exc:
            duration_ms = int((time.perf_counter() - started) * 1000)
            result = StepResult(
                name=name,
                method=method,
                url=url,
                status=None,
                ok=False,
                duration_ms=duration_ms,
                error=str(exc),
            )
        self.report.steps.append(result)
        if not result.ok:
            self.report.ok = False
            self.report.error = result.error
            if raise_on_failure and not step.optional:
                raise FlowError(name, result.error or "unknown error")
        return result

    def run_steps(self, names: list[str], *, raise_on_failure: bool = True) -> FlowReport:
        for name in names:
            self.run_step(name, raise_on_failure=raise_on_failure)
        return self.report
