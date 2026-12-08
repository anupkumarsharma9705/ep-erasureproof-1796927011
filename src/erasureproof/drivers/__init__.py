"""Flow drivers."""

from __future__ import annotations

from ..canary import CanaryIndex
from ..config import FlowsConfig
from .http import FlowReport, HttpDriver


def build_driver(
    flows: FlowsConfig,
    *,
    base_url: str,
    index: CanaryIndex,
    timeout_seconds: float = 30.0,
) -> HttpDriver:
    if flows.driver == "playwright":
        # The Playwright driver is a planned extension. Falling back silently
        # would hide that from the evidence pack, so refuse explicitly.
        raise NotImplementedError(
            "The Playwright flow driver is not in this build. "
            "Set flows.driver: http or install the browser extra when it lands."
        )
    return HttpDriver(
        flows,
        base_url=base_url,
        index=index,
        timeout_seconds=timeout_seconds,
    )


__all__ = ["FlowReport", "HttpDriver", "build_driver"]
