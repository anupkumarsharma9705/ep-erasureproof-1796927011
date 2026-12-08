"""Sweeper registry. Optional drivers degrade to a clear warning."""

from __future__ import annotations

from typing import Any

from ..canary import CanaryIndex
from ..models import SinkKind
from .base import BaseSweeper
from .files import EgressSweeper, FilesSweeper, LogsSweeper
from .structured import (
    DockerLogsSweeper,
    OpenSearchSweeper,
    PostgresSweeper,
    RedisSweeper,
    SqliteSweeper,
)

SWEEPER_CLASSES: dict[SinkKind, type[BaseSweeper]] = {
    SinkKind.SQLITE: SqliteSweeper,
    SinkKind.POSTGRES: PostgresSweeper,
    SinkKind.REDIS: RedisSweeper,
    SinkKind.OPENSEARCH: OpenSearchSweeper,
    SinkKind.FILES: FilesSweeper,
    SinkKind.LOGS: LogsSweeper,
    SinkKind.EGRESS: EgressSweeper,
    SinkKind.DOCKER_LOGS: DockerLogsSweeper,
}


def build_sweeper(
    sink_key: str,
    kind: SinkKind,
    options: dict[str, Any],
    index: CanaryIndex,
) -> BaseSweeper:
    try:
        sweeper_cls = SWEEPER_CLASSES[SinkKind(kind)]
    except (KeyError, ValueError) as exc:
        raise ValueError(f"Unsupported sink kind: {kind}") from exc
    return sweeper_cls(sink_key=sink_key, options=options, index=index)
