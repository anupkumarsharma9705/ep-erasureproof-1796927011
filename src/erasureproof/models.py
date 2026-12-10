"""Domain models shared by the store, pipeline and reporters."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from .util import utcnow_iso

# Sentinel for synthetic hits that mark a sink which could not be fully swept
# (missing driver, unreadable path, truncated scan). These are not detections;
# they exist so the judge can turn "we could not look" into an UNKNOWN verdict
# instead of a silent pass.
COVERAGE_GAP_ENCODING = "coverage-gap"


class FieldType(StrEnum):
    EMAIL = "email"
    NAME = "name"
    PHONE = "phone"
    ADDRESS = "address"
    PAN = "pan"
    FREE_TEXT = "free_text"


class SinkKind(StrEnum):
    SQLITE = "sqlite"
    POSTGRES = "postgres"
    REDIS = "redis"
    OPENSEARCH = "opensearch"
    FILES = "files"
    LOGS = "logs"
    EGRESS = "egress"
    DOCKER_LOGS = "docker_logs"


class SweepPhase(StrEnum):
    PRE_ERASURE = "pre_erasure"
    POST_ERASURE = "post_erasure"
    POST_TIME_TRAVEL = "post_time_travel"


class VerdictClass(StrEnum):
    VIOLATION = "violation"
    DECLARED_RETENTION = "declared_retention"
    UNKNOWN = "unknown"


class RunStatus(StrEnum):
    CREATED = "created"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    ABORTED = "aborted"


class Principal(BaseModel):
    id: str
    run_id: str
    label: str
    created_at: str = Field(default_factory=utcnow_iso)


class Canary(BaseModel):
    id: str
    run_id: str
    principal_id: str
    field_type: FieldType
    value: str
    encodings: dict[str, str]
    created_at: str = Field(default_factory=utcnow_iso)


class SinkConfig(BaseModel):
    id: str
    kind: SinkKind
    options: dict[str, Any] = Field(default_factory=dict)

    @property
    def label(self) -> str:
        return self.id


class SinkState(BaseModel):
    id: str
    run_id: str
    sink_key: str
    kind: SinkKind
    config: dict[str, Any] = Field(default_factory=dict)
    reachable: bool = True
    error: str | None = None


class CanaryMatch(BaseModel):
    canary_id: str
    encoding: str
    index: int
    context: str = ""


class Hit(BaseModel):
    id: str
    run_id: str
    sweep_id: str
    canary_id: str
    sink_id: str
    location: str
    matched_encoding: str
    redacted_context: str = ""
    occurrences: int = 1


class SweepError(BaseModel):
    sink_id: str
    message: str


class SweepResult(BaseModel):
    id: str
    run_id: str
    phase: SweepPhase
    started_at: str
    finished_at: str
    status: str = "completed"
    errors: list[SweepError] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    hits: list[Hit] = Field(default_factory=list)


class Verdict(BaseModel):
    id: str
    run_id: str
    hit_id: str
    cls: VerdictClass
    rule_id: str
    rationale: str
    evidence_ids: list[str] = Field(default_factory=list)


class PatchRecord(BaseModel):
    id: str
    run_id: str
    branch: str
    diff_path: str | None = None
    accepted: bool = False
    violations_before: int = 0
    violations_after: int = 0
    test_status: str = "not_run"
    rationale: str = ""
    author: str = "codex"
    created_at: str = Field(default_factory=utcnow_iso)


class CodexCall(BaseModel):
    id: str
    run_id: str | None
    role: str
    schema_name: str
    input_hash: str
    output_path: str | None
    cached: bool = False
    status: str = "ok"
    created_at: str = Field(default_factory=utcnow_iso)


class Artifact(BaseModel):
    id: str
    run_id: str
    kind: str
    path: str
    sha256: str
    created_at: str = Field(default_factory=utcnow_iso)


class RunInfo(BaseModel):
    id: str
    app_name: str
    app_repo: str
    base_url: str
    config_hash: str
    config_snapshot: dict[str, Any] = Field(default_factory=dict)
    status: RunStatus = RunStatus.CREATED
    started_at: str = Field(default_factory=utcnow_iso)
    finished_at: str | None = None
    parent_run_id: str | None = None
    codex_version: str | None = None
    codex_model: str | None = None
    notes: str = ""


class HitSummary(BaseModel):
    total: int = 0
    violations: int = 0
    declared_retention: int = 0
    unknown: int = 0
    sinks_with_hits: int = 0
