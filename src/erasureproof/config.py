"""Project configuration and retention manifest models."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .canary import DEFAULT_FIELDS
from .models import FieldType, SinkConfig
from .util import atomic_write_text, parse_env_ref

CONFIG_FILENAME = "erasureproof.yaml"
MANIFEST_FILENAME = "erasureproof.retention.yaml"


class ConfigError(RuntimeError):
    pass


class AppConfig(BaseModel):
    name: str = "unnamed-app"
    repo: str = "."
    base_url: str = "http://127.0.0.1:8090"
    mode: Literal["local", "compose"] = "local"
    compose_file: str | None = None
    start_command: list[str] | None = None
    health_path: str = "/healthz"
    startup_timeout_seconds: float = 30.0
    request_timeout_seconds: float = 30.0


class FlowStep(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    method: str = "POST"
    path: str
    body: Any = Field(default=None, alias="json")
    form: dict[str, str] | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    params: dict[str, str] | None = None
    expected_status: list[int] = Field(default_factory=lambda: [200, 201, 204])
    capture: dict[str, str] = Field(default_factory=dict)
    optional: bool = False


class FlowsConfig(BaseModel):
    driver: Literal["http", "playwright"] = "http"
    order: list[str] = Field(
        default_factory=lambda: ["signup", "order", "support_ticket", "error_trigger"]
    )
    erase: str = "erase"
    time_travel: list[str] = Field(default_factory=list)
    steps: dict[str, FlowStep] = Field(default_factory=dict)
    principal_count: int = 1


class PolicyConfig(BaseModel):
    pack: str = "dpdp-2025.1"
    pack_path: str | None = None
    manifest: str = MANIFEST_FILENAME


class ReportConfig(BaseModel):
    out_dir: str = "ep-out"
    title: str | None = None
    open_browser: bool = False


class ProjectConfig(BaseModel):
    version: int = 1
    app: AppConfig
    flows: FlowsConfig
    sinks: list[SinkConfig]
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)
    canary_fields: list[FieldType] = Field(default_factory=lambda: list(DEFAULT_FIELDS))


class RetentionDeclaration(BaseModel):
    id: str
    sink: str
    location: str = "*"
    fields: list[FieldType] | None = None
    basis: str
    citation: str | None = None
    max_days: int | None = None
    notes: str = ""


class RetentionManifest(BaseModel):
    version: int = 1
    app: str | None = None
    declarations: list[RetentionDeclaration] = Field(default_factory=list)


class LoadedConfig:
    def __init__(self, config: ProjectConfig, path: Path):
        self.config = config
        self.path = path
        self.root = path.parent

    def resolve(self, value: str | Path) -> Path:
        raw = parse_env_ref(str(value)) or str(value)
        candidate = Path(raw)
        if candidate.is_absolute():
            return candidate
        return (self.root / candidate).resolve()

    def sink_options(self, sink: SinkConfig) -> dict[str, Any]:
        """Resolve path-like sink options against the config root."""
        options = dict(sink.options)
        for key in ("path", "root", "capture", "logs_dir"):
            if key in options and isinstance(options[key], str):
                options[key] = str(self.resolve(options[key]))
        if "paths" in options and isinstance(options["paths"], list):
            options["paths"] = [str(self.resolve(p)) for p in options["paths"]]
        return options

    def manifest_path(self) -> Path:
        return self.resolve(self.config.policy.manifest)

    def load_manifest(self) -> RetentionManifest:
        path = self.manifest_path()
        if not path.exists():
            return RetentionManifest()
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        try:
            return RetentionManifest.model_validate(data)
        except ValidationError as exc:
            raise ConfigError(f"Invalid retention manifest {path}: {exc}") from exc


def load_config(path: str | Path) -> LoadedConfig:
    config_path = Path(path).resolve()
    if not config_path.exists():
        raise ConfigError(f"Config not found: {config_path}")
    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {config_path}: {exc}") from exc
    try:
        config = ProjectConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"Invalid config {config_path}:\n{exc}") from exc
    if not config.sinks:
        raise ConfigError("At least one sink must be configured.")
    return LoadedConfig(config=config, path=config_path)


def discover_config(start: Path | None = None) -> Path:
    current = (start or Path.cwd()).resolve()
    for directory in [current, *current.parents]:
        candidate = directory / CONFIG_FILENAME
        if candidate.exists():
            return candidate
    raise ConfigError(
        f"No {CONFIG_FILENAME} found in {current} or its parents. Run `ep init` first."
    )


def dump_config(config: ProjectConfig) -> str:
    return yaml.safe_dump(
        config.model_dump(mode="json", exclude_none=True, by_alias=True),
        sort_keys=False,
        allow_unicode=True,
    )


def write_config(path: Path, config: ProjectConfig) -> None:
    atomic_write_text(path, dump_config(config), encoding="utf-8")


def write_manifest(path: Path, manifest: RetentionManifest) -> None:
    text = yaml.safe_dump(
        manifest.model_dump(mode="json", exclude_none=True),
        sort_keys=False,
        allow_unicode=True,
    )
    atomic_write_text(path, text, encoding="utf-8")


def default_config(
    *,
    app_name: str,
    base_url: str,
    data_dir: str,
    repo: str = ".",
    extra_steps: dict[str, FlowStep] | None = None,
    canary_fields: list[FieldType] | None = None,
) -> ProjectConfig:
    """A sensible starter config for a Compose-style web app."""
    base = data_dir.rstrip("/\\")
    steps = {
        "signup": FlowStep(
            method="POST",
            path="/api/signup",
            body={
                "name": "${name}",
                "email": "${email}",
                "phone": "${phone}",
                "password": "CanaryPass123!",
            },
            expected_status=[200, 201],
        ),
        "order": FlowStep(
            method="POST",
            path="/api/orders",
            body={
                "item": "Masala Dosa",
                "quantity": 2,
                "address": "${address}",
                "phone": "${phone}",
            },
            expected_status=[200, 201],
        ),
        "support_ticket": FlowStep(
            method="POST",
            path="/api/support/tickets",
            body={
                "subject": "Canary support request",
                "message": "Please contact me at ${email} or ${phone}.",
            },
            expected_status=[200, 201],
        ),
        "error_trigger": FlowStep(method="GET", path="/api/debug/boom", expected_status=[500]),
        "erase": FlowStep(
            method="POST",
            path="/api/account/erase",
            body={"confirm": True},
            expected_status=[200, 202],
        ),
    }
    if extra_steps:
        steps.update(extra_steps)
    exercise_order = [name for name in steps if name != "erase"]
    return ProjectConfig(
        app=AppConfig(name=app_name, base_url=base_url, repo=repo),
        flows=FlowsConfig(order=exercise_order, erase="erase", steps=steps),
        sinks=[
            SinkConfig(id="app-db", kind="sqlite", options={"path": f"{base}/app.db"}),
            SinkConfig(id="app-logs", kind="logs", options={"paths": [f"{base}/logs"]}),
            SinkConfig(id="session-cache", kind="files", options={"root": f"{base}/cache"}),
            SinkConfig(id="search-index", kind="files", options={"root": f"{base}/search"}),
            SinkConfig(id="object-store", kind="files", options={"root": f"{base}/objects"}),
            SinkConfig(id="error-tracker", kind="egress", options={"capture": f"{base}/egress.jsonl"}),
            SinkConfig(id="backups", kind="files", options={"root": f"{base}/backups"}),
        ],
        canary_fields=canary_fields or list(DEFAULT_FIELDS),
    )
