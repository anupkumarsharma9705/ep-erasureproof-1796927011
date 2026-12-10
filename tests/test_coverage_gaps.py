"""A sink that could not be fully swept must become UNKNOWN, never a pass."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import erasureproof.pipeline.orchestrator as orchestrator
from erasureproof.config import load_config
from erasureproof.drivers.http import FlowReport, StepResult
from erasureproof.models import FieldType, SweepPhase
from erasureproof.pipeline import Console, Pipeline
from erasureproof.store import Store


class RecordingConsole(Console):
    def __init__(self) -> None:
        super().__init__(quiet=True)
        self.steps: list[str] = []
        self.details: list[str] = []

    def step(self, message: str) -> None:
        self.steps.append(message)

    def detail(self, message: str) -> None:
        self.details.append(message)


class StubDriver:
    """A flow driver whose outcomes are fixed, so failures are testable."""

    def __init__(self, *, step: StepResult | None = None, erase_ok: bool = True) -> None:
        self.step = step
        self.erase_ok = erase_ok

    def run_steps(self, names: list[str], *, raise_on_failure: bool = True) -> FlowReport:
        steps = [self.step] if self.step else []
        return FlowReport(steps=steps, ok=all(item.ok for item in steps))

    def run_step(self, name: str, *, raise_on_failure: bool = True) -> StepResult:
        return StepResult(
            name=name,
            method="POST",
            url="http://127.0.0.1:1/erase",
            status=200 if self.erase_ok else None,
            ok=self.erase_ok,
            duration_ms=1,
            error=None if self.erase_ok else "connection refused",
        )


def _write_config(tmp_path: Path, sink_yaml: str) -> Path:
    config = tmp_path / "erasureproof.yaml"
    config.write_text(
        f"""version: 1
app:
  name: fixture
  repo: {tmp_path.as_posix()}
  base_url: http://127.0.0.1:1
flows:
  order: []
  erase: erase
  steps: {{}}
sinks:
{sink_yaml}
report:
  out_dir: out
""",
        encoding="utf-8",
    )
    return config


def _prepare(tmp_path: Path, sink_yaml: str) -> tuple[Pipeline, Store]:
    loaded = load_config(_write_config(tmp_path, sink_yaml))
    store = Store(loaded.resolve("out") / "ep.db")
    pipeline = Pipeline(store, loaded, console=Console(quiet=True))
    pipeline.prepare()
    return pipeline, store


def _sweep_and_judge(pipeline: Pipeline, store: Store) -> None:
    pipeline.sweep(SweepPhase.POST_ERASURE)
    pipeline.judge()


def test_sqlite_row_limit_becomes_unknown(tmp_path: Path) -> None:
    pipeline, store = _prepare(
        tmp_path,
        f"""  - id: app-db
    kind: sqlite
    options:
      path: {(tmp_path / "app.db").as_posix()}
      max_rows: 2""",
    )
    assert pipeline.run_id is not None
    email = next(
        canary
        for canary in store.get_canaries(pipeline.run_id)
        if canary.field_type is FieldType.EMAIL
    )
    conn = sqlite3.connect(tmp_path / "app.db")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
    conn.execute("INSERT INTO users (email) VALUES ('clean-one@example.invalid')")
    conn.execute("INSERT INTO users (email) VALUES ('clean-two@example.invalid')")
    conn.execute("INSERT INTO users (email) VALUES (?)", (email.value,))
    conn.commit()
    conn.close()

    _sweep_and_judge(pipeline, store)

    summary = store.summary(pipeline.run_id)
    assert summary.violations == 0
    assert summary.unknown >= 1
    # The synthetic gap marker is not a real detection.
    assert summary.sinks_with_hits == 0
    verdicts = store.get_verdicts(pipeline.run_id)
    gap = [row for row in verdicts if row["rule_id"] == "EP-COVERAGE-GAP"]
    assert gap, verdicts
    assert "row limit" in gap[0]["rationale"]


def test_missing_files_root_becomes_unknown(tmp_path: Path) -> None:
    pipeline, store = _prepare(
        tmp_path,
        f"""  - id: cache
    kind: files
    options:
      root: {(tmp_path / "does-not-exist").as_posix()}""",
    )

    _sweep_and_judge(pipeline, store)

    assert pipeline.run_id is not None
    summary = store.summary(pipeline.run_id)
    assert summary.violations == 0
    assert summary.unknown >= 1
    verdicts = store.get_verdicts(pipeline.run_id)
    gap = [row for row in verdicts if row["rule_id"] == "EP-COVERAGE-GAP"]
    assert gap, verdicts
    assert "does not exist" in gap[0]["rationale"]


def test_sqlite_table_at_exact_row_limit_is_not_flagged(tmp_path: Path) -> None:
    pipeline, store = _prepare(
        tmp_path,
        f"""  - id: app-db
    kind: sqlite
    options:
      path: {(tmp_path / "app.db").as_posix()}
      max_rows: 2""",
    )
    assert pipeline.run_id is not None
    email = next(
        canary
        for canary in store.get_canaries(pipeline.run_id)
        if canary.field_type is FieldType.EMAIL
    )
    conn = sqlite3.connect(tmp_path / "app.db")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
    conn.execute("INSERT INTO users (email) VALUES ('clean-one@example.invalid')")
    conn.execute("INSERT INTO users (email) VALUES (?)", (email.value,))
    conn.commit()
    conn.close()

    _sweep_and_judge(pipeline, store)

    # Two rows scanned against a limit of two is complete coverage, not a gap.
    sweeps = store.get_sweeps(pipeline.run_id)
    assert all("row limit" not in warning for warning in sweeps[0]["warnings"])
    assert all(row["rule_id"] != "EP-COVERAGE-GAP" for row in store.get_verdicts(pipeline.run_id))


def test_report_headline_is_honest_about_gaps(tmp_path: Path) -> None:
    pipeline, store = _prepare(
        tmp_path,
        f"""  - id: cache
    kind: files
    options:
      root: {(tmp_path / "does-not-exist").as_posix()}""",
    )
    _sweep_and_judge(pipeline, store)

    paths = pipeline.report()
    html = Path(paths["html"]).read_text(encoding="utf-8")
    assert "Erasure unverified" in html
    assert "The delete button told the truth" not in html


def test_clean_sink_produces_no_gap(tmp_path: Path) -> None:
    (tmp_path / "cache").mkdir()
    pipeline, store = _prepare(
        tmp_path,
        f"""  - id: cache
    kind: files
    options:
      root: {(tmp_path / "cache").as_posix()}""",
    )

    _sweep_and_judge(pipeline, store)

    assert pipeline.run_id is not None
    summary = store.summary(pipeline.run_id)
    assert summary.unknown == 0
    assert summary.violations == 0
    assert store.get_verdicts(pipeline.run_id) == []


def test_zero_pre_erasure_hits_cannot_prove_erasure(tmp_path: Path) -> None:
    (tmp_path / "cache").mkdir()
    pipeline, store = _prepare(
        tmp_path,
        f"""  - id: cache
    kind: files
    options:
      root: {(tmp_path / "cache").as_posix()}""",
    )
    assert pipeline.run_id is not None

    # The canary never landed anywhere: both sweeps are clean, but there is no
    # positive control proving the sweeper can see the canary at all.
    pipeline.sweep(SweepPhase.PRE_ERASURE)
    pipeline.sweep(SweepPhase.POST_ERASURE)
    summary = pipeline.judge()

    assert summary.violations == 0
    assert summary.unknown >= 1
    gap = [
        row for row in store.get_verdicts(pipeline.run_id) if row["rule_id"] == "EP-COVERAGE-GAP"
    ]
    assert gap, store.get_verdicts(pipeline.run_id)
    assert "before erasure" in gap[0]["rationale"]

    html = Path(pipeline.report()["html"]).read_text(encoding="utf-8")
    assert "Erasure unverified" in html
    assert "The delete button told the truth" not in html
    # The hero must not claim flows were driven when no flow artifact exists.
    assert "drove the real" not in html


def test_optional_flow_failure_marks_scope_unknown(
    tmp_path: Path, monkeypatch
) -> None:
    (tmp_path / "cache").mkdir()
    pipeline, store = _prepare(
        tmp_path,
        f"""  - id: cache
    kind: files
    options:
      root: {(tmp_path / "cache").as_posix()}""",
    )
    assert pipeline.run_id is not None
    recording = RecordingConsole()
    pipeline.console = recording
    failed = StepResult(
        name="signup",
        method="POST",
        url="http://127.0.0.1:1/api/signup",
        status=None,
        ok=False,
        duration_ms=1,
        error="connection refused",
    )
    monkeypatch.setattr(
        orchestrator, "build_driver", lambda *args, **kwargs: StubDriver(step=failed)
    )
    pipeline.exercise()
    assert any("signup" in reason for reason in pipeline.unverified_reasons)

    # Prove this is not just the zero-pre-hit control: a canary lands and is
    # observed before erasure, then the post-erasure sweep is clean.
    canary = store.get_canaries(pipeline.run_id)[0]
    cached = tmp_path / "cache" / "session.json"
    cached.write_text(json.dumps({"email": canary.value}), encoding="utf-8")
    pipeline.sweep(SweepPhase.PRE_ERASURE)
    assert store.get_hits(pipeline.run_id, SweepPhase.PRE_ERASURE)
    cached.unlink()
    pipeline.driver = StubDriver()
    pipeline.erase()
    pipeline.sweep(SweepPhase.POST_ERASURE)
    summary = pipeline.judge()

    assert summary.violations == 0
    assert summary.unknown >= 1
    gap = [
        row for row in store.get_verdicts(pipeline.run_id) if row["rule_id"] == "EP-COVERAGE-GAP"
    ]
    assert any("flow step 'signup' failed" in row["rationale"] for row in gap), gap

    html = Path(pipeline.report()["html"]).read_text(encoding="utf-8")
    assert "Erasure unverified" in html
    assert "The delete button told the truth" not in html
    assert "drove the real" not in html
    assert "request was filed" in html


def test_failed_erase_is_logged_as_failed(tmp_path: Path) -> None:
    (tmp_path / "cache").mkdir()
    pipeline, _store = _prepare(
        tmp_path,
        f"""  - id: cache
    kind: files
    options:
      root: {(tmp_path / "cache").as_posix()}""",
    )
    recording = RecordingConsole()
    pipeline.console = recording
    pipeline.driver = StubDriver(erase_ok=False)

    pipeline.erase()

    assert any("erasure request 'erase' failed" in reason for reason in pipeline.unverified_reasons)
    assert any("erase: FAILED" in detail for detail in recording.details)
    assert not any("erase: ok" in detail for detail in recording.details)
