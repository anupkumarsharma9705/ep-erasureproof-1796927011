"""A sink that could not be fully swept must become UNKNOWN, never a pass."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from erasureproof.config import load_config
from erasureproof.models import FieldType, SweepPhase
from erasureproof.pipeline import Console, Pipeline
from erasureproof.store import Store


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
