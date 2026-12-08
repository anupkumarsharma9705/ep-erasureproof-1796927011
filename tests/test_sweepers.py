"""Sweepers find what they claim to find, and only read."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from erasureproof.canary import CanaryIndex, mint_canaries
from erasureproof.models import FieldType
from erasureproof.sweepers.files import EgressSweeper, FilesSweeper, LogsSweeper
from erasureproof.sweepers.structured import SqliteSweeper


def make_index():
    canaries = mint_canaries("run_1", "principal_1")
    return CanaryIndex(canaries), {c.field_type: c for c in canaries}


def test_sqlite_sweeper_reports_table_row_and_column(tmp_path: Path) -> None:
    index, canaries = make_index()
    db = tmp_path / "app.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    conn.execute(
        "INSERT INTO users (name, email) VALUES (?, ?)",
        (canaries[FieldType.NAME].value, canaries[FieldType.EMAIL].value),
    )
    conn.commit()
    conn.close()

    output = SqliteSweeper("app-db", {"path": str(db)}, index).sweep()
    locations = {hit.location for hit in output.hits}
    assert "users#1.name" in locations
    assert "users#1.email" in locations
    assert output.warnings == []


def test_files_sweeper_scans_nested_cache_and_ignores_venv(tmp_path: Path) -> None:
    index, canaries = make_index()
    cache = tmp_path / "cache"
    (cache / "session").mkdir(parents=True)
    (cache / "session" / "one.json").write_text(
        json.dumps({"email": canaries[FieldType.EMAIL].value}), encoding="utf-8"
    )
    (cache / ".venv").mkdir()
    (cache / ".venv" / "ignored.json").write_text(
        canaries[FieldType.EMAIL].value, encoding="utf-8"
    )

    output = FilesSweeper("session-cache", {"root": str(cache)}, index).sweep()
    assert len(output.hits) == 1
    assert output.hits[0].canary_id == canaries[FieldType.EMAIL].id


def test_logs_sweeper_reports_line_numbers(tmp_path: Path) -> None:
    index, canaries = make_index()
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "app.log").write_text(
        "line one is clean\n"
        f"line two email={canaries[FieldType.EMAIL].value}\n"
        f"line three phone={canaries[FieldType.PHONE].value}\n",
        encoding="utf-8",
    )
    output = LogsSweeper("app-logs", {"paths": [str(logs)]}, index).sweep()
    locations = {(hit.location, hit.canary_id) for hit in output.hits}
    assert ("app.log:2", canaries[FieldType.EMAIL].id) in locations
    assert ("app.log:3", canaries[FieldType.PHONE].id) in locations


def test_egress_sweeper_reads_capture_jsonl(tmp_path: Path) -> None:
    index, canaries = make_index()
    capture = tmp_path / "egress.jsonl"
    record = {
        "method": "POST",
        "url": "/collect",
        "body": json.dumps({"email": canaries[FieldType.EMAIL].value}),
    }
    capture.write_text(json.dumps(record) + "\n", encoding="utf-8")
    output = EgressSweeper("error-tracker", {"capture": str(capture)}, index).sweep()
    assert len(output.hits) == 1
    assert output.hits[0].location.startswith("egress#1 POST")


def test_missing_paths_degrade_to_warnings(tmp_path: Path) -> None:
    index, _ = make_index()
    output = FilesSweeper("cache", {"root": str(tmp_path / "missing")}, index).sweep()
    assert output.hits == []
    assert any("does not exist" in warning for warning in output.warnings)
    egress = EgressSweeper("egress", {"capture": str(tmp_path / "missing.jsonl")}, index).sweep()
    assert egress.hits == []
    assert egress.warnings
