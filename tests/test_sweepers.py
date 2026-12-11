"""Sweepers find what they claim to find, and only read."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from erasureproof.canary import CanaryIndex, mint_canaries
from erasureproof.models import FieldType
from erasureproof.sweepers.base import SweepOutput
from erasureproof.sweepers.files import EgressSweeper, FilesSweeper, LogsSweeper
from erasureproof.sweepers.structured import OpenSearchSweeper, SqliteSweeper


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
    # A hard-coded ignore rule is unscanned scope, not proof of cleanliness.
    assert any(
        ".venv" in warning and "contents not verified" in warning
        for warning in output.warnings
    )


def test_files_sweeper_warns_when_symlink_is_not_followed(tmp_path: Path) -> None:
    index, canaries = make_index()
    root = tmp_path / "files"
    root.mkdir()
    target = tmp_path / "outside.txt"
    target.write_text(canaries[FieldType.EMAIL].value, encoding="utf-8")
    link = root / "link.txt"
    try:
        link.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable: {exc}")

    output = FilesSweeper("files", {"root": str(root)}, index).sweep()
    assert output.hits == []
    assert any("symlink not followed" in warning for warning in output.warnings)


def test_hit_context_redacts_every_canary_on_the_line(tmp_path: Path) -> None:
    index, canaries = make_index()
    email = canaries[FieldType.EMAIL]
    phone = canaries[FieldType.PHONE]
    line = f"email={email.value} phone={phone.value}\n"
    (tmp_path / "both.txt").write_text(line, encoding="utf-8")

    output = FilesSweeper("files", {"root": str(tmp_path)}, index).sweep()
    hits = {hit.canary_id: hit for hit in output.hits}
    assert set(hits) == {email.id, phone.id}
    for hit in hits.values():
        assert email.value not in hit.redacted_context
        assert phone.value not in hit.redacted_context


def test_sqlite_without_rowid_locations_are_content_addressed(tmp_path: Path) -> None:
    index, canaries = make_index()
    email = canaries[FieldType.EMAIL]

    def make_db(path: Path, rows: list[tuple[str, str]]) -> None:
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE people (id TEXT PRIMARY KEY, email TEXT NOT NULL) WITHOUT ROWID"
        )
        conn.executemany("INSERT INTO people (id, email) VALUES (?, ?)", rows)
        conn.commit()
        conn.close()

    first = tmp_path / "a.db"
    second = tmp_path / "b.db"
    make_db(first, [("m", email.value)])
    make_db(second, [("a", "clean@example.invalid"), ("m", email.value)])

    first_hits = SqliteSweeper("db", {"path": str(first)}, index).sweep()
    second_hits = SqliteSweeper("db", {"path": str(second)}, index).sweep()
    first_locations = [hit.location for hit in first_hits.hits if hit.canary_id == email.id]
    second_locations = [hit.location for hit in second_hits.hits if hit.canary_id == email.id]

    assert first_locations == second_locations
    assert first_locations
    # An unrelated row must not shift the same logical row's location.
    assert "#0." not in first_locations[0]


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


class _FakeResponse:
    def __init__(self, payload: dict) -> None:
        self._payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return self._payload


class _FakeOpenSearchClient:
    """Serves one initial search page, then the queued scroll pages."""

    def __init__(self, pages: list[dict], **_kwargs) -> None:
        self._pages = list(pages)
        self._scrolls = 0

    def __enter__(self) -> _FakeOpenSearchClient:
        return self

    def __exit__(self, *exc_info) -> bool:
        return False

    def post(self, url: str, **_kwargs) -> _FakeResponse:
        if url.endswith("/_search"):
            return _FakeResponse(self._pages[0])
        self._scrolls += 1
        if self._scrolls < len(self._pages):
            return _FakeResponse(self._pages[self._scrolls])
        return _FakeResponse({"hits": {"hits": []}})

    def delete(self, *_args, **_kwargs) -> _FakeResponse:
        return _FakeResponse({})


def _opensearch_pages(count: int, needle: str) -> list[dict]:
    docs = [
        {"_index": "people", "_id": str(item), "_source": {"email": needle}}
        for item in range(count)
    ]
    return [
        {"hits": {"hits": docs}, "_scroll_id": "s0"},
        {"hits": {"hits": []}, "_scroll_id": "s0"},
    ]


def _sweep_opensearch(
    monkeypatch, index: CanaryIndex, pages: list[dict], **options
) -> SweepOutput:
    monkeypatch.setattr(
        "erasureproof.sweepers.structured.httpx.Client",
        lambda **_kwargs: _FakeOpenSearchClient(pages),
    )
    return OpenSearchSweeper(
        "search",
        {"url": "http://fake", "index": "people", **options},
        index,
    ).sweep()


def test_opensearch_exact_document_limit_is_not_flagged(monkeypatch) -> None:
    index, canaries = make_index()
    pages = _opensearch_pages(2, canaries[FieldType.EMAIL].value)
    output = _sweep_opensearch(monkeypatch, index, pages, max_docs=2)

    assert len(output.hits) == 2
    assert not any("document limit" in warning for warning in output.warnings)


def test_opensearch_document_limit_beyond_index_warns(monkeypatch) -> None:
    index, canaries = make_index()
    pages = _opensearch_pages(3, canaries[FieldType.EMAIL].value)
    output = _sweep_opensearch(monkeypatch, index, pages, max_docs=2)

    assert any("document limit 2 reached" in warning for warning in output.warnings)


def test_opensearch_hit_limit_warns_when_documents_remain(monkeypatch) -> None:
    index, canaries = make_index()
    pages = _opensearch_pages(3, canaries[FieldType.EMAIL].value)
    output = _sweep_opensearch(monkeypatch, index, pages, max_docs=50, max_hits=1)

    assert len(output.hits) == 1
    assert any("hit limit 1 reached" in warning for warning in output.warnings)
