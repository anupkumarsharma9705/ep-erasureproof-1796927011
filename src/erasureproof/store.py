"""SQLite run store.

One database holds every run: principals, canaries, sinks, sweeps, hits,
policy verdicts, patches, artifacts and Codex calls. Evidence is derived
from these rows, so the store is the source of truth for a report.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from . import __version__
from .models import (
    COVERAGE_GAP_ENCODING,
    Artifact,
    Canary,
    CodexCall,
    Hit,
    HitSummary,
    PatchRecord,
    Principal,
    RunInfo,
    RunStatus,
    SinkConfig,
    SweepError,
    SweepPhase,
    Verdict,
    VerdictClass,
)
from .util import json_dumps, new_id, redact_config, sha256_text, utcnow_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    app_name TEXT NOT NULL,
    app_repo TEXT NOT NULL DEFAULT '',
    base_url TEXT NOT NULL DEFAULT '',
    config_hash TEXT NOT NULL DEFAULT '',
    config_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'created',
    started_at TEXT NOT NULL,
    finished_at TEXT,
    parent_run_id TEXT,
    codex_version TEXT,
    codex_model TEXT,
    tool_version TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS principals (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS canaries (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    principal_id TEXT NOT NULL,
    field_type TEXT NOT NULL,
    value TEXT NOT NULL,
    encodings_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sinks (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    sink_key TEXT NOT NULL,
    kind TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    reachable INTEGER NOT NULL DEFAULT 1,
    error TEXT
);

CREATE TABLE IF NOT EXISTS sweeps (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    phase TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL DEFAULT 'running',
    errors_json TEXT NOT NULL DEFAULT '[]',
    warnings_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS hits (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    sweep_id TEXT NOT NULL REFERENCES sweeps(id) ON DELETE CASCADE,
    canary_id TEXT NOT NULL,
    sink_id TEXT NOT NULL,
    location TEXT NOT NULL,
    matched_encoding TEXT NOT NULL DEFAULT '',
    redacted_context TEXT NOT NULL DEFAULT '',
    occurrences INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    pack_id TEXT NOT NULL,
    pack_path TEXT NOT NULL,
    pack_sha256 TEXT NOT NULL,
    manifest_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verdicts (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    hit_id TEXT NOT NULL REFERENCES hits(id) ON DELETE CASCADE,
    verdict_class TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rationale TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS patches (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    branch TEXT NOT NULL,
    diff_path TEXT,
    accepted INTEGER NOT NULL DEFAULT 0,
    violations_before INTEGER NOT NULL DEFAULT 0,
    violations_after INTEGER NOT NULL DEFAULT 0,
    test_status TEXT NOT NULL DEFAULT 'not_run',
    rationale TEXT NOT NULL DEFAULT '',
    author TEXT NOT NULL DEFAULT 'codex',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS codex_calls (
    id TEXT PRIMARY KEY,
    run_id TEXT,
    role TEXT NOT NULL,
    schema_name TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    output_path TEXT,
    cached INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ok',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_started ON runs(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_canaries_run ON canaries(run_id);
CREATE INDEX IF NOT EXISTS idx_sinks_run ON sinks(run_id);
CREATE INDEX IF NOT EXISTS idx_sweeps_run ON sweeps(run_id, phase);
CREATE INDEX IF NOT EXISTS idx_hits_run ON hits(run_id, sweep_id);
CREATE INDEX IF NOT EXISTS idx_hits_canary ON hits(canary_id);
CREATE INDEX IF NOT EXISTS idx_verdicts_run ON verdicts(run_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_run ON artifacts(run_id);
CREATE INDEX IF NOT EXISTS idx_codex_calls_run ON codex_calls(run_id);
"""


def _loads(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return default


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA)

    # ---------------------------------------------------------------- runs
    def create_run(
        self,
        *,
        app_name: str,
        app_repo: str,
        base_url: str,
        config: dict[str, Any],
        parent_run_id: str | None = None,
        codex_version: str | None = None,
        codex_model: str | None = None,
        notes: str = "",
    ) -> RunInfo:
        run_id = new_id("run")
        # Credentials belong in the user's config, not in a shareable evidence
        # pack. Persist a redacted snapshot; sweeps use the in-memory config.
        snapshot = redact_config(config)
        config_json = json_dumps(snapshot, pretty=False)
        started_at = utcnow_iso()
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO runs
                   (id, app_name, app_repo, base_url, config_hash, config_json,
                    status, started_at, parent_run_id, codex_version, codex_model,
                    tool_version, notes)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    run_id,
                    app_name,
                    app_repo,
                    base_url,
                    sha256_text(config_json),
                    config_json,
                    RunStatus.CREATED.value,
                    started_at,
                    parent_run_id,
                    codex_version,
                    codex_model,
                    __version__,
                    notes,
                ),
            )
        return RunInfo(
            id=run_id,
            app_name=app_name,
            app_repo=app_repo,
            base_url=base_url,
            config_hash=sha256_text(config_json),
            config_snapshot=snapshot,
            status=RunStatus.CREATED,
            started_at=started_at,
            parent_run_id=parent_run_id,
            codex_version=codex_version,
            codex_model=codex_model,
            notes=notes,
        )

    def update_run(self, run_id: str, **fields: Any) -> None:
        allowed = {
            "status",
            "finished_at",
            "notes",
            "codex_version",
            "codex_model",
            "base_url",
        }
        updates = {key: value for key, value in fields.items() if key in allowed}
        if not updates:
            return
        assignments = ", ".join(f"{key} = ?" for key in updates)
        with self.connect() as conn:
            conn.execute(
                f"UPDATE runs SET {assignments} WHERE id = ?",
                (*updates.values(), run_id),
            )

    def set_run_status(self, run_id: str, status: RunStatus, *, finished: bool = False) -> None:
        fields: dict[str, Any] = {"status": status.value}
        if finished:
            fields["finished_at"] = utcnow_iso()
        self.update_run(run_id, **fields)

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        return self._run_row(row) if row else None

    def latest_run(self) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
        return self._run_row(row) if row else None

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM runs ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._run_row(row) for row in rows]

    @staticmethod
    def _run_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["config_snapshot"] = _loads(data.pop("config_json", "{}"), {})
        return data

    # ---------------------------------------------------------- principals
    def add_principals(self, principals: list[Principal]) -> None:
        with self.connect() as conn:
            conn.executemany(
                """INSERT INTO principals (id, run_id, label, created_at)
                   VALUES (?, ?, ?, ?)""",
                [(p.id, p.run_id, p.label, p.created_at) for p in principals],
            )

    def get_principals(self, run_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM principals WHERE run_id = ? ORDER BY created_at", (run_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------- canaries
    def add_canaries(self, canaries: list[Canary]) -> None:
        with self.connect() as conn:
            conn.executemany(
                """INSERT INTO canaries
                   (id, run_id, principal_id, field_type, value, encodings_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                [
                    (
                        c.id,
                        c.run_id,
                        c.principal_id,
                        c.field_type.value,
                        c.value,
                        json_dumps(c.encodings),
                        c.created_at,
                    )
                    for c in canaries
                ],
            )

    def get_canaries(self, run_id: str) -> list[Canary]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM canaries WHERE run_id = ? ORDER BY field_type", (run_id,)
            ).fetchall()
        return [
            Canary(
                id=row["id"],
                run_id=row["run_id"],
                principal_id=row["principal_id"],
                field_type=row["field_type"],
                value=row["value"],
                encodings=_loads(row["encodings_json"], {}),
                created_at=row["created_at"],
            )
            for row in rows
        ]

    # ---------------------------------------------------------------- sinks
    def add_sinks(self, run_id: str, sinks: list[SinkConfig]) -> None:
        with self.connect() as conn:
            conn.executemany(
                """INSERT INTO sinks
                   (id, run_id, sink_key, kind, config_json, reachable, error)
                   VALUES (?, ?, ?, ?, ?, 1, NULL)""",
                [
                    (
                        new_id("sink"),
                        run_id,
                        sink.id,
                        sink.kind.value,
                        json_dumps(redact_config(sink.options)),
                    )
                    for sink in sinks
                ],
            )

    def get_sinks(self, run_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM sinks WHERE run_id = ? ORDER BY sink_key", (run_id,)
            ).fetchall()
        result = []
        for row in rows:
            data = dict(row)
            data["config"] = _loads(data.pop("config_json"), {})
            data["reachable"] = bool(data["reachable"])
            result.append(data)
        return result

    def sink_id_for(self, run_id: str, sink_key: str) -> str | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT id FROM sinks WHERE run_id = ? AND sink_key = ?", (run_id, sink_key)
            ).fetchone()
        return row["id"] if row else None

    def mark_sink(self, run_id: str, sink_key: str, *, reachable: bool, error: str | None) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE sinks SET reachable = ?, error = ? WHERE run_id = ? AND sink_key = ?",
                (1 if reachable else 0, error, run_id, sink_key),
            )

    # --------------------------------------------------------------- sweeps
    def start_sweep(self, run_id: str, phase: SweepPhase) -> str:
        sweep_id = new_id("sweep")
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO sweeps (id, run_id, phase, started_at, status)
                   VALUES (?, ?, ?, ?, 'running')""",
                (sweep_id, run_id, phase.value, utcnow_iso()),
            )
        return sweep_id

    def finish_sweep(
        self,
        sweep_id: str,
        errors: list[SweepError],
        *,
        warnings: list[str] | None = None,
        status: str = "completed",
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """UPDATE sweeps
                   SET finished_at = ?, status = ?, errors_json = ?, warnings_json = ?
                   WHERE id = ?""",
                (
                    utcnow_iso(),
                    status,
                    json_dumps([error.model_dump() for error in errors]),
                    json_dumps(warnings or []),
                    sweep_id,
                ),
            )

    def add_hits(self, hits: list[Hit]) -> None:
        if not hits:
            return
        with self.connect() as conn:
            conn.executemany(
                """INSERT INTO hits
                   (id, run_id, sweep_id, canary_id, sink_id, location,
                    matched_encoding, redacted_context, occurrences)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                [
                    (
                        hit.id,
                        hit.run_id,
                        hit.sweep_id,
                        hit.canary_id,
                        hit.sink_id,
                        hit.location,
                        hit.matched_encoding,
                        hit.redacted_context,
                        hit.occurrences,
                    )
                    for hit in hits
                ],
            )

    def get_sweeps(self, run_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM sweeps WHERE run_id = ? ORDER BY started_at", (run_id,)
            ).fetchall()
        result = []
        for row in rows:
            data = dict(row)
            data["errors"] = _loads(data.pop("errors_json"), [])
            data["warnings"] = _loads(data.pop("warnings_json", "[]"), [])
            result.append(data)
        return result

    def get_hits(self, run_id: str, phase: SweepPhase | None = None) -> list[dict[str, Any]]:
        query = """SELECT h.*, s.phase AS phase, s.started_at AS sweep_started_at,
                          sk.sink_key AS sink_key, sk.kind AS kind,
                          c.field_type AS field_type
                   FROM hits h
                   JOIN sweeps s ON s.id = h.sweep_id
                   JOIN sinks sk ON sk.id = h.sink_id
                   JOIN canaries c ON c.id = h.canary_id
                   WHERE h.run_id = ?"""
        params: list[Any] = [run_id]
        if phase:
            query += " AND s.phase = ?"
            params.append(phase.value)
        query += " ORDER BY s.started_at, h.location"
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    # --------------------------------------------------------------- policy
    def save_policy(
        self,
        run_id: str,
        *,
        pack_id: str,
        pack_path: str,
        pack_sha256: str,
        manifest: dict[str, Any],
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO policies
                   (id, run_id, pack_id, pack_path, pack_sha256, manifest_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    new_id("policy"),
                    run_id,
                    pack_id,
                    pack_path,
                    pack_sha256,
                    json_dumps(manifest),
                    utcnow_iso(),
                ),
            )

    def get_policy(self, run_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM policies WHERE run_id = ? ORDER BY created_at DESC LIMIT 1",
                (run_id,),
            ).fetchone()
        if not row:
            return None
        data = dict(row)
        data["manifest"] = _loads(data.pop("manifest_json"), {})
        return data

    # ------------------------------------------------------------- verdicts
    def add_verdicts(self, verdicts: list[Verdict]) -> None:
        if not verdicts:
            return
        with self.connect() as conn:
            conn.executemany(
                """INSERT INTO verdicts
                   (id, run_id, hit_id, verdict_class, rule_id, rationale, evidence_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                [
                    (
                        verdict.id,
                        verdict.run_id,
                        verdict.hit_id,
                        verdict.cls.value,
                        verdict.rule_id,
                        verdict.rationale,
                        json_dumps(verdict.evidence_ids),
                    )
                    for verdict in verdicts
                ],
            )

    def get_verdicts(self, run_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """SELECT v.*, h.canary_id, h.sink_id, h.location, h.matched_encoding,
                          h.redacted_context, s.sink_key, s.kind,
                          c.field_type, c.value AS canary_value
                   FROM verdicts v
                   JOIN hits h ON h.id = v.hit_id
                   JOIN sinks s ON s.id = h.sink_id
                   JOIN canaries c ON c.id = h.canary_id
                   WHERE v.run_id = ?
                   ORDER BY v.verdict_class, s.sink_key, h.location""",
                (run_id,),
            ).fetchall()
        result = []
        for row in rows:
            data = dict(row)
            data["evidence_ids"] = _loads(data.pop("evidence_json"), [])
            result.append(data)
        return result

    def delete_verdicts(self, run_id: str) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM verdicts WHERE run_id = ?", (run_id,))

    # --------------------------------------------------------------- patches
    def add_patch(self, patch: PatchRecord) -> None:
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO patches
                   (id, run_id, branch, diff_path, accepted, violations_before,
                    violations_after, test_status, rationale, author, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    patch.id,
                    patch.run_id,
                    patch.branch,
                    patch.diff_path,
                    int(patch.accepted),
                    patch.violations_before,
                    patch.violations_after,
                    patch.test_status,
                    patch.rationale,
                    patch.author,
                    patch.created_at,
                ),
            )

    def get_patches(self, run_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM patches WHERE run_id = ? ORDER BY created_at", (run_id,)
            ).fetchall()
        result = []
        for row in rows:
            data = dict(row)
            data["accepted"] = bool(data["accepted"])
            result.append(data)
        return result

    # ------------------------------------------------------------- artifacts
    def add_artifact(self, artifact: Artifact) -> None:
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO artifacts (id, run_id, kind, path, sha256, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    artifact.id,
                    artifact.run_id,
                    artifact.kind,
                    artifact.path,
                    artifact.sha256,
                    artifact.created_at,
                ),
            )

    def get_artifacts(self, run_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM artifacts WHERE run_id = ? ORDER BY created_at", (run_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def upsert_artifact(self, artifact: Artifact) -> None:
        with self.connect() as conn:
            conn.execute(
                "DELETE FROM artifacts WHERE run_id = ? AND kind = ? AND path = ?",
                (artifact.run_id, artifact.kind, artifact.path),
            )
            conn.execute(
                """INSERT INTO artifacts (id, run_id, kind, path, sha256, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    artifact.id,
                    artifact.run_id,
                    artifact.kind,
                    artifact.path,
                    artifact.sha256,
                    artifact.created_at,
                ),
            )

    # ----------------------------------------------------------- codex calls
    def log_codex_call(self, call: CodexCall) -> None:
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO codex_calls
                   (id, run_id, role, schema_name, input_hash, output_path,
                    cached, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    call.id,
                    call.run_id,
                    call.role,
                    call.schema_name,
                    call.input_hash,
                    call.output_path,
                    int(call.cached),
                    call.status,
                    call.created_at,
                ),
            )

    def get_codex_calls(self, run_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM codex_calls WHERE run_id = ? ORDER BY created_at", (run_id,)
            ).fetchall()
        result = []
        for row in rows:
            data = dict(row)
            data["cached"] = bool(data["cached"])
            result.append(data)
        return result

    # --------------------------------------------------------------- summary
    def summary(self, run_id: str) -> HitSummary:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT verdict_class, COUNT(*) AS count FROM verdicts WHERE run_id = ? GROUP BY verdict_class",
                (run_id,),
            ).fetchall()
            phases = {
                row["phase"]
                for row in conn.execute(
                    "SELECT DISTINCT phase FROM sweeps WHERE run_id = ?", (run_id,)
                )
            }
            judged_phase = (
                SweepPhase.POST_TIME_TRAVEL.value
                if SweepPhase.POST_TIME_TRAVEL.value in phases
                else SweepPhase.POST_ERASURE.value
            )
            sinks_with_hits = conn.execute(
                """SELECT COUNT(DISTINCT sink_id) FROM hits h
                   JOIN sweeps s ON s.id = h.sweep_id
                   WHERE h.run_id = ? AND s.phase = ? AND h.matched_encoding != ?""",
                (run_id, judged_phase, COVERAGE_GAP_ENCODING),
            ).fetchone()[0]
        counts = {row["verdict_class"]: row["count"] for row in rows}
        total = sum(counts.values())
        return HitSummary(
            total=total,
            violations=counts.get(VerdictClass.VIOLATION.value, 0),
            declared_retention=counts.get(VerdictClass.DECLARED_RETENTION.value, 0),
            unknown=counts.get(VerdictClass.UNKNOWN.value, 0),
            sinks_with_hits=sinks_with_hits,
        )

    def phase_hit_count(self, run_id: str, phase: SweepPhase) -> int:
        with self.connect() as conn:
            row = conn.execute(
                """SELECT COUNT(*) FROM hits h JOIN sweeps s ON s.id = h.sweep_id
                   WHERE h.run_id = ? AND s.phase = ?""",
                (run_id, phase.value),
            ).fetchone()
        return int(row[0]) if row else 0
