"""Store summaries must follow the phase that was actually judged."""

from __future__ import annotations

import json
from pathlib import Path

from erasureproof.canary import mint_canaries
from erasureproof.models import (
    Hit,
    Principal,
    SinkConfig,
    SweepPhase,
    Verdict,
    VerdictClass,
)
from erasureproof.store import Store
from erasureproof.util import REDACTED_VALUE, redact_config


def test_sinks_with_hits_uses_judged_phase(tmp_path: Path) -> None:
    store = Store(tmp_path / "ep.db")
    run = store.create_run(
        app_name="demo",
        app_repo=".",
        base_url="http://127.0.0.1:1",
        config={},
    )
    principal = Principal(id="principal_1", run_id=run.id, label="p1")
    store.add_principals([principal])
    canaries = mint_canaries(run.id, principal.id)
    store.add_canaries(canaries)
    store.add_sinks(
        run.id,
        [SinkConfig(id="sink-a", kind="files"), SinkConfig(id="sink-b", kind="files")],
    )
    sink_a = store.sink_id_for(run.id, "sink-a")
    sink_b = store.sink_id_for(run.id, "sink-b")
    assert sink_a and sink_b
    post_erasure = store.start_sweep(run.id, SweepPhase.POST_ERASURE)
    post_time_travel = store.start_sweep(run.id, SweepPhase.POST_TIME_TRAVEL)

    stale = Hit(
        id="hit_stale",
        run_id=run.id,
        sweep_id=post_erasure,
        canary_id=canaries[0].id,
        sink_id=sink_a,
        location="a:1",
        matched_encoding="plain",
    )
    judged = Hit(
        id="hit_judged",
        run_id=run.id,
        sweep_id=post_time_travel,
        canary_id=canaries[1].id,
        sink_id=sink_b,
        location="b:1",
        matched_encoding="plain",
    )
    store.add_hits([stale, judged])
    store.add_verdicts(
        [
            Verdict(
                id="verdict_1",
                run_id=run.id,
                hit_id=judged.id,
                cls=VerdictClass.VIOLATION,
                rule_id="DPDP-R8-ERASE",
                rationale="residual",
            )
        ]
    )

    summary = store.summary(run.id)
    assert summary.violations == 1
    assert summary.total == 1
    # Only sink-b belongs to the judged post-time-travel phase.
    assert summary.sinks_with_hits == 1


def test_credentials_are_redacted_from_persisted_evidence(tmp_path: Path) -> None:
    store = Store(tmp_path / "ep.db")
    secret = "Super" + "Secret123"
    dsn = f"postgresql://qa_user:{secret}@127.0.0.1:5432/app"
    config = {
        "flows": {
            "steps": {
                "signup": {"headers": {"Authorization": f"Bearer {secret}"}},
            }
        },
        "sinks": [
            {"id": "app-db", "kind": "postgres", "options": {"dsn": dsn}},
            {
                "id": "search",
                "kind": "opensearch",
                "options": {"url": "http://127.0.0.1:9200", "password": secret},
            },
        ],
    }

    run = store.create_run(
        app_name="demo",
        app_repo=".",
        base_url="http://127.0.0.1:1",
        config=config,
    )
    snapshot = store.get_run(run.id)["config_snapshot"]
    assert secret not in json.dumps(snapshot)
    assert snapshot["sinks"][0]["options"]["dsn"] == "postgresql://qa_user:***@127.0.0.1:5432/app"
    assert snapshot["sinks"][1]["options"]["password"] == REDACTED_VALUE
    assert (
        snapshot["flows"]["steps"]["signup"]["headers"]["Authorization"] == REDACTED_VALUE
    )

    store.add_sinks(
        run.id,
        [SinkConfig(id="app-db", kind="postgres", options={"dsn": dsn})],
    )
    sink = store.get_sinks(run.id)[0]
    assert secret not in json.dumps(sink["config"])
    assert sink["config"]["dsn"] == "postgresql://qa_user:***@127.0.0.1:5432/app"


def test_redact_config_keeps_non_secret_urls_intact() -> None:
    assert redact_config({"url": "http://127.0.0.1:9200"})["url"] == "http://127.0.0.1:9200"
