"""Store summaries must follow the phase that was actually judged."""

from __future__ import annotations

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
