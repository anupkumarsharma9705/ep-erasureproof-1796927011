"""The seeded demo must fail before a fix and pass after one."""

from __future__ import annotations

from pathlib import Path

from erasureproof.demo import execute_app_run, stage_demo
from erasureproof.fixer import propose_fix, verify_fix
from erasureproof.models import VerdictClass
from erasureproof.pipeline import Console
from erasureproof.store import Store


def test_demo_baseline_fails_then_fix_is_proven(tmp_path: Path) -> None:
    workspace = tmp_path / "demo"
    app_dir = stage_demo(workspace)
    out_dir = workspace / "erasureproof-out"
    store = Store(out_dir / "ep.db")
    progress = Console(quiet=True)

    baseline = execute_app_run(
        store=store,
        workspace=workspace,
        app_dir=app_dir,
        data_dir=workspace / "data-baseline",
        label="baseline",
        console=progress,
    )
    assert baseline.run.ok, baseline.run.error
    summary = store.summary(baseline.run.run_id)
    assert summary.violations > 0
    assert summary.declared_retention > 0
    assert summary.unknown > 0

    violations = [
        row
        for row in store.get_verdicts(baseline.run.run_id)
        if row["verdict_class"] == VerdictClass.VIOLATION.value
    ]
    proposal = propose_fix(
        store=store,
        workspace=workspace,
        out_dir=out_dir,
        baseline_run_id=baseline.run.run_id,
        violations=violations,
        use_codex=False,
        console=progress,
    )
    assert proposal.ok, proposal.error
    assert proposal.diff_path and proposal.diff_path.exists()

    verification = verify_fix(
        store=store,
        workspace=workspace,
        out_dir=out_dir,
        baseline_run_id=baseline.run.run_id,
        proposal=proposal,
        console=progress,
    )
    assert verification.accepted, verification.error
    assert verification.test_status == "passed"
    assert verification.violations_after == 0
    fixed_summary = store.summary(verification.fixed_run_id or "")
    assert fixed_summary.declared_retention > 0
    assert fixed_summary.unknown > 0
    assert verification.report_path and Path(verification.report_path).exists()
