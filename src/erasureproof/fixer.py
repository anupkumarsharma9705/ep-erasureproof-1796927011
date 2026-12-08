"""Propose a fix, then prove it on a fresh worktree.

Acceptance rule: the app's own tests pass AND the canary re-run shows fewer
violations. Nothing Codex writes is trusted without that re-run.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import default_config, write_config
from .demo.execute import execute_app_run
from .demo.stage import (
    PATCH_PATH,
    cleanup_verify_worktrees,
    write_demo_files,
)
from .models import Artifact, PatchRecord
from .pipeline import Console
from .report import generate_reports
from .store import Store
from .util import new_id, sha256_file, utcnow_iso

CODEX_SCHEMA = Path(__file__).resolve().parent / "codex" / "schemas" / "fix.schema.json"


class FixError(RuntimeError):
    pass


@dataclass
class FixProposal:
    ok: bool
    branch: str = ""
    diff_path: Path | None = None
    author: str = "codex-replay"
    summary: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


@dataclass
class FixVerification:
    accepted: bool
    fixed_run_id: str | None
    test_status: str
    violations_before: int
    violations_after: int | None
    report_path: str | None = None
    error: str | None = None


def acceptance_verdict(
    *, test_status: str, violations_before: int, violations_after: int
) -> tuple[bool, str, str | None]:
    """The one acceptance rule, kept pure so it can be tested directly.

    A fix is accepted only when the app's own tests passed AND a fresh canary
    run reduced the violation count. A canary improvement with unproven tests
    is not a fix.
    """
    if test_status != "passed":
        return (
            False,
            f"Patch rejected: the app's own tests were not proven to pass "
            f"({test_status}). A canary improvement alone is not enough.",
            f"app tests {test_status}; fix cannot be accepted",
        )
    if violations_after >= violations_before:
        return (
            False,
            f"Patch rejected: violations did not drop "
            f"({violations_before} → {violations_after}).",
            "violations did not drop",
        )
    return (
        True,
        f"Re-run reduced violations from {violations_before} to "
        f"{violations_after}; the app's own tests passed.",
        None,
    )


def _git(workspace: Path, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(workspace), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
        timeout=180,
    )


def _fix_prompt(violations: list[dict[str, Any]], workspace: Path) -> str:
    lines = [
        "You are the Fixer role in ErasureProof, a DPDP erasure verifier.",
        "The repository contains a demo web app under app/. A canary run found",
        "personal-data residuals after a verified erasure request.",
        "",
        "Fix the application so that a future erasure removes the canary from",
        "every sink the application controls: relational rows, search index,",
        "session cache, logs and third-party payloads.",
        "",
        "Constraints:",
        "- Keep the order and invoice records declared in erasureproof.retention.yaml.",
        "- Do not weaken or delete the app's tests.",
        "- Never add network calls, credentials or telemetry.",
        "- Only edit files inside this repository.",
        "- Run the app's test suite if useful; the harness will run it again.",
        "",
        "Residual findings (violations only):",
    ]
    for violation in violations:
        lines.append(
            f"- sink={violation['sink_key']} location={violation['location']} "
            f"field={violation.get('field_type', '?')} rule={violation['rule_id']}"
        )
    lines.extend(
        [
            "",
            "Return a JSON object matching fix.schema.json. The harness captures",
            "the git diff itself; do not describe the diff in the JSON.",
            f"Repository root: {workspace}",
        ]
    )
    return "\n".join(lines)


def propose_fix(
    *,
    store: Store,
    workspace: Path,
    out_dir: Path,
    baseline_run_id: str,
    violations: list[dict[str, Any]],
    use_codex: bool = False,
    console: Console | None = None,
) -> FixProposal:
    console = console or Console()
    workspace = workspace.resolve()
    branch = f"ep/fix-{baseline_run_id[-8:]}"
    cleanup_verify_worktrees(workspace)
    try:
        _git(workspace, ["checkout", "-B", branch, "ep-baseline"])
    except subprocess.CalledProcessError as exc:
        return FixProposal(
            ok=False,
            branch=branch,
            error=f"could not create fix branch: {exc.stderr or exc.stdout}",
        )
    summary: dict[str, Any] = {}
    author = "codex-replay"
    applied = False
    if use_codex:
        from .codex import CodexError, CodexRunner

        runner = CodexRunner(store, out_dir / "codex-cache")
        if runner.available:
            console.step("asking Codex to propose a fix (workspace-write)")
            output_path = out_dir / "runs" / baseline_run_id / "codex-fix.json"
            try:
                result = runner.run(
                    run_id=baseline_run_id,
                    role="fixer",
                    prompt=_fix_prompt(violations, workspace),
                    schema_path=CODEX_SCHEMA,
                    workdir=workspace,
                    output_path=output_path,
                    sandbox="workspace-write",
                    cache=False,
                )
                summary = result.data
                author = "codex" + (f"/{result.model}" if result.model else "")
                applied = True
                console.detail(f"Codex fixer finished in {result.duration_ms} ms")
            except CodexError as exc:
                console.detail(f"live Codex fix failed: {exc}; falling back to replay patch")
        else:
            console.detail("codex CLI not found; using the recorded replay patch")
    if not applied:
        try:
            _git(workspace, ["apply", "--whitespace=nowarn", str(PATCH_PATH)])
        except subprocess.CalledProcessError as exc:
            _git(workspace, ["reset", "--hard", "ep-baseline"], check=False)
            return FixProposal(
                ok=False,
                branch=branch,
                error=f"replay patch failed to apply: {exc.stderr or exc.stdout}",
            )
        summary = {
            "summary": "Replay patch: hard-delete the account, purge cache and search, mask logs and error payloads.",
            "root_cause": "Three erasure sinks were missed and two outbound/logging paths emitted raw PII.",
            "files_changed": ["app/app.py"],
            "risks": ["Recorded replay, not a live model call."],
        }
        author = "codex-replay"
    status = _git(workspace, ["status", "--porcelain"]).stdout.strip()
    if not status:
        return FixProposal(ok=False, branch=branch, error="fix produced no file changes")
    _git(workspace, ["add", "-A"])
    _git(workspace, ["commit", "-q", "-m", f"fix: harden erasure path ({author})"])
    diff = _git(workspace, ["diff", "ep-baseline.." + branch]).stdout
    diff_path = out_dir / "runs" / baseline_run_id / "fix.patch"
    diff_path.parent.mkdir(parents=True, exist_ok=True)
    diff_path.write_text(diff, encoding="utf-8", newline="\n")
    store.upsert_artifact(
        Artifact(
            id=new_id("art"),
            run_id=baseline_run_id,
            kind="patch",
            path=str(diff_path),
            sha256=sha256_file(diff_path),
            created_at=utcnow_iso(),
        )
    )
    console.step(f"fix branch {branch} committed ({author})")
    return FixProposal(
        ok=True,
        branch=branch,
        diff_path=diff_path,
        author=author,
        summary=summary,
    )


def _record_patch(
    store: Store,
    *,
    run_id: str,
    branch: str,
    diff_path: Path | None,
    accepted: bool,
    before: int,
    after: int | None,
    test_status: str,
    rationale: str,
    author: str,
) -> None:
    store.add_patch(
        PatchRecord(
            id=new_id("patch"),
            run_id=run_id,
            branch=branch,
            diff_path=str(diff_path) if diff_path else None,
            accepted=accepted,
            violations_before=before,
            violations_after=after if after is not None else before,
            test_status=test_status,
            rationale=rationale,
            author=author,
        )
    )


def verify_fix(
    *,
    store: Store,
    workspace: Path,
    out_dir: Path,
    baseline_run_id: str,
    proposal: FixProposal,
    console: Console | None = None,
) -> FixVerification:
    console = console or Console()
    workspace = workspace.resolve()
    baseline_summary = store.summary(baseline_run_id)
    if not proposal.ok or not proposal.branch:
        return FixVerification(
            accepted=False,
            fixed_run_id=None,
            test_status="not_run",
            violations_before=baseline_summary.violations,
            violations_after=None,
            error=proposal.error or "proposal failed",
        )
    verify_root = workspace / "verify"
    verify_root.mkdir(parents=True, exist_ok=True)
    worktree = verify_root / f"{baseline_run_id[-8:]}-fixed"
    if worktree.exists():
        _git(workspace, ["worktree", "remove", "--force", str(worktree)], check=False)
        shutil.rmtree(worktree, ignore_errors=True)
    add = _git(workspace, ["worktree", "add", "--detach", str(worktree), proposal.branch], check=False)
    if add.returncode != 0:
        return FixVerification(
            accepted=False,
            fixed_run_id=None,
            test_status="not_run",
            violations_before=baseline_summary.violations,
            violations_after=None,
            error=f"could not create verification worktree: {add.stderr or add.stdout}",
        )
    console.step("running the app's own tests in the patched worktree")
    try:
        tests = subprocess.run(
            [sys.executable, "-m", "pytest", "-q"],
            cwd=worktree / "app",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
            check=False,
        )
        test_status = "passed" if tests.returncode == 0 else "failed"
    except (OSError, subprocess.TimeoutExpired) as exc:
        tests = None
        test_status = "unavailable"
        console.detail(f"test run failed: {exc}")
    console.detail(f"app tests: {test_status}")
    if tests is not None and tests.returncode != 0:
        tail = (tests.stdout or tests.stderr or "").strip().splitlines()[-12:]
        _record_patch(
            store,
            run_id=baseline_run_id,
            branch=proposal.branch,
            diff_path=proposal.diff_path,
            accepted=False,
            before=baseline_summary.violations,
            after=None,
            test_status=test_status,
            rationale="Patch rejected: the application's own tests failed.",
            author=proposal.author,
        )
        return FixVerification(
            accepted=False,
            fixed_run_id=None,
            test_status=test_status,
            violations_before=baseline_summary.violations,
            violations_after=None,
            error="app tests failed:\n" + "\n".join(tail),
        )

    # A fresh config points at the patched worktree and a fresh data dir.
    data_dir = workspace / "data-fixed"
    verify_config_dir = out_dir / "verify"
    verify_config_dir.mkdir(parents=True, exist_ok=True)
    config_path = verify_config_dir / f"{baseline_run_id}-config.yaml"
    config = default_config(
        app_name="canary-kitchen",
        base_url="http://127.0.0.1:0",
        data_dir=data_dir.as_posix(),
        repo=worktree.as_posix(),
    )
    config.report.out_dir = out_dir.as_posix()
    config.policy.manifest = (workspace / "erasureproof.retention.yaml").as_posix()
    write_config(config_path, config)
    if not (workspace / "erasureproof.retention.yaml").exists():
        write_demo_files(
            workspace,
            data_dir=workspace / "data-baseline",
            base_url="http://127.0.0.1:0",
        )
    console.step("re-running the canary suite against the patched app")
    executed = execute_app_run(
        store=store,
        workspace=workspace,
        app_dir=worktree / "app",
        data_dir=data_dir,
        label="fixed",
        parent_run_id=baseline_run_id,
        config_path=config_path,
        console=console,
    )
    if not executed.run.ok:
        _record_patch(
            store,
            run_id=baseline_run_id,
            branch=proposal.branch,
            diff_path=proposal.diff_path,
            accepted=False,
            before=baseline_summary.violations,
            after=None,
            test_status=test_status,
            rationale=f"Patch rejected: canary re-run failed ({executed.run.error}).",
            author=proposal.author,
        )
        return FixVerification(
            accepted=False,
            fixed_run_id=executed.run.run_id,
            test_status=test_status,
            violations_before=baseline_summary.violations,
            violations_after=None,
            error=executed.run.error,
        )
    fixed_summary = store.summary(executed.run.run_id)
    accepted, rationale, error = acceptance_verdict(
        test_status=test_status,
        violations_before=baseline_summary.violations,
        violations_after=fixed_summary.violations,
    )
    _record_patch(
        store,
        run_id=executed.run.run_id,
        branch=proposal.branch,
        diff_path=proposal.diff_path,
        accepted=accepted,
        before=baseline_summary.violations,
        after=fixed_summary.violations,
        test_status=test_status,
        rationale=rationale,
        author=proposal.author,
    )
    report_paths = generate_reports(
        store=store,
        run_id=executed.run.run_id,
        out_dir=out_dir,
        title="canary-kitchen — fixed and proven",
        compare_run_id=baseline_run_id,
    )
    return FixVerification(
        accepted=accepted,
        fixed_run_id=executed.run.run_id,
        test_status=test_status,
        violations_before=baseline_summary.violations,
        violations_after=fixed_summary.violations,
        report_path=report_paths.get("html"),
        error=error,
    )
