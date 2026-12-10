"""ErasureProof command line.

The CLI is deliberately small: run the pipeline, inspect recorded evidence,
replay a fix with proof, and serve the egress capture endpoint for Compose
setups. Every command works offline; Codex is optional and always labelled.
"""

from __future__ import annotations

import sys
import webbrowser
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console as RichConsole
from rich.table import Table

from . import __version__
from .config import (
    ConfigError,
    RetentionManifest,
    default_config,
    discover_config,
    load_config,
    write_config,
    write_manifest,
)
from .fixer import propose_fix, verify_fix
from .models import VerdictClass
from .pipeline import Console, Pipeline
from .report import generate_reports
from .sandbox import CaptureServer
from .store import Store
from .util import json_dumps, redact_config

app = typer.Typer(
    name="ep",
    help="Executable tests for DPDP erasure, retention and leakage duties.",
    no_args_is_help=True,
    add_completion=False,
)
console = RichConsole()


@app.callback()
def _bootstrap() -> None:
    """Make progress output survive legacy Windows code pages."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _store_for(out_dir: Path) -> Store:
    return Store(out_dir / "ep.db")


def _load(config: Path | None) -> tuple[object, Store]:
    path = config or discover_config()
    loaded = load_config(path)
    out_dir = loaded.resolve(loaded.config.report.out_dir)
    return loaded, _store_for(out_dir)


def _print_run_summary(run_id: str, store: Store, paths: dict[str, str]) -> None:
    summary = store.summary(run_id)
    table = Table(title=f"Run {run_id}", show_header=False, box=None)
    table.add_row("violations", f"[bold red]{summary.violations}[/]")
    table.add_row("declared retention", f"[yellow]{summary.declared_retention}[/]")
    table.add_row("unknown scope", f"[blue]{summary.unknown}[/]")
    table.add_row("sinks with post-erasure hits", str(summary.sinks_with_hits))
    table.add_row("report", paths.get("html", "—"))
    table.add_row("evidence", paths.get("evidence", "—"))
    table.add_row("sarif", paths.get("sarif", "—"))
    console.print(table)


@app.command()
def version() -> None:
    """Print the tool version."""
    console.print(f"ErasureProof {__version__}")


@app.command()
def init(
    app_name: Annotated[str, typer.Option("--app-name", help="Name of the app under test.")] = "my-app",
    base_url: Annotated[str, typer.Option("--base-url", help="Local URL of the app.")] = "http://127.0.0.1:8090",
    data_dir: Annotated[str, typer.Option("--data-dir", help="Directory holding app data.")] = "./data",
    force: Annotated[bool, typer.Option("--force", help="Overwrite existing config files.")] = False,
) -> None:
    """Create a starter config and retention manifest in the current directory."""
    config_path = Path("erasureproof.yaml")
    manifest_path = Path("erasureproof.retention.yaml")
    if config_path.exists() and not force:
        raise typer.BadParameter(f"{config_path} already exists; pass --force to overwrite.")
    config = default_config(app_name=app_name, base_url=base_url, data_dir=data_dir)
    write_config(config_path, config)
    if not manifest_path.exists() or force:
        write_manifest(
            manifest_path,
            RetentionManifest(
                app=app_name,
                declarations=[],
            ),
        )
    console.print(f"[green]wrote[/] {config_path} and {manifest_path}")
    console.print("Edit the sinks and flows, then run [bold]ep run[/].")


@app.command()
def run(
    config: Annotated[Path | None, typer.Option("--config", "-c", help="Path to erasureproof.yaml.")] = None,
    time_travel: Annotated[bool, typer.Option("--time-travel", help="Exercise scheduled retention jobs and re-sweep.")] = False,
    open_report: Annotated[bool, typer.Option("--open", help="Open the HTML report in a browser.")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Suppress progress output.")] = False,
) -> None:
    """Run the full canary pipeline against a locally running app."""
    try:
        loaded, store = _load(config)
    except ConfigError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    pipeline = Pipeline(store, loaded, console=Console(quiet=quiet))
    result = pipeline.run(time_travel=time_travel)
    if not result.ok:
        console.print(f"[red]run failed:[/] {result.error}")
        raise typer.Exit(1)
    _print_run_summary(result.run_id, store, {"html": result.report_path or "", "evidence": result.evidence_path or "", "sarif": result.sarif_path or ""})
    if open_report and result.report_path:
        webbrowser.open(Path(result.report_path).resolve().as_uri())


@app.command()
def demo(
    workspace: Annotated[Path, typer.Option("--workspace", help="Disposable demo workspace directory.")] = Path("ep-demo"),
    fresh: Annotated[bool, typer.Option("--fresh", help="Recreate the demo workspace from scratch.")] = False,
    fix: Annotated[bool, typer.Option("--fix", help="Propose a fix, then accept it only if the re-run proves it.")] = False,
    live_codex: Annotated[bool, typer.Option("--live-codex", help="Ask the Codex CLI for a fix instead of the recorded replay patch.")] = False,
    open_report: Annotated[bool, typer.Option("--open", help="Open the final HTML report.")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Suppress progress output.")] = False,
) -> None:
    """Stage the seeded buggy app, prove its erasure gaps, and optionally fix them."""
    from .demo import execute_app_run, stage_demo

    progress = Console(quiet=quiet)
    try:
        app_dir = stage_demo(workspace, fresh=fresh)
    except Exception as exc:  # noqa: BLE001 - surface a clean CLI error
        console.print(f"[red]could not stage demo:[/] {exc}")
        raise typer.Exit(1) from exc
    out_dir = workspace.resolve() / "erasureproof-out"
    store = _store_for(out_dir)
    progress.step(f"demo workspace ready at {workspace.resolve()}")
    executed = execute_app_run(
        store=store,
        workspace=workspace,
        app_dir=app_dir,
        data_dir=workspace.resolve() / "data-baseline",
        label="baseline",
        console=progress,
    )
    result = executed.run
    if not result.ok:
        console.print(f"[red]baseline run failed:[/] {result.error}")
        raise typer.Exit(1)
    _print_run_summary(
        result.run_id,
        store,
        {
            "html": result.report_path or "",
            "evidence": result.evidence_path or "",
            "sarif": result.sarif_path or "",
        },
    )
    final_report = result.report_path
    if fix:
        violations = [
            row
            for row in store.get_verdicts(result.run_id)
            if row["verdict_class"] == VerdictClass.VIOLATION.value
        ]
        progress.step(f"baseline has {len(violations)} violation(s); proposing a fix")
        proposal = propose_fix(
            store=store,
            workspace=workspace,
            out_dir=out_dir,
            baseline_run_id=result.run_id,
            violations=violations,
            use_codex=live_codex,
            console=progress,
        )
        if not proposal.ok:
            console.print(f"[red]fix proposal failed:[/] {proposal.error}")
            raise typer.Exit(1)
        verification = verify_fix(
            store=store,
            workspace=workspace,
            out_dir=out_dir,
            baseline_run_id=result.run_id,
            proposal=proposal,
            console=progress,
        )
        table = Table(title="Fix verdict", show_header=False, box=None)
        table.add_row("accepted", "[green]yes[/]" if verification.accepted else "[red]no[/]")
        table.add_row(
            "violations",
            f"{verification.violations_before} -> {verification.violations_after}",
        )
        table.add_row("app tests", verification.test_status)
        table.add_row("fixed run", verification.fixed_run_id or "—")
        table.add_row("report", verification.report_path or "—")
        console.print(table)
        if not verification.accepted:
            console.print(f"[red]{verification.error or 'fix not proven'}[/]")
            raise typer.Exit(1)
        final_report = verification.report_path or final_report
    if final_report:
        console.print(f"\nOpen [bold]{final_report}[/] to review the evidence pack.")
        if open_report:
            webbrowser.open(Path(final_report).resolve().as_uri())


@app.command()
def fix(
    run_id: Annotated[str, typer.Argument(help="Baseline run id from `ep runs`.")],
    config: Annotated[Path | None, typer.Option("--config", "-c")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace", help="Repo workspace that contains the app.")] = None,
    live_codex: Annotated[bool, typer.Option("--live-codex")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", "-q")] = False,
) -> None:
    """Propose a fix for a recorded run and verify it with a fresh canary run."""
    try:
        loaded, store = _load(config)
    except ConfigError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    run = store.get_run(run_id)
    if not run:
        console.print(f"[red]run not found:[/] {run_id}")
        raise typer.Exit(2)
    workspace_path = (workspace or loaded.resolve(loaded.config.app.repo)).resolve()
    out_dir = loaded.resolve(loaded.config.report.out_dir)
    violations = [
        row for row in store.get_verdicts(run_id) if row["verdict_class"] == VerdictClass.VIOLATION.value
    ]
    progress = Console(quiet=quiet)
    proposal = propose_fix(
        store=store,
        workspace=workspace_path,
        out_dir=out_dir,
        baseline_run_id=run_id,
        violations=violations,
        use_codex=live_codex,
        console=progress,
    )
    if not proposal.ok:
        console.print(f"[red]fix proposal failed:[/] {proposal.error}")
        raise typer.Exit(1)
    verification = verify_fix(
        store=store,
        workspace=workspace_path,
        out_dir=out_dir,
        baseline_run_id=run_id,
        proposal=proposal,
        console=progress,
    )
    console.print(
        f"accepted={verification.accepted} tests={verification.test_status} "
        f"violations={verification.violations_before}->{verification.violations_after}"
    )
    if not verification.accepted:
        raise typer.Exit(1)


@app.command()
def report(
    run_id: Annotated[str, typer.Argument(help="Run id to render.")],
    config: Annotated[Path | None, typer.Option("--config", "-c")] = None,
    compare: Annotated[str | None, typer.Option("--compare", help="Baseline run id for a before/after panel.")] = None,
) -> None:
    """Re-render HTML, SARIF and the evidence pack for a recorded run."""
    try:
        loaded, store = _load(config)
    except ConfigError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    if not store.get_run(run_id):
        console.print(f"[red]run not found:[/] {run_id}")
        raise typer.Exit(2)
    paths = generate_reports(
        store=store,
        run_id=run_id,
        out_dir=loaded.resolve(loaded.config.report.out_dir),
        title=loaded.config.report.title or f"{loaded.config.app.name} — ErasureProof evidence",
        compare_run_id=compare,
    )
    console.print(json_dumps(paths, pretty=True))


@app.command()
def runs(
    config: Annotated[Path | None, typer.Option("--config", "-c")] = None,
    limit: Annotated[int, typer.Option("--limit", "-n")] = 20,
) -> None:
    """List recorded runs."""
    try:
        _, store = _load(config)
    except ConfigError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    table = Table(title="Runs")
    table.add_column("run")
    table.add_column("app")
    table.add_column("status")
    table.add_column("started")
    table.add_column("violations", justify="right")
    table.add_column("declared", justify="right")
    table.add_column("unknown", justify="right")
    for run_row in store.list_runs(limit=limit):
        summary = store.summary(run_row["id"])
        table.add_row(
            run_row["id"],
            run_row["app_name"],
            run_row["status"],
            run_row["started_at"],
            str(summary.violations),
            str(summary.declared_retention),
            str(summary.unknown),
        )
    console.print(table)


@app.command()
def show(
    run_id: Annotated[str, typer.Argument(help="Run id to inspect.")],
    config: Annotated[Path | None, typer.Option("--config", "-c")] = None,
) -> None:
    """Show one run's summary, sinks and artifact paths."""
    try:
        _, store = _load(config)
    except ConfigError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    run = store.get_run(run_id)
    if not run:
        console.print(f"[red]run not found:[/] {run_id}")
        raise typer.Exit(2)
    summary = store.summary(run_id)
    console.print(
        f"[bold]{run['app_name']}[/] · {run_id} · {run['status']} · parent={run.get('parent_run_id') or '—'}"
    )
    console.print(
        f"violations={summary.violations} declared={summary.declared_retention} "
        f"unknown={summary.unknown} sinks_with_hits={summary.sinks_with_hits}"
    )
    for sweep in store.get_sweeps(run_id):
        console.print(
            f"  sweep {sweep['phase']}: {sweep['status']} "
            f"warnings={len(sweep['warnings'])} errors={len(sweep['errors'])}"
        )
    for artifact in store.get_artifacts(run_id):
        console.print(f"  artifact {artifact['kind']}: {artifact['path']} ({artifact['sha256'][:12]}…)")


@app.command()
def map(
    config: Annotated[Path | None, typer.Option("--config", "-c")] = None,
) -> None:
    """Print the configured sink map without running anything."""
    try:
        loaded, _ = _load(config)
    except ConfigError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    data = {
        "app": loaded.config.app.name,
        "base_url": loaded.config.app.base_url,
        "sinks": [
            {"id": sink.id, "kind": sink.kind.value, "options": redact_config(sink.options)}
            for sink in loaded.config.sinks
        ],
        "flows": loaded.config.flows.order,
        "erase": loaded.config.flows.erase,
    }
    console.print(json_dumps(data, pretty=True))


@app.command()
def capture(
    out: Annotated[Path, typer.Option("--out", help="JSONL file to append captured requests to.")] = Path("egress.jsonl"),
    host: Annotated[str, typer.Option("--host")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port")] = 8091,
) -> None:
    """Serve the local egress capture endpoint until interrupted (Compose mode)."""
    server = CaptureServer(out, host=host, port=port).start()
    console.print(f"capture listening on {server.url}; writing to {out.resolve()}")
    try:
        import time

        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        console.print(f"captured {server.count} request(s)")
    finally:
        server.stop()


def main() -> None:
    app()


if __name__ == "__main__":
    main()
