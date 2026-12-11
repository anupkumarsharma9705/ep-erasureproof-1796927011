"""The canary pipeline: map -> seed -> exercise -> sweep -> erase -> re-sweep
-> judge -> fix (optional) -> prove.

Deterministic code owns every verdict. Codex may propose later, but nothing
the model says enters an evidence pack without a harness-confirmed re-run.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

from ..canary import CanaryIndex, mint_canaries
from ..config import LoadedConfig, RetentionManifest
from ..drivers import FlowReport, build_driver
from ..models import (
    COVERAGE_GAP_ENCODING,
    Artifact,
    Hit,
    HitSummary,
    Principal,
    RunStatus,
    SinkConfig,
    SweepError,
    SweepPhase,
)
from ..policy.engine import judge, load_policy_pack
from ..report import generate_reports
from ..store import Store
from ..sweepers import build_sweeper
from ..util import (
    atomic_write_text,
    json_dumps,
    new_id,
    redact_config,
    sha256_file,
    truncate,
    utcnow_iso,
)

MAX_HITS_PER_RUN = 5000


@dataclass
class RunResult:
    run_id: str
    ok: bool
    summary: HitSummary = field(default_factory=HitSummary)
    report_path: str | None = None
    evidence_path: str | None = None
    sarif_path: str | None = None
    error: str | None = None
    flows: dict[str, Any] | None = None


class Console:
    """Tiny progress printer so the CLI and demo share output."""

    def __init__(self, stream: TextIO | None = None, *, quiet: bool = False):
        self.stream = stream or sys.stderr
        self.quiet = quiet

    def step(self, message: str) -> None:
        if not self.quiet:
            print(f"  → {message}", file=self.stream, flush=True)

    def detail(self, message: str) -> None:
        if not self.quiet:
            print(f"    {message}", file=self.stream, flush=True)


class Pipeline:
    def __init__(
        self,
        store: Store,
        loaded: LoadedConfig,
        *,
        run_id: str | None = None,
        parent_run_id: str | None = None,
        console: Console | None = None,
    ):
        self.store = store
        self.loaded = loaded
        self.config = loaded.config
        self.console = console or Console()
        self.run_id = run_id
        self.parent_run_id = parent_run_id
        self.run_dir = loaded.resolve(self.config.report.out_dir) / "runs"
        self.index: CanaryIndex | None = None
        self.driver = None
        self.last_phase: SweepPhase | None = None
        # Exercise/erase problems that make the post-erasure result
        # unverifiable; judge() turns them into unknown scope, never a pass.
        self.unverified_reasons: list[str] = []
        self._flows_data: dict[str, Any] | None = None

    # ------------------------------------------------------------- lifecycle
    def prepare(self) -> str:
        run = self.store.create_run(
            app_name=self.config.app.name,
            app_repo=str(self.loaded.resolve(self.config.app.repo)),
            base_url=self.config.app.base_url,
            config=self.config.model_dump(mode="json", exclude_none=True, by_alias=True),
            parent_run_id=self.parent_run_id,
            notes="",
        )
        self.run_id = run.id
        self.console.step(f"run {self.run_id} created")
        self.store.set_run_status(self.run_id, RunStatus.RUNNING)

        principal = Principal(
            id=new_id("principal"),
            run_id=self.run_id,
            label="principal-1",
        )
        self.store.add_principals([principal])
        canaries = mint_canaries(
            run_id=self.run_id,
            principal_id=principal.id,
            fields=self.config.canary_fields,
        )
        self.store.add_canaries(canaries)
        self.index = CanaryIndex(canaries)
        self.console.step(
            "seeded " + ", ".join(f"{c.field_type.value}={c.value}" for c in canaries)
        )
        sinks = [SinkConfig(id=s.id, kind=s.kind, options=s.options) for s in self.config.sinks]
        self.store.add_sinks(self.run_id, sinks)
        self._write_map()
        return self.run_id

    def _run_path(self, filename: str) -> Path:
        run_dir = self.run_dir / (self.run_id or "unprepared")
        run_dir.mkdir(parents=True, exist_ok=True)
        return run_dir / filename

    def _add_artifact(self, kind: str, path: Path, *, upsert: bool = False) -> None:
        if not self.run_id:
            return
        artifact = Artifact(
            id=new_id("artifact"),
            run_id=self.run_id,
            kind=kind,
            path=str(path),
            sha256=sha256_file(path),
            created_at=utcnow_iso(),
        )
        if upsert:
            self.store.upsert_artifact(artifact)
        else:
            self.store.add_artifact(artifact)

    def _write_map(self) -> None:
        assert self.run_id is not None
        data = {
            "schema": "erasureproof.map/v1",
            "source": "config",
            "app": self.config.app.name,
            "base_url": self.config.app.base_url,
            "sinks": [
                {"id": sink.id, "kind": sink.kind.value, "options": redact_config(sink.options)}
                for sink in self.config.sinks
            ],
            "flows": {
                "order": self.config.flows.order,
                "erase": self.config.flows.erase,
                "time_travel": self.config.flows.time_travel,
            },
            "hypotheses": [],
            "note": "Hypotheses only. Every sink is confirmed by a sweep, never by the model.",
        }
        path = self._run_path("map.json")
        atomic_write_text(path, json_dumps(data, pretty=True) + "\n")
        self._add_artifact("map", path)

    # ---------------------------------------------------------------- phases
    def exercise(self) -> FlowReport:
        assert self.run_id is not None
        canaries = self.store.get_canaries(self.run_id)
        self.index = CanaryIndex(canaries)
        self.driver = build_driver(
            self.config.flows,
            base_url=self.config.app.base_url,
            index=self.index,
            timeout_seconds=self.config.app.request_timeout_seconds,
        )
        self.console.step("exercising the app with a synthetic principal")
        report = self.driver.run_steps(self.config.flows.order, raise_on_failure=True)
        for step in report.steps:
            state = "ok" if step.ok else "FAILED"
            self.console.detail(f"{step.name}: {state} ({step.duration_ms} ms)")
            if not step.ok:
                # Optional steps do not abort the run, but an unexercised flow
                # leaves part of the app unverified. judge() records it.
                self.unverified_reasons.append(
                    f"flow step '{step.name}' failed: {step.error or 'unknown error'}"
                )
        path = self._run_path("flows.json")
        self._flows_data = report.as_dict()
        atomic_write_text(path, json_dumps(redact_config(self._flows_data), pretty=True) + "\n")
        self._add_artifact("flows", path)
        return report

    def erase(self) -> None:
        assert self.driver is not None
        self.console.step("filing the erasure request")
        result = self.driver.run_step(self.config.flows.erase, raise_on_failure=True)
        if result.ok:
            self.console.detail(f"{result.name}: ok ({result.duration_ms} ms)")
        else:
            # Only optional erase steps reach this branch; a failed erasure
            # request can never produce a clean proof.
            message = result.error or "unknown error"
            self.unverified_reasons.append(
                f"erasure request '{result.name}' failed: {message}"
            )
            self.console.detail(f"{result.name}: FAILED ({message})")
        if self._flows_data is not None:
            # Keep the actual erase outcome in the same artifact the report
            # renders, so the hero can never claim a request was filed when it
            # failed (or omit it when it succeeded).
            self._flows_data["erase"] = result.__dict__
            path = self._run_path("flows.json")
            atomic_write_text(
                path, json_dumps(redact_config(self._flows_data), pretty=True) + "\n"
            )
            self._add_artifact("flows", path, upsert=True)

    def time_travel(self) -> None:
        assert self.driver is not None
        if not self.config.flows.time_travel:
            return
        self.console.step("fast-forwarding the clock for retention jobs")
        report = self.driver.run_steps(self.config.flows.time_travel, raise_on_failure=True)
        for step in report.steps:
            if not step.ok:
                # Same rule as optional exercise steps: a skipped retention job
                # leaves the time-travel sweep unverified.
                self.unverified_reasons.append(
                    f"time-travel step '{step.name}' failed: {step.error or 'unknown error'}"
                )

    def sweep(self, phase: SweepPhase) -> tuple[int, list[str]]:
        assert self.run_id is not None
        assert self.index is not None
        sweep_id = self.store.start_sweep(self.run_id, phase)
        sinks = self.store.get_sinks(self.run_id)
        sink_ids = {row["sink_key"]: row["id"] for row in sinks}
        # The store keeps a redacted snapshot for shareable evidence. Sweeps
        # need the raw in-memory config so credentials still reach the sink.
        configured_sinks = {sink.id: sink for sink in self.config.sinks}
        errors: list[SweepError] = []
        warnings: list[str] = []
        hits: list[Hit] = []
        seen: set[tuple[str, str, str]] = set()
        coverage_gaps: dict[str, list[str]] = {}
        self.console.step(f"sweeping {len(sinks)} sinks ({phase.value})")
        for row in sinks:
            configured = configured_sinks.get(row["sink_key"])
            sink_config = configured or SinkConfig(
                id=row["sink_key"],
                kind=row["kind"],
                options=row["config"],
            )
            options = self.loaded.sink_options(sink_config)
            sink_problems: list[str] = []
            added = 0
            if len(hits) >= MAX_HITS_PER_RUN:
                sink_problems.append(
                    f"run hit limit {MAX_HITS_PER_RUN} reached; sink was not swept"
                )
                coverage_gaps[row["sink_key"]] = list(dict.fromkeys(sink_problems))
                self.console.detail(f"{row['sink_key']}: skipped (run hit limit)")
                continue
            try:
                sweeper = build_sweeper(row["sink_key"], row["kind"], options, self.index)
                output = sweeper.sweep()
            except Exception as exc:  # noqa: BLE001 - a broken sink must not kill the run
                message = f"{type(exc).__name__}: {exc}"
                errors.append(SweepError(sink_id=row["sink_key"], message=message))
                self.store.mark_sink(self.run_id, row["sink_key"], reachable=False, error=message)
                sink_problems.append(message)
                self.console.detail(f"{row['sink_key']}: ERROR {message}")
            else:
                self.store.mark_sink(self.run_id, row["sink_key"], reachable=True, error=None)
                warnings.extend(f"{row['sink_key']}: {warning}" for warning in output.warnings)
                sink_problems.extend(output.warnings)
                for raw in output.hits:
                    key = (raw.canary_id, row["sink_key"], raw.location)
                    if key in seen:
                        continue
                    seen.add(key)
                    if len(hits) >= MAX_HITS_PER_RUN:
                        message = f"run hit limit {MAX_HITS_PER_RUN} reached; sweep truncated"
                        if message not in warnings:
                            warnings.append(message)
                        sink_problems.append(message)
                        break
                    hits.append(
                        Hit(
                            id=new_id("hit"),
                            run_id=self.run_id,
                            sweep_id=sweep_id,
                            canary_id=raw.canary_id,
                            sink_id=sink_ids[row["sink_key"]],
                            location=raw.location,
                            matched_encoding=raw.matched_encoding,
                            redacted_context=raw.redacted_context,
                            occurrences=raw.occurrences,
                        )
                    )
                    added += 1
                self.console.detail(f"{row['sink_key']}: {added} hit(s)")
            if sink_problems:
                coverage_gaps[row["sink_key"]] = list(dict.fromkeys(sink_problems))
        if coverage_gaps and self.index is not None:
            # A sweep that could not run (or was truncated) tells us nothing about
            # the unscanned region. Record a synthetic hit so the judge can
            # classify the gap as UNKNOWN instead of silently counting it as clean.
            anchor = sorted(self.index.canaries)[0]
            for sink_key, reasons in coverage_gaps.items():
                hits.append(
                    Hit(
                        id=new_id("hit"),
                        run_id=self.run_id,
                        sweep_id=sweep_id,
                        canary_id=anchor,
                        sink_id=sink_ids[sink_key],
                        location=f"{sink_key}#coverage-gap",
                        matched_encoding=COVERAGE_GAP_ENCODING,
                        redacted_context=truncate("; ".join(reasons), 240),
                        occurrences=0,
                    )
                )
            self.console.detail(
                f"coverage gaps recorded for {', '.join(sorted(coverage_gaps))}"
            )
        self.store.add_hits(hits)
        self.store.finish_sweep(sweep_id, errors, warnings=warnings)
        self.last_phase = phase
        if errors:
            for error in errors:
                self.console.detail(f"{error.sink_id}: {error.message}")
        return len(hits), warnings

    def _positive_control_missing(self) -> bool:
        """True when a pre-erasure sweep ran but never observed a canary.

        Without a positive control, a clean post-erasure sweep is indistinguishable
        from data that never landed. That is unverified scope, never a pass.
        """
        assert self.run_id is not None
        sweeps = self.store.get_sweeps(self.run_id)
        if not any(row["phase"] == SweepPhase.PRE_ERASURE.value for row in sweeps):
            return False
        return not [
            hit
            for hit in self.store.get_hits(self.run_id, SweepPhase.PRE_ERASURE)
            if hit["matched_encoding"] != COVERAGE_GAP_ENCODING
        ]

    def _record_unverified_scope(self, phase: SweepPhase, reasons: list[str]) -> None:
        """Attach a synthetic coverage gap so judge() emits UNKNOWN verdicts."""
        assert self.run_id is not None
        if not reasons:
            return
        judged_sweeps = [
            row for row in self.store.get_sweeps(self.run_id) if row["phase"] == phase.value
        ]
        if not judged_sweeps:
            return
        if self.index is not None:
            anchor = sorted(self.index.canaries)[0]
        else:
            canaries = self.store.get_canaries(self.run_id)
            if not canaries:
                return
            anchor = sorted(canary.id for canary in canaries)[0]
        existing_gaps = {
            hit["sink_key"]
            for hit in self.store.get_hits(self.run_id, phase)
            if hit["matched_encoding"] == COVERAGE_GAP_ENCODING
        }
        reason_text = truncate("; ".join(dict.fromkeys(reasons)), 240)
        sweep_id = judged_sweeps[-1]["id"]
        gap_hits = [
            Hit(
                id=new_id("hit"),
                run_id=self.run_id,
                sweep_id=sweep_id,
                canary_id=anchor,
                sink_id=sink["id"],
                location=f"{sink['sink_key']}#unverified",
                matched_encoding=COVERAGE_GAP_ENCODING,
                redacted_context=reason_text,
                occurrences=0,
            )
            for sink in self.store.get_sinks(self.run_id)
            if sink["reachable"] and sink["sink_key"] not in existing_gaps
        ]
        if gap_hits:
            self.store.add_hits(gap_hits)
            sinks = ", ".join(hit.location.rsplit("#", 1)[0] for hit in gap_hits)
            self.console.detail(f"unverified scope recorded for {sinks}")

    def judge(self) -> HitSummary:
        assert self.run_id is not None
        phases = {row["phase"] for row in self.store.get_sweeps(self.run_id)}
        if SweepPhase.POST_TIME_TRAVEL.value in phases:
            phase = SweepPhase.POST_TIME_TRAVEL
        else:
            phase = SweepPhase.POST_ERASURE
        reasons = list(self.unverified_reasons)
        if self._positive_control_missing():
            reasons.insert(
                0,
                "no canary was observed in any sink before erasure; a clean "
                "post-erasure sweep cannot be distinguished from data that never landed",
            )
        self._record_unverified_scope(phase, reasons)
        hits = self.store.get_hits(self.run_id, phase)
        pack_path = (
            self.loaded.resolve(self.config.policy.pack_path)
            if self.config.policy.pack_path
            else None
        )
        pack, resolved_pack_path = load_policy_pack(self.config.policy.pack, pack_path)
        manifest: RetentionManifest = self.loaded.load_manifest()
        self.store.save_policy(
            self.run_id,
            pack_id=pack.id,
            pack_path=str(resolved_pack_path),
            pack_sha256=sha256_file(resolved_pack_path),
            manifest=manifest.model_dump(mode="json"),
        )
        self.store.delete_verdicts(self.run_id)
        verdicts = judge(
            run_id=self.run_id,
            hits=hits,
            pack=pack,
            manifest=manifest,
        )
        self.store.add_verdicts(verdicts)
        summary = self.store.summary(self.run_id)
        self.console.step(
            f"judged {len(verdicts)} residual hit(s): "
            f"{summary.violations} violation(s), "
            f"{summary.declared_retention} declared, {summary.unknown} unknown"
        )
        return summary

    def report(self) -> dict[str, str]:
        assert self.run_id is not None
        out_dir = self.loaded.resolve(self.config.report.out_dir)
        return generate_reports(
            store=self.store,
            run_id=self.run_id,
            out_dir=out_dir,
            title=self.config.report.title or f"{self.config.app.name} — ErasureProof evidence",
        )

    # ------------------------------------------------------------------- run
    def run(self, *, time_travel: bool = False) -> RunResult:
        if not self.run_id:
            self.prepare()
        assert self.run_id is not None
        try:
            flows = self.exercise()
            self.sweep(SweepPhase.PRE_ERASURE)
            self.erase()
            self.sweep(SweepPhase.POST_ERASURE)
            if time_travel:
                self.time_travel()
                self.sweep(SweepPhase.POST_TIME_TRAVEL)
            summary = self.judge()
            # Evidence is rendered from the stored run row. Finalize the run
            # first, or first-generation evidence says `running` even though
            # the sweep has finished. A report failure still flips it to
            # failed through the exception handler below.
            self.store.set_run_status(self.run_id, RunStatus.COMPLETED, finished=True)
            paths = self.report()
            return RunResult(
                run_id=self.run_id,
                ok=True,
                summary=summary,
                report_path=paths.get("html"),
                evidence_path=paths.get("evidence"),
                sarif_path=paths.get("sarif"),
                flows=flows.as_dict(),
            )
        except Exception as exc:  # noqa: BLE001 - surface clean failure to CLI/demo
            message = f"{type(exc).__name__}: {exc}"
            self.store.update_run(self.run_id, notes=message)
            self.store.set_run_status(self.run_id, RunStatus.FAILED, finished=True)
            self.console.step(f"run failed: {message}")
            return RunResult(run_id=self.run_id, ok=False, error=message)
        finally:
            if self.driver is not None:
                self.driver.close()


def rerun_report(store: Store, loaded: LoadedConfig, run_id: str) -> dict[str, str]:
    out_dir = loaded.resolve(loaded.config.report.out_dir)
    return generate_reports(
        store=store,
        run_id=run_id,
        out_dir=out_dir,
        title=loaded.config.report.title or f"{loaded.config.app.name} — ErasureProof evidence",
    )
