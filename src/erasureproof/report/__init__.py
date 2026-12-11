"""Evidence pack, SARIF and single-file HTML report generation."""

from __future__ import annotations

import math
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import __version__
from ..models import COVERAGE_GAP_ENCODING, Artifact, SweepPhase, VerdictClass
from ..store import Store
from ..util import json_dumps, redact, redact_config, sha256_file, sha256_text, utcnow_iso

EVIDENCE_SCHEMA = "erasureproof.evidence/v1"
TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"

LIMITATIONS = [
    "Classification aid only: no compliance score, certificate or legal advice.",
    "Synthetic canaries only; this tool never scans production personal data.",
    "A sweep proves presence, not age. Declared retention windows are reported as declared, not verified.",
    "Backups and unadapted third-party systems are reported as unknown, never as passes.",
    "Values that are hashed with an unknown salt, encrypted, or heavily transformed can evade canary detection.",
    "Sweeps are bounded: oversized files, truncated tables and hit caps are reported as unknown scope, not scanned in full.",
    "The sandbox scope for the MVP is Compose-style web apps; native mobile and closed SaaS are out of scope.",
]


def _hit_phase_map(store: Store, run_id: str) -> dict[str, str]:
    return {hit["id"]: hit["phase"] for hit in store.get_hits(run_id)}


def build_bundle(store: Store, run_id: str, *, title: str) -> dict[str, Any]:
    run = store.get_run(run_id)
    if not run:
        raise ValueError(f"run not found: {run_id}")
    principals = store.get_principals(run_id)
    canaries = store.get_canaries(run_id)
    sinks = store.get_sinks(run_id)
    sweeps = store.get_sweeps(run_id)
    hits = store.get_hits(run_id)
    verdicts = store.get_verdicts(run_id)
    patches = store.get_patches(run_id)
    artifacts = store.get_artifacts(run_id)
    policy = store.get_policy(run_id)
    codex_calls = store.get_codex_calls(run_id)
    summary = store.summary(run_id)
    # Defense in depth: redact again at render time so evidence packs from
    # runs recorded before the store-side masking never leak credentials.
    run = {**run, "config_snapshot": redact_config(run.get("config_snapshot", {}))}
    sinks = [{**sink, "config": redact_config(sink.get("config", {}))} for sink in sinks]
    return {
        "schema": EVIDENCE_SCHEMA,
        "title": title,
        "tool": {
            "name": "ErasureProof",
            "version": __version__,
            "tagline": "The app said deleted. The canary disagreed.",
        },
        "generated_at": utcnow_iso(),
        "run": run,
        "policy": policy,
        "summary": summary.model_dump(),
        "principals": principals,
        "canaries": [canary.model_dump(mode="json") for canary in canaries],
        "sinks": sinks,
        "sweeps": sweeps,
        "hits": hits,
        "verdicts": verdicts,
        "patches": patches,
        "codex_calls": codex_calls,
        "artifacts": artifacts,
        "limitations": LIMITATIONS,
        "disclaimer": (
            "ErasureProof classifies evidence. It does not certify compliance and "
            "does not provide legal advice."
        ),
    }


def _write_artifact(
    store: Store, run_id: str, kind: str, path: Path, content: str | bytes | None = None
) -> None:
    if content is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    artifact = Artifact(
        id="art_" + sha256_text(f"{run_id}:{kind}:{path}")[:12],
        run_id=run_id,
        kind=kind,
        path=str(path),
        sha256=sha256_file(path),
        created_at=utcnow_iso(),
    )
    store.upsert_artifact(artifact)


# `evidence` cannot hash itself, and `latest-report.html` is a shared pointer
# overwritten by every run. Including either would make the manifest stale as
# soon as another generation happens, so the pack covers immutable per-run
# artifacts only.
_MANIFEST_EXCLUDED_KINDS = frozenset({"evidence", "html_latest"})


def _artifact_manifest(store: Store, run_id: str) -> list[dict[str, Any]]:
    """Artifacts covered by the evidence pack.

    Every entry is read from the store after the files were written in this
    generation, so re-renders cannot keep stale hashes from an earlier one.
    """
    return [
        artifact
        for artifact in store.get_artifacts(run_id)
        if artifact["kind"] not in _MANIFEST_EXCLUDED_KINDS
    ]


def _sink_summary(store: Store, run_id: str) -> list[dict[str, Any]]:
    sinks = store.get_sinks(run_id)
    verdicts = store.get_verdicts(run_id)
    hits = store.get_hits(run_id)
    judged_phase = _judged_phase(store, run_id)
    by_sink: dict[str, dict[str, Any]] = {}
    for sink in sinks:
        by_sink[sink["sink_key"]] = {
            "key": sink["sink_key"],
            "kind": sink["kind"],
            "reachable": sink["reachable"],
            "partial": False,
            "error": sink["error"],
            "pre": 0,
            "post": 0,
            "violation": 0,
            "declared_retention": 0,
            "unknown": 0,
            "worst": "clear",
        }
    for hit in hits:
        sink = next((s for s in sinks if s["id"] == hit["sink_id"]), None)
        if not sink:
            continue
        entry = by_sink[sink["sink_key"]]
        if hit["matched_encoding"] == COVERAGE_GAP_ENCODING:
            if hit["phase"] == judged_phase:
                entry["partial"] = True
            continue
        if hit["phase"] == SweepPhase.PRE_ERASURE.value:
            entry["pre"] += 1
        elif hit["phase"] == SweepPhase.POST_ERASURE.value:
            entry["post"] += 1
    worst_rank = {"clear": 0, "unknown": 1, "declared_retention": 2, "violation": 3}
    for verdict in verdicts:
        entry = by_sink.get(verdict["sink_key"])
        if not entry:
            continue
        entry[verdict["verdict_class"]] += 1
        if worst_rank[verdict["verdict_class"]] > worst_rank[entry["worst"]]:
            entry["worst"] = verdict["verdict_class"]
    result = list(by_sink.values())
    order = {"violation": 0, "declared_retention": 1, "unknown": 2, "clear": 3}
    result.sort(key=lambda item: (order[item["worst"]], item["key"]))
    return result


def _map_nodes(sink_summary: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Radial layout data for the inline SVG canary map."""
    count = max(len(sink_summary), 1)
    nodes: list[dict[str, Any]] = []
    radius_x, radius_y = 330, 190
    for index, sink in enumerate(sink_summary):
        angle = -math.pi / 2 + (2 * math.pi * index / count)
        nodes.append(
            {
                **sink,
                "x": round(450 + radius_x * math.cos(angle), 1),
                "y": round(270 + radius_y * math.sin(angle), 1),
                "angle": angle,
                "dots": min(sink["violation"] + sink["declared_retention"] + sink["unknown"], 6),
            }
        )
    return nodes


def _phase_counts(store: Store, run_id: str) -> dict[str, int]:
    # Coverage-gap markers are synthetic; they must not inflate canary hit counts.
    hits = [
        hit
        for hit in store.get_hits(run_id)
        if hit["matched_encoding"] != COVERAGE_GAP_ENCODING
    ]
    return {
        "pre_erasure": sum(1 for hit in hits if hit["phase"] == SweepPhase.PRE_ERASURE.value),
        "post_erasure": sum(1 for hit in hits if hit["phase"] == SweepPhase.POST_ERASURE.value),
        "post_time_travel": sum(
            1 for hit in hits if hit["phase"] == SweepPhase.POST_TIME_TRAVEL.value
        ),
    }


def _judged_phase(store: Store, run_id: str) -> str:
    phases = {row["phase"] for row in store.get_sweeps(run_id)}
    if SweepPhase.POST_TIME_TRAVEL.value in phases:
        return SweepPhase.POST_TIME_TRAVEL.value
    return SweepPhase.POST_ERASURE.value


def _flows(store: Store, run_id: str) -> dict[str, Any] | None:
    for artifact in store.get_artifacts(run_id):
        if artifact["kind"] == "flows":
            try:
                import json

                return json.loads(Path(artifact["path"]).read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                return None
    return None


def _diff_excerpt(store: Store, run_id: str) -> str | None:
    patches = store.get_patches(run_id)
    if not patches:
        return None
    diff_path = patches[-1].get("diff_path")
    if not diff_path:
        return None
    path = Path(diff_path)
    if not path.exists():
        return None
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    excerpt = "\n".join(lines[:160])
    if len(lines) > 160:
        excerpt += f"\n… {len(lines) - 160} more line(s)"
    return excerpt


def render_html(
    store: Store,
    run_id: str,
    *,
    title: str,
    compare_run_id: str | None = None,
) -> str:
    bundle = build_bundle(store, run_id, title=title)
    verdicts = bundle["verdicts"]
    canary_by_id = {canary["id"]: canary for canary in bundle["canaries"]}
    for verdict in verdicts:
        canary = canary_by_id.get(verdict["canary_id"], {})
        verdict["canary_field"] = canary.get("field_type", "?")
        verdict["canary_display"] = redact(canary.get("value", ""))
        verdict["canary_full"] = canary.get("value", "")
    sink_summary = _sink_summary(store, run_id)
    for sink in sink_summary:
        for node in _map_nodes(sink_summary):
            if node["key"] == sink["key"]:
                sink["x"], sink["y"] = node["x"], node["y"]
                break
    compare: dict[str, Any] | None = None
    if compare_run_id:
        compare_run = store.get_run(compare_run_id)
        if compare_run:
            compare_summary = store.summary(compare_run_id)
            compare = {
                "run": compare_run,
                "summary": compare_summary.model_dump(),
                "phase_counts": _phase_counts(store, compare_run_id),
            }
    summary = bundle["summary"]
    violation_rows = [row for row in verdicts if row["verdict_class"] == "violation"]
    top_finding = violation_rows[0] if violation_rows else None
    if summary["violations"] > 0:
        headline = "The app said deleted. The canary disagreed."
    elif summary["unknown"] > 0:
        headline = "Erasure unverified — at least one scope could not be fully checked."
    else:
        headline = "The delete button told the truth — this run proves it."
    flows = _flows(store, run_id)
    erasure_step = flows.get("erase") if flows else None
    if erasure_step is None and flows:
        erase_name = (bundle["run"].get("config_snapshot") or {}).get("flows", {}).get("erase")
        erasure_step = next(
            (step for step in flows.get("steps", []) if step.get("name") == erase_name),
            None,
        )
    data = {
        "title": title,
        "bundle": bundle,
        "summary": summary,
        "headline": headline,
        "top_finding": top_finding,
        "verdicts": verdicts,
        "sink_summary": sink_summary,
        "map_nodes": _map_nodes(sink_summary),
        "phase_counts": _phase_counts(store, run_id),
        "canaries": bundle["canaries"],
        "patches": bundle["patches"],
        "diff_excerpt": _diff_excerpt(store, run_id),
        "flows": flows,
        "erasure": erasure_step,
        "codex_calls": bundle["codex_calls"],
        "limitations": LIMITATIONS,
        "disclaimer": bundle["disclaimer"],
        "compare": compare,
        "generated_at": datetime.now(UTC).strftime("%d %b %Y, %H:%M UTC"),
        "verdict_counts": {
            "violation": sum(1 for row in verdicts if row["verdict_class"] == "violation"),
            "declared_retention": sum(
                1 for row in verdicts if row["verdict_class"] == "declared_retention"
            ),
            "unknown": sum(1 for row in verdicts if row["verdict_class"] == "unknown"),
        },
    }
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "xml", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.get_template("report.html.j2")
    return template.render(**data)


def render_sarif(store: Store, run_id: str) -> dict[str, Any]:
    bundle = build_bundle(store, run_id, title="ErasureProof SARIF")
    verdicts = bundle["verdicts"]
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for verdict in verdicts:
        rule_id = verdict["rule_id"] or "EP-RESIDUAL"
        canary_field = verdict.get("canary_field") or verdict.get("field_type") or "?"
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {"text": "Personal-data canary residual after erasure"},
                "fullDescription": {
                    "text": "ErasureProof found a synthetic canary in this sink after a verified erasure request."
                },
                "help": {"text": verdict["rationale"]},
            },
        )
        level = {
            VerdictClass.VIOLATION.value: "error",
            VerdictClass.DECLARED_RETENTION.value: "note",
            VerdictClass.UNKNOWN.value: "warning",
        }.get(verdict["verdict_class"], "warning")
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": verdict["rationale"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": verdict["sink_key"]},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {"fullyQualifiedName": verdict["location"]}
                        ],
                    }
                ],
                "partialFingerprints": {
                    "erasureproof/v1": sha256_text(
                        f"{verdict['sink_key']}:{verdict['location']}:{canary_field}"
                    )[:16]
                },
                "properties": {
                    "verdict": verdict["verdict_class"],
                    "sinkKind": verdict["kind"],
                    "canaryField": canary_field,
                    "evidenceRun": run_id,
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ErasureProof",
                        "version": __version__,
                        "informationUri": "https://github.com/erasureproof/erasureproof",
                        "rules": list(rules.values()),
                    }
                },
                "originalUriBaseIds": {
                    "ERASUREPROOF": {"uri": f"erasureproof://run/{run_id}/"}
                },
                "results": results,
            }
        ],
    }


def generate_reports(
    *,
    store: Store,
    run_id: str,
    out_dir: Path,
    title: str,
    compare_run_id: str | None = None,
) -> dict[str, str]:
    run_dir = out_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    evidence_path = run_dir / "evidence.json"
    sarif_path = run_dir / "results.sarif"
    html_path = run_dir / "report.html"
    latest = out_dir / "latest-report.html"

    # Write every report artifact before building the evidence manifest. The
    # manifest is read back from the store, so a re-render records the hashes
    # of the bytes this call actually shipped.
    sarif_text = json_dumps(render_sarif(store, run_id), pretty=True) + "\n"
    _write_artifact(store, run_id, "sarif", sarif_path, sarif_text)
    html = render_html(store, run_id, title=title, compare_run_id=compare_run_id)
    _write_artifact(store, run_id, "html", html_path, html)
    _write_artifact(store, run_id, "html_latest", latest, html)

    bundle = build_bundle(store, run_id, title=title)
    bundle["artifacts"] = _artifact_manifest(store, run_id)
    _write_artifact(
        store,
        run_id,
        "evidence",
        evidence_path,
        json_dumps(bundle, pretty=True) + "\n",
    )
    return {
        "evidence": str(evidence_path),
        "sarif": str(sarif_path),
        "html": str(latest),
        "html_run": str(html_path),
    }
