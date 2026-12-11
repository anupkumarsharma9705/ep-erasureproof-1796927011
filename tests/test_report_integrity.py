"""Evidence must describe the run and the artifacts it actually shipped."""

from __future__ import annotations

import json
from pathlib import Path

from erasureproof.config import load_config
from erasureproof.drivers.http import FlowReport
from erasureproof.models import SweepPhase
from erasureproof.pipeline import Console, Pipeline
from erasureproof.store import Store
from erasureproof.util import sha256_file


def _write_config(tmp_path: Path) -> Path:
    config = tmp_path / "erasureproof.yaml"
    config.write_text(
        f"""version: 1
app:
  name: fixture
  repo: {tmp_path.as_posix()}
  base_url: http://127.0.0.1:1
flows:
  order: []
  erase: erase
  steps: {{}}
sinks:
  - id: cache
    kind: files
    options:
      root: {(tmp_path / "cache").as_posix()}
report:
  out_dir: out
""",
        encoding="utf-8",
    )
    return config


def _prepare(tmp_path: Path) -> tuple[Pipeline, Store, Path]:
    (tmp_path / "cache").mkdir()
    loaded = load_config(_write_config(tmp_path))
    store = Store(loaded.resolve("out") / "ep.db")
    pipeline = Pipeline(store, loaded, console=Console(quiet=True))
    pipeline.prepare()
    return pipeline, store, tmp_path / "cache"


def _exercise_and_judge(pipeline: Pipeline, store: Store, cache: Path) -> None:
    assert pipeline.run_id is not None
    canary = store.get_canaries(pipeline.run_id)[0]
    session = cache / "session.json"
    session.write_text(json.dumps({"email": canary.value}), encoding="utf-8")
    pipeline.sweep(SweepPhase.PRE_ERASURE)
    session.unlink()
    pipeline.sweep(SweepPhase.POST_ERASURE)
    pipeline.judge()


def _assert_manifest_hashes_match_disk(bundle: dict) -> None:
    assert bundle["artifacts"]
    for artifact in bundle["artifacts"]:
        path = Path(artifact["path"])
        assert path.exists(), artifact
        assert sha256_file(path) == artifact["sha256"], artifact


def test_evidence_manifest_matches_every_shipped_report_artifact(tmp_path: Path) -> None:
    pipeline, store, cache = _prepare(tmp_path)
    _exercise_and_judge(pipeline, store, cache)

    paths = pipeline.report()
    bundle = json.loads(Path(paths["evidence"]).read_text(encoding="utf-8"))
    kinds = {artifact["kind"] for artifact in bundle["artifacts"]}
    assert {"map", "sarif", "html"} <= kinds
    # A file cannot contain a correct hash of itself, and the shared
    # latest-report pointer is overwritten by later runs.
    assert "evidence" not in kinds
    assert "html_latest" not in kinds
    _assert_manifest_hashes_match_disk(bundle)

    # Re-rendering must refresh the manifest, not keep the previous hashes.
    paths = pipeline.report()
    bundle = json.loads(Path(paths["evidence"]).read_text(encoding="utf-8"))
    _assert_manifest_hashes_match_disk(bundle)


def test_first_generation_evidence_records_completed_status(
    tmp_path: Path, monkeypatch
) -> None:
    pipeline, _store, _cache = _prepare(tmp_path)
    monkeypatch.setattr(pipeline, "exercise", lambda: FlowReport(steps=[], ok=True))
    monkeypatch.setattr(pipeline, "erase", lambda: None)

    result = pipeline.run()

    assert result.ok, result.error
    assert result.evidence_path
    bundle = json.loads(Path(result.evidence_path).read_text(encoding="utf-8"))
    assert bundle["run"]["status"] == "completed"
    assert bundle["run"]["finished_at"]
