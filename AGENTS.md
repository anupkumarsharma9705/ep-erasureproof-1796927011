# AGENTS.md

Instructions for coding agents working on ErasureProof.

## Commands

```bash
python -m pip install -e ".[dev]"
python -m pytest -q                # includes a full demo + fix end-to-end test
python -m ruff check src tests tools
python tools/make_replay_patch.py  # after editing demo/site/app.py
```

If you change the demo app, regenerate the replay patch and run the e2e test. The recorded patch is part of the demo's honesty story: it must apply cleanly to the seeded baseline.

## Invariants

1. **Deterministic code owns every verdict.** Codex may propose a map, a fix or prose, but only the policy engine classifies hits, and only a harness re-run can accept a patch.
2. **Never trust model output without validation.** Codex outputs go through `codex/schemas/*.json`; patches are captured by `git diff`, not authored in JSON.
3. **Acceptance is earned.** A fix is accepted iff the app's own tests pass **and** violations drop on a fresh canary run. Never weaken this rule to make a demo pass.
4. **The store is the source of truth.** Reports are rendered from SQLite rows. Do not hand-edit evidence JSON, HTML or SARIF.
5. **Unknown stays unknown.** Backups and unreachable third-party scopes must never be reported as passes. Missing drivers produce warnings; they must not crash a run. Sweeper warnings (truncation, missing paths, unavailable drivers) become `EP-COVERAGE-GAP` unknown verdicts via a synthetic coverage-gap hit; do not drop warnings on the floor.
6. **No real personal data.** Emails use `.invalid`; values are synthetic. No production scanning, no consent tooling, no compliance score or certificate.
7. **Synthetic canaries are redacted in presentation but preserved in detection.** Keep canary encodings and matching coverage when touching `canary.py`; add a test for any new encoding.
8. **Policy packs are versioned.** Changing `policy/packs/dpdp-2025.1.yaml` requires re-checking the demo expectations and being explicit that this is a planning aid, not legal advice.

## Architecture notes

- `store.py` is the only persistence layer. Add tables/methods there rather than side files.
- `pipeline/orchestrator.py` owns phases. Keep sweeps read-only and isolated: a broken sink records an error and the run continues.
- `LoadedConfig.resolve()` resolves path-like sink options against the config root. New sink options that are paths must be added to `sink_options()`.
- SQLite hit locations are `table#rowid.column`; file locations are `path:line`. Retention globs match against these strings, so update examples/docs if the format changes.
- The demo workspace is disposable and marked with `.erasureproof-demo`. `stage_demo()` always resets it to the `ep-baseline` tag so a previous fix cannot masquerade as a baseline. The workspace has a `.gitignore` so canary data and evidence never enter fix commits.
- `demo/execute.py` boots the app as a subprocess, starts the capture server on a free port, and pins the in-memory config to the actual URL.
- On Windows, keep patches LF-only (`newline="\n"`) and the demo repo on `core.autocrlf=false`. `stage_demo()` handles the latter; `tools/make_replay_patch.py` handles the former.

## Testing expectations

- Add unit tests for detection (`tests/test_canary.py`), policy precedence (`tests/test_policy.py`) and sweeper formats (`tests/test_sweepers.py`).
- The e2e test stages a temporary demo workspace, runs baseline + fix + verification, and asserts `violations_after == 0`, `declared_retention > 0` and `unknown > 0`. It must stay offline and Docker-free.
- Keep new CLI commands covered at least by a smoke test (`tests/test_config_cli.py`).

## Style

- Python 3.12, type hints, `from __future__ import annotations`.
- Ruff: line length 100, rules `E,F,I,UP,B`. Run it before shipping.
- Comments explain *why*, not *what*. Seeded demo bugs are marked with `BUG` comments; fixes are marked with `FIX`.
- Keep the product voice honest and specific. No marketing claims that outrun the evidence.
