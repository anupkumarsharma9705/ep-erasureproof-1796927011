# Functional QA Report: ErasureProof

| Field | Value |
|---|---|
| Date / branch / revision | 2026-12-10 / `main` / `6f5bb25b6680b2364f33aebf674c2e15d560235a` (`fix(evidence): surface unscanned scope and stabilize sink locations`). Working tree clean except untracked `.gstack/` QA artifacts. |
| Caller / authority / depth | Report-only functional QA (`qa-only`). No source fixes, no test creation, no product writes. Permitted writes: `.gstack/qa-reports/run-20261210T050258Z/` and OS temp fixtures. Standard depth: critical + high + medium, with low findings retained. |
| Surfaces / scope | CLI (`version`, `init`, `map`, `run`, `demo --fresh`, `demo --fix`, `runs`, `show`, `report --compare`), pipeline phases and verdicts, generated `evidence.json` / `results.sarif` / `report.html`, and the files, SQLite, egress and OpenSearch sweeper contracts. Browser QA was not selected. |
| Runtime / native tools | Windows host; Python 3.12.10; bun 1.4.2; PowerShell 5.1. `python -m pytest -q` → 31 passed; `python -m ruff check src tests tools` → clean. No Docker daemon; `psycopg` and `redis` are not installed. |
| Fixture ownership / destinations | QA-owned synthetic fixtures: `C:\Users\akash\AppData\Local\Temp\opencode\qa-ep-demo`, `qa-ep-fix`, `qa-falsepass`, `qa-required`, `qa-never-planted`, `qa-secrets`, `qa-redaction`, `qa-init3`, `qa-probes`; durable captures under `.gstack/qa-reports/run-20261210T050258Z/functional/`. Emails use `.invalid`; no real personal data or production target. |
| Probe budget / guarded command time / stop reason | No fixed budget. 24 captures (001–024), approximately 116 s of guarded command time. Stopped after targeted false-pass, coverage, and artifact-integrity probes. Blockers: no Docker, no live Postgres/Redis/OpenSearch, browser not selected. |

**Bottom line:** The committed baseline is healthy on its own demo path — 31 tests pass, the baseline demo reproduces `14 / 4 / 7`, the recorded fix is accepted `14 → 0`, and the four committed fixes hold. But the tool can still claim **“The delete button told the truth — this run proves it”** with **zero pre-erasure observations**, and an unreachable app with `optional: true` flows exits `0` with a clean `0 / 0 / 0` result. That breaks the core promise of a verifier. OpenSearch truncation, credential persistence in `evidence.json`, and evidence finalization/hash defects also need attention before evidence packs are shared. No source was changed in this run.

## Contract outcomes

| Contract and source | Exact probe / evidence | Expected → observed | Outcome |
|---|---|---|---|
| CLI starts and reports its version (README commands) | `python -m erasureproof.cli version`; capture 001 (`functional/.qa-evidence/001/`) | `ErasureProof 0.1.0`, exit 0 → same | pass |
| Repository test suite (AGENTS.md) | `python -m pytest -q`; capture 002 | 31 tests pass, exit 0 → 31 passed, exit 0 | pass |
| Baseline demo honesty (README) | `ep demo --workspace …\qa-ep-demo --fresh --quiet`; capture 003 | 14 violations, 4 declared, 7 unknown → 14 / 4 / 7, exit 0 | pass |
| Fix acceptance rule (AGENTS.md invariant 3) | `ep demo --workspace …\qa-ep-fix --fresh --fix --quiet`; capture 016 | accepted only after tests pass and violations drop → accepted `yes`, `14 → 0`, app tests `passed` | pass |
| First-generation evidence/SARIF/HTML integrity (README) | Artifact validator over demo `run_e345aba22820`; capture 014 | counts and hashes consistent, SARIF parseable, HTML self-contained, hit snippets redacted → 25 verdicts (14/4/7), 48 hits, SARIF 2.1.0 with 25 results/4 rules, map+flows hashes match, 0 same-canary leaks, no external HTTP; see ISSUE-005/006 for status and manifest caveats | pass with caveats |
| `ep init`, `ep map` and overwrite protection (CLI contract) | `probe_init_clean.ps1`; capture 022 | starter config + manifest written, `map` exit 0, re-init exit 2 → same | pass |
| `ep runs`, `ep show`, unknown run id (CLI contract) | `probe_runs.ps1`; capture 012 | completed run shows 14/4/7; unknown run exits 2 → same | pass |
| Missing config path (CLI contract) | `probe_errors.ps1`; captures 011/012 | exit 2 with a clean message → same | pass |
| Required flow failure (driver contract) | `probe_required.ps1`; capture 015 | non-optional failure stops the run, exit 1, no report → `run failed: FlowError`, exit 1, only `map.json` | pass |
| `ep report --compare` re-render (CLI contract) | `probe_report_compare.ps1`; capture 017 | re-renders and shows a before/after panel → panel shows baseline `14 / 4 / 7` vs this run `0 / 4 / 7`; artifact hashes then fail (ISSUE-006) | pass functionally, fail integrity |
| Optional flow/erase failure (AGENTS.md invariant 5; README “never silently passes”) | `ep run -c …\qa-falsepass\erasureproof.yaml`; capture 004 | unreachable app must not produce a clean proof → exit 0, `0 / 0 / 0`, headline “proves it”, signup `FAILED`, console logs `erase: ok` | **fail — ISSUE-002** |
| Zero pre-erasure observations (report claim “this run proves it”; README metric “canaries located before erase”) | `probe_never_planted.py`; capture 020 | no pre-hit means unverified, not proof → exit 0, `0 / 0 / 0`, headline “proves it” | **fail — ISSUE-001** |
| OpenSearch truncation accounting (AGENTS.md invariant 5; README “bounded sweeps are unknown”) | `probe_opensearch.py` against a local fake cluster; capture 005 | hit-cap truncation must warn; exact doc cap must not falsely warn → hit cap silent, exact `max_docs` falsely warns | **fail — ISSUE-003** |
| Secret handling in the evidence pack (security expectation; README evidence workflow) | `probe_secrets.py`; capture 021 | credentials must not be copied into shareable evidence → fake DSN password present in `evidence.json`, absent from HTML/SARIF | **fail — ISSUE-004** |
| Completed-run evidence state | Demo baseline `run_fa1a5cd25fc6` and `run_ef8cf7c8b90c`; captures 016/021 | evidence says completed → `status: running`, `finished_at: null` on first generation | **fail — ISSUE-005** |
| Artifact manifest after re-render | `probe_rerender_hashes.py` after `ep report --compare`; capture 019 | recorded hashes match shipped files → 3 mismatches (`evidence`, `report.html`, `latest-report.html`) | **fail — ISSUE-006** |
| Files sink coverage (AGENTS.md invariant 5) | `probe_sqlite_files.py`; capture 006 | skipped content becomes unknown → `node_modules/leak.txt` and a symlinked file are skipped with 0 hits and 0 warnings | **fail — ISSUE-007** |
| SQLite location stability (README location format; retention matching) | `probe_sqlite_files.py`; capture 006 | same logical row keeps its location → `people#0.email` becomes `people#1.email` after an unrelated row is added | **fail — ISSUE-008** |
| Hit-context redaction (AGENTS.md invariant 7; report says “redacted evidence snippet”) | `probe_redaction.py` and demo evidence; captures 023/024 | a snippet must mask every canary in it → 13 demo hit contexts and 7 locations contain a different canary in clear | **fail — ISSUE-009** |
| Live Postgres/Redis/OpenSearch adapters | Not run | live connection, schema and scroll behavior verified → unavailable | blocked — no Docker; `psycopg`/`redis` absent; OpenSearch tested only against a fake HTTP server |
| Docker/Compose sweeper | Not run | Docker logs and Compose orchestration verified → unavailable | blocked — no Docker daemon |
| Time-travel phase | Not run | `--time-travel` exercises scheduled jobs and re-sweeps → not exercised | not run — demo config has no `time_travel` steps |

## Findings

### ISSUE-001: A run with zero pre-erasure observations is reported as proof of erasure

- **Classification / severity:** Product defect — **Critical**. A run can claim “The delete button told the truth — this run proves it” when no canary was ever observed in any sink, before or after erasure. This is a false assurance of erasure, not a cosmetic wording issue.
- **Intended contract and source:** README says unknown scope is “never a pass” and a sweep “proves presence”; the report’s own metric is “canaries located before erase”; AGENTS.md invariant 5 says missing coverage must not silently pass. A proof needs a positive control: at least one pre-erasure detection for a reachable sink, or an explicit unknown/coverage-gap verdict.
- **Reproduction:** Working directory `C:\Users\akash\AppData\Local\Temp\opencode\qa-never-planted`; the probe deletes and recreates it on every run. Run:
  `python C:\Users\akash\AppData\Local\Temp\opencode\qa-probes\probe_never_planted.py`
  The probe starts a loopback fake app that answers `200` to `/api/signup` and `/api/erase` but stores nothing, writes a config with `flows.order: [signup]`, one `files` sink rooted at an empty `./cache`, and uses synthetic `@canary.invalid` values.
- **Observed:** exit `0`; summary `{'total': 0, 'violations': 0, 'declared_retention': 0, 'unknown': 0, 'sinks_with_hits': 0}`; `pre_erasure` hits `0`; `post_erasure` hits `0`; both sweeps have empty warnings; headline `The delete button told the truth — this run proves it.` Run id `run_a63ca21adef0`.
- **Evidence:** `C:\Users\akash\AppData\Local\Temp\opencode\qa-never-planted\out\runs\run_a63ca21adef0\evidence.json` and `report.html`; capture 020; earlier ephemeral reproduction in capture 018. Revision `6f5bb25`; Python 3.12.10. Synthetic data only; the fake app is loopback-only.
- **Diagnosis / next action:** `Pipeline.judge()` (`src/erasureproof/pipeline/orchestrator.py:297-333`) classifies only hits in the judged phase; `render_html()` (`src/erasureproof/report/__init__.py:254-259`) decides the headline from `violations` and `unknown` alone. There is no run-level positive-control check. `tests/test_coverage_gaps.py:152-168` currently accepts an empty reachable sink as clean at the sweep level, so the suite does not catch the missing control. Prerequisite: a run-level verdict that requires a pre-erasure hit per reachable sink (or records unknown when none was observed), and a headline that never says “proves it” when `pre_erasure == 0`. Proposed regression test, not implemented in this report-only run.

### ISSUE-002: Optional flow/erase failures are swallowed and reported as a clean run

- **Classification / severity:** Product defect — **High**. An unreachable app with `optional: true` flows exits `0` with `0 / 0 / 0`; the console logs `erase: ok` even though the request failed; the report hero claims the real flows were driven.
- **Intended contract and source:** `HttpDriver` docstring says the harness does not trust a canary until the application has actually been exercised; AGENTS.md invariant 5 says unknown stays unknown; README line 138 says a missing driver or unreachable sink records a warning and is “never silently passes.”
- **Reproduction:** `C:\Users\akash\AppData\Local\Temp\opencode\qa-falsepass\erasureproof.yaml`; `app.base_url: http://127.0.0.1:1`; `flows.order: [signup]`, `flows.erase: erase`, both steps `optional: true`; one `files` sink rooted at `./cache`. Run:
  `python -m erasureproof.cli run -c C:\Users\akash\AppData\Local\Temp\opencode\qa-falsepass\erasureproof.yaml`
  Control: `qa-required` has the same flow steps without `optional: true`.
- **Observed:** exit `0`; summary `0 / 0 / 0`; `flows.json` records `ok: false` with `[WinError 10061] No connection could be made…`; console prints `signup: FAILED` and then `erase: ok (2056 ms)`; the report’s “Flows exercised” card shows `signup ERR`; the headline still says “proves it”; the hero says “drove the real signup → order → support → error flows.” Control run: `run failed: FlowError: flow step 'signup' failed…`, exit `1`, no report. Run id `run_bb72c7ec50f9`.
- **Evidence:** `C:\Users\akash\AppData\Local\Temp\opencode\qa-falsepass\out\runs\run_bb72c7ec50f9\flows.json`, `evidence.json`, `report.html`; capture 004; control capture 015. Revision `6f5bb25`.
- **Diagnosis / next action:** `HttpDriver.run_step()` (`src/erasureproof/drivers/http.py:210-215`) only raises when `step.optional` is false; `Pipeline.erase()` (`src/erasureproof/pipeline/orchestrator.py:185-189`) prints `ok` unconditionally; `run()` proceeds to judge with no flow-failure input. The report hero at `src/erasureproof/report/templates/report.html.j2:247-249` is hardcoded to the demo flow names. Prerequisite: any failed optional step should become a coverage gap/unknown, and the erase log must reflect `result.ok`. Proposed regression tests, not implemented in this run.

### ISSUE-003: OpenSearch truncation is silent at the hit cap and falsely warns at the exact document cap

- **Classification / severity:** Product defect — **High**. Unscanned OpenSearch documents past `max_hits` produce no warning and no `EP-COVERAGE-GAP`; a fully scanned index with exactly `max_docs` documents produces a false unknown. The first direction can hide residual canaries.
- **Intended contract and source:** AGENTS.md invariant 5; README line 149: “Files over the size cap, tables past the row cap and runs past the hit cap leave an unscanned region. That region is reported as unknown (`EP-COVERAGE-GAP`), never as a pass.”
- **Reproduction:** `python C:\Users\akash\AppData\Local\Temp\opencode\qa-probes\probe_opensearch.py`. The probe starts a local fake OpenSearch server on loopback and runs three cases with an email canary: `max_docs=2` with 2 documents; `max_docs=2` with 3 documents; `max_hits=1` with 3 documents.
- **Observed:** exact `max_docs=2` / 2 docs → `warned=True`, `['opensearch document limit 2 reached']` (false; all documents scanned); 3 docs / `max_docs=2` → warning (correct); 3 docs / `max_hits=1` → 1 hit, `warned=False`, `warnings=[]` (false; two documents unscanned). Capture 005.
- **Evidence:** capture 005; probe script path above. This is a fake HTTP server, not a live OpenSearch cluster; scroll/page semantics are emulated. Revision `6f5bb25`.
- **Diagnosis / next action:** `src/erasureproof/sweepers/structured.py:385-387` breaks on `len(output.hits) >= max_hits` without appending a warning; lines `402-403` warn whenever `scanned >= max_docs`, even when the scroll was exhausted exactly at the cap; the fetch uses `size=min(500, max_docs)` without a `max_docs + 1` lookahead. Next action: record a hit-cap warning and only warn on the doc cap when another record/page exists. Proposed regression tests, not implemented.

### ISSUE-004: Sink credentials are copied in plaintext into `evidence.json`

- **Classification / severity:** Product defect — **High** (credential exposure). A Postgres DSN with an inline password is persisted verbatim in the evidence pack, which is the artifact users are expected to share; the HTML and SARIF happen not to render the config snapshot.
- **Intended contract and source:** The evidence pack is the shareable deliverable (README evidence workflow); config supports `${ENV}` references via `parse_env_ref`; secrets should not be duplicated into a second artifact without redaction. AGENTS.md’s “No real personal data” is not a license to persist credentials.
- **Reproduction:** `python C:\Users\akash\AppData\Local\Temp\opencode\qa-probes\probe_secrets.py`. The probe starts a loopback fake app, writes `qa-secrets/erasureproof.yaml` with a `postgres` sink `dsn: postgresql://qa_user:<FAKE_PASSWORD>@127.0.0.1:5432/app` and a files sink, runs `ep run`, then reads the generated artifacts. The fake password is a synthetic literal and is not reproduced in this report.
- **Observed:** exit `0`; `unknown=1` from the missing `psycopg` driver (coverage-gap behavior works); `evidence.json` contains the fake password inside `run.config_snapshot.sinks[].options.dsn`; `report.html` and `results.sarif` do not contain it. Run id `run_ef8cf7c8b90c`. The same run also shows ISSUE-005 (`status: running`).
- **Evidence:** `C:\Users\akash\AppData\Local\Temp\opencode\qa-secrets\out\runs\run_ef8cf7c8b90c\evidence.json`; capture 021 (booleans only); captures 007/008 are history — capture 007 was marked `sensitive` because an earlier probe printed the literal, and was superseded by the boolean-only probe. Revision `6f5bb25`.
- **Diagnosis / next action:** `Pipeline.prepare()` passes the full config dump (`src/erasureproof/pipeline/orchestrator.py:89-93`); `Store.create_run()` persists it as `config_json` (`src/erasureproof/store.py:218-249`); `build_bundle()` embeds the decoded run (`src/erasureproof/report/__init__.py:59`). `ep map` also prints raw options (`src/erasureproof/cli.py:379-388`). Next action: redact secret-bearing keys (`dsn`, `password`, `url`, authorization headers, flow bodies) or require environment references and reject inline secrets. Proposed regression test, not implemented.

### ISSUE-005: First-generation evidence for a completed run says `status: running`

- **Classification / severity:** Product defect — **Medium** (evidence integrity). The DB and `ep show` say `completed`, but the evidence pack that was just written says `running` with `finished_at: null`, so downstream consumers can treat a finished run as in progress.
- **Intended contract and source:** The evidence pack is the source of truth for a run; its `run.status` should match the durable run row. `ep show` already reports `completed`.
- **Reproduction:** Run any standalone pipeline, e.g. `ep demo --workspace …\qa-ep-demo --fresh --quiet` (capture 003/016) or `ep run` (capture 021), then read `evidence.json`.
- **Observed:** demo baseline `run_fa1a5cd25fc6` → `status: running`, `finished_at: None`; secret fixture `run_ef8cf7c8b90c` → same. The fixed verification run `run_472ca50c9f12` is `completed` only because the fixer re-rendered it after the run finished. Capture 016/021.
- **Evidence:** `qa-ep-demo/erasureproof-out/runs/run_fa1a5cd25fc6/evidence.json`; `qa-secrets/out/runs/run_ef8cf7c8b90c/evidence.json`; captures 016/021. Revision `6f5bb25`.
- **Diagnosis / next action:** `Pipeline.run()` calls `self.report()` at `src/erasureproof/pipeline/orchestrator.py:358-359` and only then `set_run_status(COMPLETED)` at line 360. The report bundle therefore snapshots the pre-completion row. Next action: finalize the status before generating the evidence, or re-render after finalization. Proposed regression test, not implemented.

### ISSUE-006: Re-rendered evidence ships stale artifact hashes, and the first manifest omits the report artifacts

- **Classification / severity:** Product defect — **Medium** (evidence integrity). After `ep report --compare`, the evidence manifest records hashes that no longer match `evidence.json`, `report.html`, and `latest-report.html`; on first generation it lists only `map` and `flows`, so the report/SARIF are not covered by the manifest at all.
- **Intended contract and source:** The evidence pack records artifact paths and SHA-256 values so a consumer can verify what was shipped; `ep show` lists evidence/SARIF/HTML artifacts from the DB. README positions the evidence pack as the audit artifact.
- **Reproduction:** After `ep demo --fresh --fix`, run:
  `python -m erasureproof.cli report run_472ca50c9f12 --compare run_fa1a5cd25fc6 -c …\qa-ep-fix\erasureproof.baseline.yaml`
  then `python C:\Users\akash\AppData\Local\Temp\opencode\qa-probes\probe_rerender_hashes.py`.
- **Observed:** capture 019 — `map` and `flows` match; `evidence` recorded `10f8ec8eea39…`, actual `c3fc13004fef…`; `html` and `html_latest` recorded `d68437241716…`, actual `afd5f81f187d…`; 3 mismatches. First-generation demo evidence (capture 014) had only `map` and `flows` in `artifacts`.
- **Evidence:** `qa-ep-fix/erasureproof-out/runs/run_472ca50c9f12/evidence.json`; capture 019; capture 017 for the successful compare render. Revision `6f5bb25`.
- **Diagnosis / next action:** `generate_reports()` builds the bundle at `src/erasureproof/report/__init__.py:383` before `_write_artifact()` writes evidence/SARIF/HTML at lines 385-400; on a re-render the bundle includes the previous DB artifact rows, so the recorded hashes are from the prior generation. The evidence file also cannot contain a matching hash of itself. Next action: build the manifest after outputs are written (excluding any self-referential entry), or define the manifest as inputs-only and document that. Proposed regression test for re-render idempotence, not implemented.

### ISSUE-007: Files sweeper silently skips ignored directories and symlinks

- **Classification / severity:** Product defect — **Medium**. A configured files sink can contain canaries in a `node_modules`/`.git`/`venv`-named directory or behind a symlink; the sweep reports 0 hits and no warning, so the sink looks clean instead of unknown.
- **Intended contract and source:** AGENTS.md invariant 5 and README line 149: a region the sweep did not scan must become unknown, never a pass. The report hero says “swept every sink this harness can reach.”
- **Reproduction:** `python C:\Users\akash\AppData\Local\Temp\opencode\qa-probes\probe_sqlite_files.py`. The probe creates `files/node_modules/leak.txt` containing an email canary, `files/visible.txt` without it, and a `files/link.txt` symlink to a canary outside the root.
- **Observed:** `canary file exists: True`; `hits=[]`; `warnings=[]` for both the ignored directory and the symlink. Capture 006.
- **Evidence:** capture 006; probe script path above. Revision `6f5bb25`.
- **Diagnosis / next action:** `DEFAULT_IGNORED_DIRS` is defined at `src/erasureproof/sweepers/base.py:16-28`; `_iter_files()` at lines 163-166 drops any path with an ignored part and drops symlinks when `follow_symlinks` is false, without recording a warning. Next action: emit a coverage warning when a configured root contains skipped entries, or scope ignore rules to repo roots and document them. Proposed regression test, not implemented.

### ISSUE-008: SQLite `WITHOUT ROWID` locations are positional and shift with unrelated rows

- **Classification / severity:** Product defect — **Low**. For `WITHOUT ROWID` tables the sweeper falls back to a zero-based row index, so a retention declaration that names a specific location can silently stop matching after an unrelated row is added. This causes false violations/declared misclassification, not a false pass.
- **Intended contract and source:** README line 133 documents `table#rowid.column`; the Postgres sweeper explicitly moved to content-addressed locations so declarations do not break when row order changes (`src/erasureproof/sweepers/structured.py:176-203`).
- **Reproduction:** `python C:\Users\akash\AppData\Local\Temp\opencode\qa-probes\probe_sqlite_files.py`. Two databases have the same logical row `id='m'`; database `b` also has a row `id='a'` that sorts before it. Both tables are `WITHOUT ROWID`.
- **Observed:** database `a` → `people#0.email`; database `b` → `people#1.email`; both `warnings=[]`. Capture 006.
- **Evidence:** capture 006; probe script path above. Revision `6f5bb25`.
- **Diagnosis / next action:** `SqliteSweeper.sweep()` tries `SELECT rowid AS _ep_rowid` and on `sqlite3.OperationalError` falls back to `SELECT *` at `src/erasureproof/sweepers/structured.py:87-97`; the location then uses `row_index` at line 111. There is no content-hash fallback. Next action: use a stable content hash (as Postgres does) or document positional locations as unstable. Proposed regression test, not implemented.

### ISSUE-009: A hit snippet can contain a different canary in clear, while the report calls it redacted

- **Classification / severity:** Product defect — **Low** (synthetic data, but a stated contract). The report says “Open the context line to see the redacted evidence snippet,” but a snippet redacts only the matched canary; another canary on the same line remains in clear. In the shipped demo evidence, 13 hit contexts across 7 sink/location pairs contain a different canary in full.
- **Intended contract and source:** AGENTS.md invariant 7: “Synthetic canaries are redacted in presentation but preserved in detection”; `report.html.j2:368` calls the snippet redacted; `report.html.j2:391-392` renders `row.redacted_context`.
- **Reproduction:** `python C:\Users\akash\AppData\Local\Temp\opencode\qa-probes\probe_redaction.py` writes one line containing an email canary and a phone canary, sweeps it with the files sweeper, and checks whether each hit’s context contains the other canary. The demo check is `probe_demo_redaction.py` against `run_e345aba22820`.
- **Observed:** email hit: `own_value_masked=True`, `other_canary_present=True`; phone hit: `own_value_masked=True`, `other_canary_present=False`. Demo: 48 hits, 13 contexts containing a different canary in clear, 7 affected locations. Captures 023/024.
- **Evidence:** captures 023/024; `qa-ep-demo/erasureproof-out/runs/run_e345aba22820/evidence.json`; probe scripts above. All canaries are synthetic and `.invalid`; no real PII is involved.
- **Diagnosis / next action:** `CanaryIndex.search()` builds the snippet with `redact_context(text[…], canary.encodings.values())` for the matched canary only (`src/erasureproof/canary.py:172-186`); `BaseSweeper._hits_in_text()` does the same per hit (`src/erasureproof/sweepers/base.py:96-117`). Next action: pass all canary encodings for the run into snippet redaction. Proposed regression test, not implemented.

## Discoveries and permanent tests

Capture 001 had no checkpoint (initial baseline). Checkpoints 002–024, in order:

- [checkpoint 002](functional/exploration-002.json) — 31 tests pass; established the baseline test health.
- [checkpoint 003](functional/exploration-003.json) — demo baseline reproduced `14 / 4 / 7`; next probe targeted optional-flow failure.
- [checkpoint 004](functional/exploration-004.json) — unreachable app with optional flows produced a clean `0 / 0 / 0`, exit 0; shaped the required-flow control and the zero-hit probe.
- [checkpoint 005](functional/exploration-005.json) — fake OpenSearch showed silent hit-cap truncation and false exact-doc warning.
- [checkpoint 006](functional/exploration-006.json) — SQLite `WITHOUT ROWID` locations shifted; ignored dirs and symlinks were skipped without warnings.
- [checkpoint 007](functional/exploration-007.json) — probe output was marked `sensitive` because it printed a fake secret; superseded by 021 (booleans only). Not passing evidence.
- [checkpoint 008](functional/exploration-008.json) — credential in evidence and `status: running` confirmed; missing `psycopg` warning correctly became an unknown.
- [checkpoint 009](functional/exploration-009.json) — PowerShell variable interpolation broke the probe; it created repo-root config files, which were removed. Superseded by 010/022. Not passing evidence.
- [checkpoint 010](functional/exploration-010.json) — init/map/re-init content worked; the reported `map_exit=-1` was a pipe artifact, superseded by 022.
- [checkpoint 011](functional/exploration-011.json) — missing config exits 2; the unknown-run part accidentally pointed at a missing demo config.
- [checkpoint 012](functional/exploration-012.json) — `ep runs`/`ep show` read the demo store; unknown run exits 2.
- [checkpoint 013](functional/exploration-013.json) — artifact capture was incomplete due to console encoding; superseded by 014. Not passing evidence.
- [checkpoint 014](functional/exploration-014.json) — first-generation artifacts are internally consistent: 25 verdicts (14/4/7), 48 hits, SARIF 2.1.0, map/flows hashes match, HTML self-contained.
- [checkpoint 015](functional/exploration-015.json) — required flow failure exits 1 with no report; isolates the optional-flow false pass.
- [checkpoint 016](functional/exploration-016.json) — demo fix accepted `14 → 0`, app tests pass, fixed run completed; baseline evidence still says `running`.
- [checkpoint 017](functional/exploration-017.json) — `ep report --compare` renders the baseline-vs-fixed panel; set up the hash check.
- [checkpoint 018](functional/exploration-018.json) — zero pre-hit proof reproduced in an ephemeral workspace; superseded by the durable 020.
- [checkpoint 019](functional/exploration-019.json) — re-rendered evidence has 3 stale artifact hashes.
- [checkpoint 020](functional/exploration-020.json) — durable zero-hit false proof: `run_a63ca21adef0`, headline “proves it.”
- [checkpoint 021](functional/exploration-021.json) — durable credential-in-evidence reproduction: `run_ef8cf7c8b90c`, boolean checks only.
- [checkpoint 022](functional/exploration-022.json) — clean init/map exit codes: init 0, map 0, re-init 2.
- [checkpoint 023](functional/exploration-023.json) — synthetic two-canary line: email hit context contains the phone canary.
- [checkpoint 024](functional/exploration-024.json) — demo evidence: 13 cross-canary contexts across 7 locations, despite the “redacted” label.

| Hypothesis / discovery | Native test or proposed case | Red evidence before repair | Green + original + adjacent evidence | Parent disposition |
|---|---|---|---|---|
| Zero pre-erasure observations can still claim proof | Pipeline integration or E2E: `test_run_with_no_pre_erasure_hits_is_unverified`; assert headline is not “proves it” and summary has unknown | Capture 020; `run_a63ca21adef0`, `0 / 0 / 0`, headline “proves it” | Not run (report-only). Existing demo baseline still passes `14 / 4 / 7`; no adjacent regression evidence created | Deferred; proposed test only |
| Optional flow/erase failure is swallowed | Driver + CLI test: `test_optional_flow_failure_marks_scope_unknown`, `test_erase_failure_is_not_logged_ok` | Capture 004; `run_bb72c7ec50f9`, exit 0, `0 / 0 / 0`, `erase: ok` | Not run. Required-flow control capture 015 passes (exit 1) | Deferred; proposed tests only |
| OpenSearch caps are dishonest in both directions | Sweeper test with a fake scroll server: `test_opensearch_hit_limit_warns`, `test_opensearch_exact_max_docs_does_not_warn` | Capture 005; silent at `max_hits=1`; false warning at `max_docs=2` with 2 docs | Not run. SQLite exact-row-limit behavior is covered by `tests/test_coverage_gaps.py:106-133` and passes | Deferred; proposed tests only |
| Sink credentials persist in evidence | Store/report test: `test_config_snapshot_redacts_secret_fields`; assert evidence has no DSN password | Capture 021; `run_ef8cf7c8b90c`, `evidence.json` contains the fake password, HTML/SARIF do not | Not run. Missing-driver warning still becomes unknown (correct) | Deferred; proposed test only |
| Completed first-generation evidence says `running` | Pipeline test: `test_completed_run_evidence_status_completed` | Captures 016/021; baseline `run_fa1a5cd25fc6` and `run_ef8cf7c8b90c` are `running` | Fixed verification run `run_472ca50c9f12` is `completed` because it was re-rendered; not an original-run pass | Deferred; proposed test only |
| Re-render has stale artifact hashes | Report test: `test_rerender_evidence_artifact_hashes_match`; verify every non-self artifact | Capture 019; 3 mismatches | First-generation map/flows hashes pass (capture 014) | Deferred; proposed test only |
| Files sink silently skips ignored dirs/symlinks | Files sweeper test: `test_files_sweeper_warns_on_ignored_dir_and_symlink` | Capture 006; 0 hits, 0 warnings | Not run. Missing-root warning path already passes (`tests/test_coverage_gaps.py:85-103`) | Deferred; proposed test only |
| SQLite `WITHOUT ROWID` locations are unstable | SQLite sweeper test: `test_sqlite_without_rowid_locations_stable` | Capture 006; `people#0` vs `people#1` | Not run. Row-limit and exact-row-limit tests pass | Deferred; proposed test only |
| Hit snippets can contain another canary | Canary/report test: `test_hit_context_masks_all_canaries_on_line` | Captures 023/024; 13 demo contexts / 7 locations | Not run. Same-canary redaction check passes (capture 014) | Deferred; proposed test only |

## Coverage limits and cleanup

- **Live adapters not validated.** There is no Docker daemon on this host and `psycopg`/`redis` are not installed. Postgres `_single_pk_column`, the Postgres stable-location path, and the Redis key/value walk were reviewed statically only. OpenSearch was exercised only against a local fake HTTP server, not a real cluster. Do not treat those adapters as live-verified.
- **Docker/Compose and time-travel not run.** `DockerLogsSweeper`, Compose mode and `--time-travel` were out of reach or not configured. `tests/test_store.py:19-77` covers the judged-phase selection at the store level; no live time-travel run was made.
- **No browser QA.** This was a functional CLI/artifact review; no visual score applies. The HTML report was parsed as text, not rendered in a browser.
- **Windows console encoding.** Some captured stdout shows replacement characters for em dashes and box-drawing characters (for example the report title in the console). The JSON/HTML files parse as UTF-8 and their content is intact; this is a console presentation artifact, not a product failure.
- **Synthetic only.** Every canary is synthetic and every email uses `.invalid`; the fake app servers bind to loopback. No production scanning, compliance score, or certificate was produced.
- **Superseded captures.** 007 (`sensitive` output guard), 009 (PowerShell interpolation failure) and 013 (incomplete capture due to encoding) are history, not passing evidence. The 009 probe created `erasureproof.yaml` and `erasureproof.retention.yaml` in the repository root; both were removed and `git status` is clean except `.gstack/`. Capture 007/008 were superseded by 021 with boolean-only output; capture 010 by 022; capture 018 by 020.
- **No product changes.** No source or test file was edited, no fix was applied, and no permanent test was created. All product-level “next actions” above are proposals for the authorized fix run, not changes made here.
- **Durable evidence.** Captures and checkpoint receipts are under `.gstack/qa-reports/run-20261210T050258Z/functional/`; the report is at the run root. The demo and fixture workspaces are under `C:\Users\akash\AppData\Local\Temp\opencode\` and may be cleaned by the OS; the `evidence.json`/`report.html` paths cited above are the current durable copies, and the capture receipts preserve the observed output.
- **Residual risk.** The largest remaining unknown is whether the product’s intended contract treats “no pre-erasure hit” as clean or unverified. The current test suite leans clean (`tests/test_coverage_gaps.py:152-168`), while the report claims proof. That is a contract decision the owner should settle before the next fix pass; QA recommends requiring a positive control. Duplicate sink IDs, unbounded egress capture reads, and exact-hit-cap SQLite warnings were noticed in code review but not promoted to reproduced findings in this run.
