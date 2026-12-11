# ErasureProof

> The app said deleted. The canary disagreed.

ErasureProof is a local, open-source verifier for **DPDP erasure, retention and leakage duties**. It plants unique synthetic canaries in a running application, drives the real user journeys, files an erasure request, then sweeps every sink the harness can reach. A deterministic policy engine classifies what survived:

| Verdict | Meaning |
| --- | --- |
| **violation** | A canary survived erasure and no declared basis covers it. |
| **declared_retention** | A canary survived under a retention basis the app owner declared. Presence is proven; age is **not**. |
| **unknown** | The scope cannot be verified here (for example backups or an unadapted third-party SaaS). Never reported as a pass. |

Codex can propose a fix. **Deterministic code disposes:** a patch is accepted only when the application's own tests pass *and* a fresh canary run proves the violations dropped. Every claim in the evidence pack is backed by a row in the run database.

There is deliberately **no compliance score, no certificate and no legal advice**.

---

## Quickstart

```bash
git clone <this-repo>
cd erasureproof
python -m pip install -e ".[dev]"

# Stage a deliberately buggy demo app, prove its erasure gaps,
# then propose, apply and verify a fix.
ep demo --fix
```

On a fresh machine this takes well under a minute and needs no Docker, no network and no model call. The command prints a path to `latest-report.html`; open it to see the canary map, the verdicts before and after, the applied patch and the honest limitations.

Expected result:

```text
baseline: 14 violations, 4 declared retention, 7 unknown
fix:      0 violations, 4 declared retention, 7 unknown
tests:    passed
```

The replay patch is labelled `codex-replay`. For a live model call:

```bash
ep demo --fix --live-codex     # requires the `codex` CLI on PATH
```

A live Codex run edits a disposable git worktree with `workspace-write`; the harness captures the diff, runs the app tests, re-runs the canary suite and accepts the patch only if the evidence improves. If Codex is unavailable, the recorded replay is used and the report says so.

---

## What the demo proves

The demo app (`canary-kitchen`) stores synthetic customer data in seven places and has five seeded bugs:

| Surface | Erasure behaviour in the seeded app |
| --- | --- |
| SQLite `users` row | **Bug:** soft delete leaves name, email and phone |
| Application log | **Bug:** raw email and phone are written |
| Session cache files | **Bug:** never purged |
| Search index JSONL | **Bug:** erased customers stay indexed |
| Error-tracker egress | **Bug:** raw PII leaves the app |
| Orders + invoice objects | Declared lawful retention in the demo manifest |
| Nightly backups | Unknown scope, flagged for humans |

After the fix the app hard-deletes the account, purges cache and search, masks logs and error payloads — while still keeping the declared invoice records. The re-run proves it.

---

## How it works

```text
          ┌──────────────────────────────────────────────────────────────┐
          │  deterministic harness                  evidence pack         │
          │                                                              │
 seed ───► exercise ───► sweep ───► erase ───► re-sweep ───► judge ───► report
  │          real HTTP     all sinks   request    all sinks    policy    HTML
  │          journeys                                        engine     JSON
  │                                                                     SARIF
  └─ canaries: email, name, phone, address + encodings
     plain / lower / upper / url / json / html / base64 / sha256 / sha1 / md5
```

1. **Map** — configured sinks and flows are recorded. No model guesses are treated as sinks.
2. **Seed** — one synthetic principal per run; emails use the reserved `.invalid` TLD. No real personal data.
3. **Exercise** — the HTTP driver signs up, orders, opens a support ticket and triggers an error.
4. **Sweep** — SQLite, files, logs and captured egress are scanned for every canary encoding.
5. **Erase** — the configured erasure endpoint is called through the same session.
6. **Re-sweep** — every reachable sink is scanned again.
7. **Judge** — declarations first, then the policy pack, then unknown scopes; everything else is a violation.
8. **Fix / Prove** — optional Codex proposal in a git worktree; acceptance requires passing app tests plus a lower violation count on a fresh run.

All state lives in one SQLite database (`<out_dir>/ep.db`). HTML, `evidence.json` and `results.sarif` are rendered from it.

### Evidence artifacts

Every completed run writes:

- `runs/<run_id>/report.html` — single-file report: canary map, verdicts, flows, Codex calls, limitations.
- `runs/<run_id>/evidence.json` — machine-readable bundle with hashes of the map, flows, SARIF and per-run HTML artifacts. The bundle cannot include a matching hash of itself (its own SHA-256 is recorded in the run store), and the shared `latest-report.html` pointer is excluded because later runs overwrite it.
- `runs/<run_id>/results.sarif` — CI-friendly findings (`error` / `warning` / `note`).
- `latest-report.html` — the most recent report.

---

## CLI

```bash
ep init                     # starter erasureproof.yaml + retention manifest
ep map                      # print the configured sink map
ep run                      # full pipeline against a locally running app
ep run --time-travel        # also exercise scheduled retention jobs and re-sweep
ep demo [--fix] [--live-codex] [--fresh] [--open]
ep runs                     # recorded runs
ep show <run_id>            # summary, sweeps, artifact hashes
ep report <run_id> [--compare <baseline_run_id>]
ep fix <run_id> [--live-codex]
ep capture --out egress.jsonl   # local egress capture endpoint for Compose setups
ep version
```

`ep init` is a starting point, not a scanner. Point the sinks and flows at **your own local development stack** and edit the retention manifest to describe what your product actually keeps.

---

## Configuration

See [`examples/erasureproof.example.yaml`](examples/erasureproof.example.yaml) and [`examples/retention.example.yaml`](examples/retention.example.yaml).

Key points:

- **Sinks** are explicit. Supported today: `sqlite`, `files`, `logs`, `egress`, `docker_logs`, plus optional `postgres`, `redis` and `opensearch` adapters (`pip install -e ".[postgres,redis]"`).
- **Flows** are plain HTTP steps with `${field}` templating. A persistent cookie jar holds the synthetic principal's session across signup, order, support and erase.
- **Retention declarations** use glob locations. The location format is whatever the sweeper reports: SQLite uses `table#rowid.column` (a stable content hash instead of a rowid for `WITHOUT ROWID` tables), files use `path:line`. Matching is deterministic, never fuzzy.
- **Egress capture** can be the built-in local capture server (`ep capture`), or a mitmproxy JSONL feed in Compose mode. The lite sandbox starts the capture server automatically for `ep demo`.

### Compose / Docker mode

The core verifier and the demo are designed to run without Docker. Docker-backed sweepers and Compose orchestration are optional and need a running Docker daemon. If a driver is missing or a sink is unreachable, the run records a warning and the report says **unknown** — it never silently passes.

---

## Safety and limits

- **Synthetic data only.** Canaries are generated locally; emails end in `.invalid`; no real personal data is required or desired.
- **Local development only.** This is not a production scanner and has no authorization model for third-party systems.
- **No consent tooling.** It verifies erasure/retention behaviour; it does not collect consent.
- **A sweep proves presence, not age.** A canary in an invoice object proves the record survived, not that it is inside a lawful retention window.
- **Backups and unadapted third-party SaaS are unknown.** They are flagged, not passed.
- **Bounded sweeps are unknown, not clean.** Files over the size cap, tables past the row cap and runs past the hit cap leave an unscanned region. That region is reported as `unknown` (`EP-COVERAGE-GAP`), never as a pass.
- **Encryption, unknown salts and heavy transformations** can hide a canary. The report states this.
- **Policy pack is a planning aid.** Rule numbers and commencement dates must be re-checked against the final gazette text. Nothing here is legal advice.
- **Native mobile apps and closed SaaS** are out of scope for this MVP.

The tool refuses to present a confidence it does not have. That is the point.

---

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest -q               # unit + full demo/fix end-to-end test
python -m ruff check src tests tools
python tools/make_replay_patch.py # regenerate the recorded demo patch
```

Layout:

```text
src/erasureproof/
  canary.py        mint synthetic values + multi-encoding search
  config.py        YAML config, retention manifest, starter defaults
  store.py         SQLite source of truth for runs and evidence
  pipeline/        map → seed → exercise → sweep → erase → re-sweep → judge
  sweepers/        sqlite, files/logs, egress, optional postgres/redis/opensearch
  policy/          deterministic verdict engine + versioned DPDP pack
  drivers/         config-driven HTTP journeys with session cookies
  report/          evidence JSON, SARIF and single-file HTML
  codex/           schema-bound Codex CLI wrapper with replay cache
  fixer.py         propose in a git worktree, accept only after a proving re-run
  demo/            seeded buggy app, local process/capture sandbox, staging
  fixes/           recorded replay patch used when live Codex is unavailable
```

The demo app's own tests intentionally pass before the fix. They cover ordinary product flows, not erasure completeness — exactly the gap ErasureProof exists to expose.

---

## License

Apache-2.0. See [`LICENSE`](LICENSE).
