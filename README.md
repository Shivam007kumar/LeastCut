# LeastCut

**Least-privilege, formally verified. Across cloud IAM, agentic workflows, and AI spend.**

LeastCut scans your AWS IAM estate and your GitHub **agentic workflows** (`gh-aw`), finds every
privilege-escalation path — including cross-plane chains a workflow follows from an OIDC token to
an over-permissioned role — and computes a **minimum-cost rollback cut** that severs every attack
path while provably preserving 100 % of observed production usage. A formal verifier re-derives the
post-cut state from the cut actions alone (anti-tamper), and every result ships as Terraform /
markdown patches, a PR review, and an interactive web explorer.

## Architecture

```
                       ┌──────────────────────────────────────────────┐
   Terraform (.tf) ───► │ Parsers                                     │
   IAM JSON        ───► │  rules.py      pathfinding.cloud YAML (58)  │
   gh-aw .md/.lock ───► │  terraform_hcl.py  iam_json.py  ghaw_*.py   │
   CloudTrail/audit ──► │  usage.py       (ObservedUsage)            │
                       └──────────────┬───────────────────────────────┘
                                      ▼
                       ┌──────────────────────────────────────────────┐
                       │ Evaluator (pure Python, no policyuniverse)    │
                       │  iam_eval    Allow/Deny precedence,           │
                       │              boundaries, NotAction, dates,    │
                       │              PassedToService, AWS-managed ARN │
                       │  oidc_trust  GitHub OIDC risk findings        │
                       │  states      two-sided sts:AssumeRole         │
                       └──────────────┬───────────────────────────────┘
                                      ▼
        ┌───────────────────────┐   ┌─────────────────────────────────┐
        │ Graph (RelateDB)     │   │ Solver                          │
        │  Cypher 25, single   │◄─►│  pathfinder (attack paths)      │
        │  writer thread       │   │  rollback_cut (min-cost cut)   │
        │  NetworkX oracle     │   │  verify_cut  (formal verifier) │
        │  parity, 310/310      │   │  patchgen    (.tf/.md patches) │
        └───────────────────────┘   └───────────────┬─────────────────┘
                                                    ▼
                       ┌──────────────────────────────────────────────┐
                       │ Reports + CLI + Web                          │
                       │  PR Markdown · HTML report · Rich tables     │
                       │  leastcut scan|cut|verify|audit|serve        │
                       │  Offline SVG explorer (zero CDN)              │
                       └──────────────────────────────────────────────┘
```

**Key safety property.** `compute_rollback_cut` never ships a change that breaks production: the cut
replaces escalation-enabling policies with grants scoped *exactly* to observed usage, and
`verify_cut` re-derives the post-cut state from the cut *actions* (not from any pre-baked
artifacts) before anything is written. Unverified cuts are refused at the CLI safety gate.

## Installation

```bash
python3 -m venv .venv                     # Python 3.11 – 3.13
.venv/bin/pip install -e ".[dev,web]"     # relate-db, python-hcl2, pydantic,
                                          # fastapi, uvicorn, pytest, ruff, …
```

Offline by design: no CDN, no network calls. All datasets are vendored under `data/`.

## CLI quickstart

```bash
# 1. Scan the multi-plane demo (IAM + Bedrock FinOps + GitHub OIDC + gh-aw)
.venv/bin/leastcut scan \
  --tf-dir data/real_scan/infra \
  --ghaw-dir data/real_scan/workflows \
  --rules-dir data/rules/pathfinding

# 2. Cut: rollback to observed usage, verify, write patches + reports
.venv/bin/leastcut cut \
  --tf-dir data/real_scan/infra \
  --ghaw-dir data/real_scan/workflows \
  --usage data/real_scan/usage/telemetry.jsonl \
  --out-dir /tmp/leastcut-out \
  --pr-md /tmp/leastcut-out/pr.md \
  --html  /tmp/leastcut-out/report.html

# 3. Verify the patched output (0 escalations, usage preserved, owner tags)
.venv/bin/leastcut verify /tmp/leastcut-out \
  --rules-dir data/rules/pathfinding \
  --usage data/real_scan/usage/telemetry.jsonl

# 4. Audit gh-aw workflows for token bloat / unpinned actions
.venv/bin/leastcut audit --ghaw-dir data/datasets/ghaw-samples

# 5. Interactive explorer (before/after cut, layer filters, patch diffs)
.venv/bin/leastcut serve \
  --tf-dir data/real_scan/infra \
  --ghaw-dir data/real_scan/workflows \
  --usage data/real_scan/usage/telemetry.jsonl \
  --db data/leastcut.rl --port 8000
```

The explorer has no authentication and binds to `127.0.0.1` by default. Keep it
on loopback; setting `--host` to a network interface exposes the scan data to
anyone who can reach that address.

The same commands work on the full `iam-vulnerable` playground:

```bash
.venv/bin/leastcut cut \
  --tf-dir data/datasets/iam-vulnerable/tool-testing \
  --usage <(echo '{"principal_id":"fn2-exploitableResourceConstraint-user","action":"s3:GetObject","resource":"*"}')
```

## What the verifier checks

For every candidate cut:

1. **Zero remaining escalation paths** — re-evaluated from the applied *actions* across all 58
   `pathfinding.cloud` rules (Deny precedence, permission boundaries, `NotAction`, time-based
   conditions, `iam:PassedToService`, AWS-managed ARN immutability).
2. **100 % observed-usage preservation** — every CloudTrail action, every `gh aw audit` tool, every
   egress domain stays allowed.
3. **FinOps governance** — every Bedrock/AgentCore principal carries a valid `owner` email tag
   (attribution taken from the CUR 2.0 telemetry when present).

Tampered or emptied cut actions fail verification and the CLI refuses to write files.

## Verified benchmark (measured, not estimated)

From `benchmarks/RESULTS.md` (deterministic run, evaluation instant 2026-12-03T00:00:00Z):

| Metric | Value |
|---|---|
| Terraform files parsed | 47 |
| Escalation rules loaded | 58 |
| IAM principals parsed | 89 |
| Principals with ≥1 pre-cut escalation | 62 |
| Attack paths (incl. multi-hop) | 310 |
| Post-cut attack paths | **0** |
| Cut actions | 94 |
| Cut verified | **yes** |
| Escalation scan / cut / verify time | 0.028 s / 0.054 s / 0.025 s |
| RelateDB vs NetworkX pair parity | 310 / 310 |
| gh-aw workflows / jobs parsed | 15 / 123 |
| Unpinned action references found | 122 |

Re-run it yourself: `.venv/bin/python benchmarks/run_benchmarks.py`.

## Tests

```bash
.venv/bin/pytest -q          # 100 % of the suite (evaluator, graph parity,
                             # persistence, solver, mutation properties,
                             # CLI, reports, web + end-to-end)
.venv/bin/ruff check src/ tests/ benchmarks/ web/
```

The suite includes a differential oracle (independent NetworkX implementation) that the RelateDB
graph and the IAM evaluator must agree with, Hypothesis property tests (oracle equivalence, Deny
monotonicity, boundary monotonicity, cut soundness, adversarial mutant cuts), and an end-to-end
multi-plane scenario in `data/real_scan/`.

## Repository layout

```
src/leastcut/
  models.py       Pydantic v2 domain models
  evaluator/      iam_eval · oidc_trust · states
  parsers/        rules · terraform_hcl · iam_json · ghaw_md · ghaw_lock · usage
  graph/          actor (single-writer thread) · schema · loader · queries (Cypher 25)
  solver/         pathfinder · diff · rollback_cut · verify_cut · patchgen
  report/         pr_markdown · html_report (jinja2 autoescape)
  web/            FastAPI server (create_app)
  cli.py          leastcut scan|cut|verify|audit|serve  (entry: leastcut.cli:app)
web/              index.html · app.js · styles.css (offline vanilla explorer)
data/             rules/ · datasets/ (iam-vulnerable, ghaw-samples) · real_scan/
benchmarks/       run_benchmarks.py · RESULTS.md
tests/            oracle + 8 frozen suites + web/E2E suite
```

## License & data

Vendored datasets retain their upstream licenses (`data/rules/pathfinding/LICENSE`,
`data/datasets/iam-vulnerable/LICENSE`, `data/datasets/ghaw-samples/LICENSE`).
