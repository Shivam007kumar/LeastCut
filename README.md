# LeastCut

**Least-privilege IAM and workflow analysis with action-based cut verification.**

LeastCut scans your AWS IAM estate and your GitHub **agentic workflows** (`gh-aw`), finds every
privilege-escalation path — including cross-plane chains a workflow follows from an OIDC token to
an over-permissioned role — and computes a **deterministic weighted hitting-set-style rollback
cut** that proposes actions to sever attack paths. The verifier checks the action-derived result
against supplied usage observations. This is a deterministic heuristic, not a proof of global
minimum cost. The verifier re-derives the post-cut state from the cut actions alone (anti-tamper),
and verified results can be emitted as Terraform / markdown patches, a PR review,
and an interactive web explorer.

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
        │  writer thread       │   │  rollback_cut (weighted cut)   │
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

**Key safety property.** `leastcut cut` runs in strict mode by default. It cuts escalation paths
using Deny-only changes, never creates new `Allow` permissions, and records observed calls that
were already denied in the source configuration. `verify_cut` re-derives the post-cut state from
the cut *actions* before anything is written; if a strict cut cannot both remove an escalation
and preserve originally allowed usage, the CLI refuses to write patched files. `--no-strict` opts
into legacy grant-synthesis behavior for controlled migration cases. The Python solver function
keeps `strict=False` as its compatibility default; production CLI use should keep strict mode on.

## Installation

```bash
python3 -m venv .venv                     # Python 3.11 – 3.13
.venv/bin/pip install -e ".[dev,web]"     # relate-db, python-hcl2, pydantic,
                                          # fastapi, uvicorn, pytest, ruff, …
```

The core analysis and web explorer run offline and make no network calls. Public repository
benchmarks are an explicit opt-in workflow that shallow-clones sources into `/tmp`.

## CLI quickstart

```bash
# 1. Scan the multi-plane demo (IAM + Bedrock FinOps + GitHub OIDC + gh-aw)
.venv/bin/leastcut scan \
  --tf-dir data/real_scan/infra \
  --ghaw-dir data/real_scan/workflows \
  --rules-dir data/rules/pathfinding

# 2. Strict cut: deny-only rollback, verify, write patches + reports
.venv/bin/leastcut cut \
  --tf-dir data/real_scan/infra \
  --ghaw-dir data/real_scan/workflows \
  --usage data/real_scan/usage/telemetry.jsonl \
  --out-dir /tmp/leastcut-out \
  --pr-md /tmp/leastcut-out/pr.md \
  --html  /tmp/leastcut-out/report.html

# Opt into legacy grant synthesis only when deliberately reviewing that behavior:
# .venv/bin/leastcut cut ... --no-strict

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

# 6. Analyze resolved module/for_each/count values from `terraform show -json`
terraform show -json tfplan > /tmp/tfplan.json
.venv/bin/leastcut scan --plan-json /tmp/tfplan.json
.venv/bin/leastcut cut --plan-json /tmp/tfplan.json --tf-dir infra --out-dir /tmp/leastcut-out
.venv/bin/leastcut verify --plan-json /tmp/tfplan.json

# 7. Scan a directory containing multiple repositories/projects
.venv/bin/leastcut bulk-scan ./repos \
  --rules-dir data/rules/pathfinding \
  --json-out /tmp/leastcut-bulk.json \
  --fail-on-findings
```

`--plan-json` consumes the resolved `planned_values` produced by Terraform and is preferred when
HCL uses modules, `for_each`, `count`, or nontrivial local merges. When cutting from a plan, also
pass `--tf-dir` to provide the original `.tf` source files needed to write patches; a plan JSON
alone is a read-only analysis input.

The explorer has no authentication and binds to `127.0.0.1` by default. Keep it
on loopback; setting `--host` to a network interface exposes the scan data to
anyone who can reach that address.

Run a strict cut on the playground's tool testing fixtures with a permitted EC2 observation:

```bash
.venv/bin/leastcut cut \
  --tf-dir data/datasets/iam-vulnerable/tool-testing \
  --usage <(echo '{"principal_id":"fn1-privesc3-partial-user","action":"ec2:DescribeInstances","resource":"*"}')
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

To verify usage on a persisted `.rl` graph, pass `--usage` to `leastcut verify` as with a directory.
Graphs created before policy and workflow details were stored need to be rebuilt from source
before they can verify observed usage.

## Verified benchmark

The offline fixture benchmark is in [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md). Its IAM run
uses two synthetic calls per principal, S3 `GetObject` and EC2 `DescribeInstances`. It passes
only the calls allowed by the pre-cut fixture policies to the strict cut. The optional public
stress pass runs strict cuts with zero usage observations. The public repository and 5,000-principal
measurements are in
[`benchmarks/PUBLIC_RESULTS.md`](benchmarks/PUBLIC_RESULTS.md); source clones remain outside git
under `/tmp/leastcut_real_bench`. Results distinguish parser output from a live AWS account scan
and name the static HCL constructs that need `--plan-json`.

From `benchmarks/RESULTS.md` (deterministic run, evaluation instant 2026-12-03T00:00:00Z):

| Metric | Value |
|---|---|
| Terraform files parsed | 45 |
| Escalation rules loaded | 58 |
| IAM principals parsed | 89 |
| Principals with ≥1 pre-cut escalation | 62 |
| Attack paths (incl. multi-hop) | 310 |
| Pre-cut allowed calls supplied to strict cut | 22 |
| Broken usages after strict cut | **0** |
| Post-cut attack paths | **0** |
| Cut actions | 256 |
| Strict cut verified | **yes** |
| Escalation scan / cut / verify time | 0.022 s / 0.030 s / 0.055 s |
| RelateDB vs NetworkX pair parity | 310 / 310 |
| gh-aw workflows / jobs parsed | 15 / 123 |
| Unpinned action references found | 122 |

Re-run it yourself: `.venv/bin/python benchmarks/run_benchmarks.py`.

Re-run the optional public proof pass after cloning the repositories listed in
`benchmarks/PUBLIC_RESULTS.md`: `.venv/bin/python benchmarks/run_public_stress.py`.

## Scope & Known Boundaries

LeastCut focuses on source-level AWS identity-policy escalation paths, GitHub `gh-aw` workflow
trust, observed-use preservation, and verified cut suggestions. It is complementary to broader
account and policy auditors:

- [PMapper](https://github.com/nccgroup/PMapper) builds an AWS account IAM graph and analyzes
  reachable privilege escalation and alternate paths. LeastCut emphasizes a source/plan input and
  a verified, usage-aware rollback proposal.
- [Cloudsplaining](https://github.com/salesforce/cloudsplaining) reports risk-prioritized IAM
  policy findings such as over-permissive access. LeastCut emphasizes escalation chains across IAM
  and agent workflows plus the verified cut workflow.
- [Prowler](https://github.com/prowler-cloud/prowler) runs broad cloud security posture and
  compliance checks and also offers attack-path integrations. LeastCut is narrower and focuses on
  IAM escalation analysis, `gh-aw`, and cut verification.

LeastCut currently does not model organization Service Control Policies (SCPs), S3 or KMS resource
policies, or live attribute-based access-control (ABAC) evaluation across deployed resources. These
are explicit v2 scope items. Static Terraform HCL parsing cannot expand arbitrary modules,
`for_each`, `count`, or all local-expression merges; use `terraform show -json` and `--plan-json`
for Terraform-resolved values. A plan is still only a plan snapshot, not proof of the live AWS
account state.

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
  parsers/        rules · terraform_hcl · terraform_plan_json · iam_json · ghaw_md · ghaw_lock · usage
  graph/          actor (single-writer thread) · schema · loader · queries (Cypher 25)
  solver/         pathfinder · diff · rollback_cut · verify_cut · patchgen
  report/         pr_markdown · html_report (jinja2 autoescape)
  web/            FastAPI server (create_app)
  cli.py          leastcut scan|cut|verify|audit|bulk-scan|serve
web/              index.html · app.js · styles.css (offline vanilla explorer)
data/             rules/ · datasets/ (iam-vulnerable, ghaw-samples) · real_scan/
benchmarks/       run_benchmarks.py · run_public_stress.py · RESULTS.md · PUBLIC_RESULTS.md
tests/            oracle + 8 frozen suites + web/E2E suite
```

## License & data

Vendored datasets retain their upstream licenses (`data/rules/pathfinding/LICENSE`,
`data/datasets/iam-vulnerable/LICENSE`, `data/datasets/ghaw-samples/LICENSE`).
