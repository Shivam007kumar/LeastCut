# LeastCut

LeastCut traces potential privilege escalation from a GitHub agentic workflow (`gh-aw`) through OIDC trust into AWS IAM. It proposes a source patch and checks that the patch closes the modeled paths while preserving the IAM calls, workflow tools, and network domains in your usage log.

## Install and quickstart

See the [operator guide](GUIDE.md) for repo triage, telemetry-backed cuts, the explorer, and PR checks. After building the `leastcut` image, scan your current repo with `docker run --rm -v "$PWD:/work" leastcut scan /work`.

From the repository root, use Python 3.11–3.13. The `web` extra installs the explorer and `dev` installs the test tools. [Package metadata](pyproject.toml)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev,web]'
```

Run the bundled demo in the same shell. The workflow can request an OIDC token, the deploy role trusts a broad GitHub subject, and a separate Bedrock role lacks an owner tag. The demo runs offline. [Demo sources and telemetry](data/real_scan/)

```bash
usage=data/real_scan/usage/telemetry.jsonl
out=$(mktemp -d)

leastcut scan data/real_scan
leastcut cut --strict data/real_scan --usage "$usage" \
  --out-dir "$out/patched" --pr-md "$out/review.md"
leastcut verify "$out/patched" --usage "$usage"
```

Expect **3 modeled paths → 0** and **0 broken usages**. The cut writes to a fresh directory and reparses the emitted files before reporting success.

```bash
# Compare declared workflow access with observed tools and domains.
leastcut audit --ghaw-dir data/real_scan/workflows --usage "$usage"

# Scan both bundled datasets and save per-project findings.
leastcut bulk-scan data/datasets --json-out "$out/bulk.json"

# Inspect the before/after graph and patch diffs. Stop with Ctrl-C.
leastcut serve data/real_scan --usage "$usage"
```

The explorer binds to loopback without authentication. It computes its own non-strict preview, which can propose new grants. Review `$out/review.md` for the strict cut. [Open the explorer](http://127.0.0.1:8000/) · [Explorer implementation](src/leastcut/web/server.py)

## How the planes connect

| Layer | What LeastCut evaluates |
| --- | --- |
| gh-aw | Markdown declares token permissions, toolsets, shell access, and egress. Paired `.lock.yml` files expose compiled job permissions and action references. |
| OIDC → AWS IAM | LeastCut checks audience and subject constraints on GitHub-trusting roles. It traces potential paths from token-capable workflows through those roles, checks both sides of each `sts:AssumeRole` hop, and tests identity policies against 58 escalation rules. |
| FinOps | An Allow for a `bedrock:` or `agentcore:` action, or for `*`, triggers an email-format check on the principal’s `owner` tag. The cut uses an email from telemetry or proposes the placeholder `owner@example.com` for review. |
| RelateDB | A file-backed scan (`--db`) stores workflows, principals, policies, rules, and their trust, assumption, and escalation edges in a local `.rl` graph. The default scan uses the in-memory Python pathfinder. |

`leastcut cut` defaults to strict mode. It adds targeted IAM denies and can trim workflow access absent from the usage log. The verifier replays the proposed actions and rechecks paths, supplied observations, and owner tags. A supplied call already denied at baseline fails verification. The solver uses a deterministic weighted heuristic with no minimum-cost guarantee. [CLI](src/leastcut/cli.py) · [Cut solver](src/leastcut/solver/rollback_cut.py) · [Verifier](src/leastcut/solver/verify_cut.py)

## Verified benchmarks

The offline IAM fixture exercises 89 principals across 45 Terraform files. It probes two synthetic calls per principal and supplies only the 22 allowed by the original policies. [Fixture results](benchmarks/RESULTS.md)

| Offline IAM fixture | Result |
| --- | ---: |
| Modeled paths before → after strict cut | **310 → 0** |
| Cut actions | 256 |
| Supplied calls preserved | 22 of 22 |
| Principal/rule pair counts, RelateDB / NetworkX | 310 / 310 |

The public runs used pinned source revisions. The stress run used generated roles and supplied zero usage observations. [Revisions, measurements, and reproduction details](benchmarks/PUBLIC_RESULTS.md)

| Corpus | Input | Recorded result |
| --- | --- | --- |
| GitHub `gh-aw` | **375 workflows** with matching locks | 2,781 compiled jobs, 760 jobs with `id-token: write`, 0 parse errors |
| CloudGoat | **92 principals** parsed from Terraform | 81 pre-cut paths, 4 missing owner tags, 0 parse errors |
| Managed-policy stress | **5,000 generated roles**, 628 public AWS managed-policy documents | 2,297 principal/rule pairs, 2,170 strict cut actions, 0 remaining paths in 140.830 s wall time |

**225 tests pass** with `python -m pytest -q`. To refresh the offline results and local timings, run `python benchmarks/run_benchmarks.py`. [Tests](tests/) · [Benchmark runner](benchmarks/run_benchmarks.py)

## Scope and related tools

PMapper maps reachability among identities in an AWS account. Cloudsplaining prioritizes risks in IAM policies. Prowler audits cloud posture and compliance. LeastCut focuses on the patch a reviewer can make to IAM and workflow source. [PMapper](https://github.com/nccgroup/PMapper) · [Cloudsplaining](https://github.com/salesforce/cloudsplaining) · [Prowler](https://github.com/prowler-cloud/prowler)

- **AWS coverage.** Inputs are Terraform, saved plan JSON, and IAM authorization-details JSON. Organization SCPs, S3 and KMS resource policies, and live ABAC are outside the model. The CLI evaluates time conditions at the fixed instant `2026-12-03T00:00:00Z`.
- **Terraform resolution.** Use `--plan-json` for resolved modules, `for_each`, `count`, and computed locals. Supply matching `.tf` sources via `--tf-dir` to emit patches from a plan. For static HCL, `scan`, `cut`, and `verify` accept `--account-id`. Without it, a unique role name can match assumed-role usage. Verification rejects ambiguous cross-account matches.
- **Trust and usage.** OIDC paths are candidates. Confirm the workflow’s actual repository and ref against the role’s subject conditions. Preservation covers only the observations supplied to verification.

Vendored rules and fixtures retain their upstream licenses. [pathfinding.cloud](data/rules/pathfinding/LICENSE) · [iam-vulnerable](data/datasets/iam-vulnerable/LICENSE) · [gh-aw samples](data/datasets/ghaw-samples/LICENSE)
