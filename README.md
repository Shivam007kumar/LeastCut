# LeastCut

LeastCut checks GitHub agentic workflows (`gh-aw`) and AWS IAM on pull requests, flags modeled privilege-escalation paths, and proposes a source patch it verifies against supplied usage.

**3 modeled paths → 0** in the bundled demo. The strict patch preserves the recorded IAM calls, workflow tools, and network domains. [Watch the 1:37 demo](https://youtu.be/LhjDcLJvJYE) · [Try the interactive site](https://leastcut.tech) · [Judges’ walkthrough](#for-judges-in-60-seconds)

## Setup and run

From the root of this checkout, with Python 3.11–3.13, run:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[web]'
.venv/bin/leastcut scan data/real_scan
```

The scan reports **3 attack paths**. For the same result with Docker:

```bash
docker build -t leastcut-demo . && docker run --rm -v "$PWD:/work:ro" leastcut-demo scan /work/data/real_scan
```

<a href="https://leastcut.tech/#explorer"><img src="assets/workflow-cut.gif" width="520" alt="The local explorer switches from three active escalation paths to zero. The issue-triage workflow keeps its issues toolset and access to api.github.com."></a>

Local explorer preview. [Before cut, full size](assets/web-ui-workflow-before-cut.png) · [After cut, full size](assets/web-ui-workflow-after-cut.png) · [Public demo screenshot](assets/producthomepage.png)

## Use case

Why does an issue-triage workflow show up in an AWS privilege review? The workflow can request a GitHub OIDC token, the deploy role trusts a broad GitHub subject, and the role’s policy permits an escalation. A reviewer can follow those relationships to the policy that needs an edit and check that the workflow still has the access it used.

## For judges in 60 seconds

After setup, both steps run offline from the repo root and need no AWS or GitHub credentials.

**1. Ask the saved graph which escalation rule the workflow can reach.** This Cypher 25 query follows allowed trust and escalation edges. The middle node names the IAM role that connects the workflow to the finding.

```bash
.venv/bin/leastcut query data/leastcut.rl '
MATCH p = ANY SHORTEST (w:Workflow)
  -[r:OIDC_TRUSTS|ASSUMES|CAN_ESCALATE WHERE coalesce(r.allowed, true) = true]->+(rule:Rule)
RETURN [n IN nodes(p) | n.id] AS path'
```

```json
[
  {
    "path": [
      "ci-triage",
      "github-deploy",
      "iam-001"
    ]
  }
]
```

**2. Cut the paths and verify the files a reviewer would receive.** The strict cut can add targeted IAM denies, trim unused workflow access, and add owner tags. It reparses the emitted files before reporting success.

```bash
usage=data/real_scan/usage/telemetry.jsonl
out=$(mktemp -d)
.venv/bin/leastcut cut --strict data/real_scan --usage "$usage" --out-dir "$out/patched" --pr-md "$out/review.md"
.venv/bin/leastcut verify "$out/patched" --usage "$usage"
```

Expected final line from `verify`:

```text
Verified: 0 escalations, usages preserved, owner tags present.
```

Open `$out/review.md` for the patch diff. The local explorer shown above computes its own non-strict preview. The CLI report contains the strict proposal.

## How it uses Relate

**Mode.** Single file.

**Why this mode.** RelateDB runs without a server, so a closed `.rl` file can travel in Git or as a CI artifact. `GraphActor` owns the connection on one worker thread to respect `relate.threadsafety == 1`, and RelateDB locks the file while a writer has it open.

- [x] **Stored graph.** `Workflow`, `Principal`, `Policy`, and `Rule` nodes connect through `OIDC_TRUSTS`, `ASSUMES`, `HAS_POLICY`, and `CAN_ESCALATE`. The CLI also uses in-memory Relate for the default scan.
- [x] **Native Cypher 25 traversal.** `ANY SHORTEST` filters edges inside the relationship pattern so a blocked shortcut cannot hide a longer allowed route.
- [x] **Read-only open.** Judges can query or verify the shipped store directly. NetworkX serves as an independent in-memory test oracle. Relate lets reviewers reopen the same evidence and ask new Cypher questions after the scanner exits.

The rollback cut is a patch to source files. Explicit database rollback, `ALL SHORTEST`, MCP, and browser WASM are outside this integration. [Graph implementation](src/leastcut/graph/)

## Where the data lives

[`data/leastcut.rl`](data/leastcut.rl) is the **pre-cut** demo store. It contains one workflow, three IAM principals, three policies, and 58 rules. The demo’s workflow reaches the deploy role directly through OIDC. The schema also supports role-to-role hops. Telemetry ships separately, and the cut writes patched files and a review report to the output paths you choose. [Demo sources and telemetry](data/real_scan/) · [Rebuild the store](GUIDE.md)

## What is real

Of the results below, only the authored demo demonstrates a path from a GitHub workflow through OIDC to an AWS escalation rule.

| Input | What was measured |
| --- | --- |
| Authored cross-layer demo | 3 modeled paths before the strict cut, 0 after. The verifier checks supplied fixture telemetry. |
| `iam-vulnerable` playground with synthetic usage | 310 paths → 0. All 22 baseline-allowed calls preserved. Relate and NetworkX each counted 310 principal/rule pairs. |
| Public `github/gh-aw` source | 375 workflow/lock pairs and 2,781 compiled jobs parsed. |
| Public CloudGoat Terraform scenarios | 92 principals and 81 pre-cut paths from static source analysis. |
| Synthetic scale test with public AWS managed policies | 5,000 generated roles using 628 policy documents. The run found 2,297 principal/rule pairs and finished verification with 0 remaining paths in 140.830 s end to end. It supplied no usage observations. |

The repository records **227 passing tests**, including Relate CLI regressions. [Test suite](tests/) · [Offline fixture measurements](benchmarks/RESULTS.md) · [Pinned public revisions and stress results](benchmarks/PUBLIC_RESULTS.md)

## Pull request checks

The example GitHub Actions workflow scans the **whole checkout** on PRs that touch Terraform or gh-aw Markdown. Existing findings can fail the check. It also requests a strict-cut report and publishes it to the job summary when available. Eligible same-repository PRs receive a review comment. The example supplies no telemetry. [PR workflow](examples/leastcut-pr.yml) · [Operator guide](GUIDE.md)

| Command | Exit 0 | Exit 1 | Exit 2 examples |
| --- | --- | --- | --- |
| `scan --fail-on-findings` | Scan clean | Findings present | Missing inputs or rules |
| `cut --strict` / `verify` | Verification passes | Verification fails | Invalid input or unmatched usage |

## Limitations

| Boundary | What to account for in review |
| --- | --- |
| OIDC reachability | The path is a candidate. Check the actual repository and ref against the role’s subject conditions. |
| IAM coverage | The model omits Organizations SCPs, S3 and KMS resource policies, and live ABAC. Time conditions use the fixed instant `2026-12-03T00:00:00Z`. |
| Input coverage | Static HCL can miss expanded resources. Supply a saved plan for resolved values and representative telemetry for usage checks. |
| Patch selection | The strict solver uses a deterministic heuristic. It guarantees neither minimum cost nor preservation of unobserved workloads. |

For account-wide IAM reachability, policy risk prioritization, or broader posture checks, see [PMapper](https://github.com/nccgroup/PMapper), [Cloudsplaining](https://github.com/salesforce/cloudsplaining), and [Prowler](https://github.com/prowler-cloud/prowler), respectively. The [operator guide](GUIDE.md) covers production telemetry, FinOps ownership, plan JSON, multi-repo scans, the explorer, and Docker.

## Credits and licenses

OpenAI Codex assisted with drafting this README and checking its examples. Vendored data retains its upstream licenses: [pathfinding.cloud rules (Apache-2.0)](data/rules/pathfinding/LICENSE), [Bishop Fox iam-vulnerable fixtures (MIT)](data/datasets/iam-vulnerable/LICENSE), and [GitHub gh-aw samples (MIT)](data/datasets/ghaw-samples/LICENSE).
