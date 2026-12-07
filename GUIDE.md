# LeastCut operator guide

## Install & run in 30 seconds

With Python 3.11–3.13, run this from the LeastCut checkout. Once installed, run `leastcut scan .` from the repository you want to inspect.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[web]'
```

If you have a built wheel, install it with `python -m pip install '/path/to/leastcut-0.1.0-py3-none-any.whl[web]'`.

For Docker, build from the LeastCut checkout and run the container from the target repository.

```bash
docker build -t leastcut .
# Switch to the repository you want to inspect before running these commands.
docker run --rm -v "$PWD:/work" leastcut scan /work
docker run --rm -p 8000:8000 -v "$PWD:/work" leastcut serve /work --host 0.0.0.0
```

Open <http://127.0.0.1:8000/> for the explorer. It has no authentication. For access limited to the Docker host, publish the port with `-p 127.0.0.1:8000:8000`.

## Workflow 1 — Read-only repo triage

Run `leastcut scan .` for one repository. It discovers Terraform, `plan.json` or `tfplan.json`, and gh-aw workflows. Use `--tf-dir`, `--plan-json`, or `--ghaw-dir` to select inputs explicitly. `--iam-json` accepts an IAM authorization-details export. `--fail-on-findings` makes scan findings return exit status 1.

| Scan table | What to review |
| --- | --- |
| **Scan Summary** | Counts of principals, rules, workflows, and modeled attack paths. |
| **Active IAM Escalations** | The principal, kind, escalation rule, and category for each matching set of IAM permissions. |
| **OIDC Trust Risks** | The trusting role, whether the audience is validated, and reasons such as broad GitHub subject conditions. Check the intended repository and ref against the trust policy. |
| **Unpinned Actions (.lock.yml)** | Compiled workflow jobs whose action references lack a commit SHA. Review the workflow source and regenerate the lock after pinning. |
| **Missing AI 'owner' Tags (FinOps)** | Principals with an Allow for `bedrock:`, `agentcore:`, or `*` whose `owner` tag is missing or lacks email format. |

```bash
leastcut audit --ghaw-dir .github/workflows --usage /path/to/workflow-usage.jsonl
leastcut bulk-scan ../repos --json-out /tmp/leastcut-bulk.json
```

`audit` lists toolsets, Bash access, network allowlists, and `id-token` permissions. It flags declared tools or domains absent from the corresponding observations when those observations are available. It also reports unpinned actions and any missing AI owner tags in the supplied IAM inputs. `bulk-scan` gives one row per project with finding counts and parse errors. Use the JSON output to sort projects, then scan each flagged project individually.

To save a scan for later inspection, pass `--db` with a fresh file path. From the LeastCut checkout, these commands rebuild the bundled pre-cut graph and read its workflow IDs.

```bash
rebuilt="$(mktemp -d)/leastcut.rl"
leastcut scan data/real_scan --db "$rebuilt"
leastcut query "$rebuilt" 'MATCH (w:Workflow) RETURN w.id AS workflow'
```

## Workflow 2 — Safe production cuts with telemetry

1. **Collect representative usage.** Save CloudTrail events as JSON, JSONL, or a gzipped export. Include successful calls from each in-scope role across routine runs, deployments, and scheduled jobs. Event history covers regional management events. Include trail exports if the workloads also need data events. For gh-aw, gather tools and contacted domains from successful workflow runs. [CloudTrail event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)

   ```bash
   gh aw audit 1234567890 --parse --json > gh-aw-audit.json
   ```

   Replace the run ID with a representative Actions run. Use the audit and its downloaded logs to record observed tools and domains in the usage JSONL, keyed by workflow ID. For a mixed cut, include both IAM and workflow observations in the same input file. [gh-aw audit reference](https://github.github.com/gh-aw/reference/audit/) · [LeastCut usage example](data/real_scan/usage/telemetry.jsonl)

2. **Choose the Terraform input.** For static HCL, pass the role's 12-digit AWS account with `--account-id` to `scan`, `cut`, or `verify`. When the account is unknown, LeastCut can match an assumed-role session to a unique role name. Verification rejects ambiguous cross-account matches. For evaluated modules, `for_each`, `count`, or computed values, export a saved plan with `terraform show -json tfplan > plan.json` and pass `--plan-json plan.json`. ARNs resolved in the plan retain their account IDs. Add `--tf-dir` with the matching source directory when you want Terraform patches from that analysis.

3. **Generate and review a strict proposal.** From the target repository, set `usage` to your collected input and replace the example account ID. `--strict` prevents adding permissions absent from the source state. `--out-dir` writes the proposed sources to a fresh or empty directory.

   ```bash
   usage=/path/to/telemetry.jsonl
   account_id=123456789012
   out=$(mktemp -d)

   leastcut cut --strict . --tf-dir . --account-id "$account_id" --usage "$usage" \
     --out-dir "$out/patched" --pr-md "$out/review.md"
   ```

   Read `review.md` and inspect the diffs before applying them. Check the remaining modeled paths, preserved usage, and each proposed IAM or workflow change. For a missing or malformed FinOps owner tag, the cut uses an email from telemetry for that principal or proposes `owner@example.com`. Verification checks the email format. Confirm the responsible team and replace any placeholder before applying the patch. If verification fails, review the diagnostics and resolve missing coverage or usage mismatches before using any emitted files.

4. **Verify the reviewed result.** Run this after any edits to the staged output, with the same account and observations.

   ```bash
   leastcut verify "$out/patched" --account-id "$account_id" --usage "$usage"
   ```

   With plan-based analysis, regenerate the plan from the reviewed Terraform and run `leastcut verify --plan-json patched-plan.json --usage /path/to/iam-usage.jsonl`. Verify workflow changes against the emitted sources with their workflow observations. Verification covers the supplied observations and the modeled paths.

## Workflow 3 — Visual Graph Explorer

```bash
leastcut serve . --usage /path/to/telemetry.jsonl
```

1. Open <http://127.0.0.1:8000/>. In **Before cut**, use the layer pills to focus on the workflow, OIDC, and IAM parts of the graph. Switch to **After cut** to see how the modeled paths change.
2. Use **Overview** for the graph totals. Select a node and open **Inspector** to see its details and connections.
3. Open **Patches & PR** to inspect proposed diffs and PR Markdown. The explorer computes a non-strict preview, so use the report from `cut --strict` for production review.

Stop the explorer with Ctrl-C.

## Workflow 4 — CI drop-in

Copy [the example workflow](examples/leastcut-pr.yml) to `.github/workflows/leastcut-pr.yml` in your repository. It installs LeastCut from a pinned upstream revision. The runner needs access to that source. If you distribute LeastCut internally, point the install step at your approved wheel.

The workflow runs on PRs that touch Terraform or `.github/workflows/*.md`. The scan fails the check on findings, and the strict cut still generates a report when possible. Read `review.md` in the Actions job summary. Same-repository PRs also get a review comment. Fork and Dependabot PRs use the summary because their default token is read-only. The workflow proposes changes for review and makes no commits. Supply representative telemetry locally before deciding whether to apply them. [GitHub workflow permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions)
