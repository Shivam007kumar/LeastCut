# Public Repository and Stress Results

_Benchmark rerun started on 2026-12-04 and completed on 2026-12-05. Public repositories were shallow-cloned under `/tmp/leastcut_real_bench`; none of that source data is committed. Commit IDs are recorded below. The results describe parser output, not a live AWS account scan._

## Revisions used

| Repository | Commit |
|---|---|
| [gh-aw](https://github.com/github/gh-aw) | `bb2db11cec01` |
| [cloudgoat](https://github.com/RhinoSecurityLabs/cloudgoat) | `8b0895b6e849` |
| [cloudposse/terraform-aws-iam-assumed-roles](https://github.com/cloudposse/terraform-aws-iam-assumed-roles) | `00f86adfed83` |
| [aws_managed_policies](https://github.com/SummitRoute/aws_managed_policies) | `c50715d260b1` |

## A. GitHub gh-aw production workflow corpus

The workflow audit parsed all direct `.github/workflows/*.md` specifications and their matching `.lock.yml` files. Toolset bloat is explicitly defined here as more than three declared toolsets. Parse errors are reported separately from clean parses.

| Metric | Measured value |
|---|---|
| Markdown workflows | 375 |
| Lock files / matching pairs | 375 / 375 |
| Compiled jobs parsed | 2781 |
| Unpinned action references | 2705 |
| Workflows with >3 toolsets | 12 |
| Workflows with `bash: ["*"]` | 137 |
| Workflows with `network: defaults` | 172 |
| Jobs with `id-token: write` | 760 |
| Workflows with `id-token: write` | 375 |
| Parser errors | 0 |
| Bulk-scan wall time (s) | 70.979 |
| Audit command exit code | 0 |
| Audit command wall time (s) | 65.507 |

### Unpinned action examples

- `ab-testing-advisor.md:activation:./actions/setup`
- `ab-testing-advisor.md:agent:./actions/setup`
- `ab-testing-advisor.md:conclusion:./actions/setup`
- `ab-testing-advisor.md:detection:./actions/setup`
- `ab-testing-advisor.md:evals:./actions/setup`
- `ab-testing-advisor.md:pre_activation:./actions/setup`
- `ab-testing-advisor.md:push_evals_state:./actions/setup`
- `ab-testing-advisor.md:safe_outputs:./actions/setup`
- `ab-testing-advisor.md:update_cache_memory:./actions/setup`
- `ace-editor.md:activation:./actions/setup`

## B. Public Terraform repositories

The `bulk-scan` counts are the tool's actual parsed results. The independent static parse is shown alongside them as a cross-check. Static HCL scanning does not evaluate modules, `for_each`, `count`, or arbitrary local merges; the feature inventory below records where a saved plan should be supplied with `--plan-json` for expanded values. An unreported rule hit is not evidence that a repository is clean.

### `cloudgoat`

| Metric | Measured value |
|---|---|
| Bulk-scan principals | 92 |
| Bulk-scan pre-cut paths | 81 |
| Independent static principal count | 92 |
| OIDC risks | 0 |
| Unpinned actions | 0 |
| FinOps missing owners | 4 |
| Parse errors | 0 |
| Distinct triggered rule IDs | cloudformation-001, cloudformation-002, cloudformation-003, cloudformation-004, cloudformation-005, codebuild-001, codebuild-002, codebuild-003, codebuild-004, ec2-001, ec2-002, ec2-003, ec2-005, glue-001, glue-002, glue-003, glue-004, glue-005, glue-006, glue-007, iam-001, iam-002, iam-003, iam-004, iam-005, iam-006, iam-007, iam-008, iam-009, iam-010, iam-011, iam-012, iam-013, iam-014, iam-015, iam-016, iam-017, iam-018, iam-019, iam-020, iam-021, lambda-001, lambda-002, lambda-003, lambda-004, lambda-005, lambda-006, sagemaker-001, sagemaker-002, sagemaker-003, sagemaker-004, sagemaker-005, ssm-001, ssm-002, ssm-003, stepfunctions-001, stepfunctions-002, sts-001 |
| HCL files with module blocks | 0 |
| HCL files with for_each | 4 |
| HCL files with count | 1 |
| HCL files with local refs/merge | 23 |

Observed principal/rule samples:

- `admin → sts-001`
- `admin_user → cloudformation-001`
- `admin_user → cloudformation-002`
- `admin_user → cloudformation-003`
- `admin_user → cloudformation-004`
- `admin_user → cloudformation-005`
- `admin_user → codebuild-001`
- `admin_user → codebuild-002`
- `admin_user → codebuild-003`
- `admin_user → codebuild-004`
- `admin_user → ec2-001`
- `admin_user → ec2-002`

OIDC role findings:

- None emitted by the current static parse.

### `cloudposse/terraform-aws-iam-assumed-roles`

| Metric | Measured value |
|---|---|
| Bulk-scan principals | 2 |
| Bulk-scan pre-cut paths | 0 |
| Independent static principal count | 2 |
| OIDC risks | 0 |
| Unpinned actions | 0 |
| FinOps missing owners | 0 |
| Parse errors | 0 |
| Distinct triggered rule IDs | none parsed |
| HCL files with module blocks | 1 |
| HCL files with for_each | 0 |
| HCL files with count | 1 |
| HCL files with local refs/merge | 2 |

Observed principal/rule samples:

- No pair was emitted by the current static parse.

OIDC role findings:

- None emitted by the current static parse.

## C. 5,000-principal managed-policy stress

Each generated IAM role received one AWS managed-policy document from the public [SummitRoute corpus](https://github.com/SummitRoute/aws_managed_policies), cycling through all successfully parsed documents. The benchmark uses in-memory RelateDB and strict Deny-only rollback. Python peak is `tracemalloc`; native RelateDB allocations are excluded.

| Metric | Measured value |
|---|---|
| Principals | 5000 |
| AWS managed-policy documents parsed | 628 |
| Policy parse errors | 0 |
| Principal-policy edges | 5000 |
| CAN_ESCALATE edges | 2297 |
| Total graph edges | 7297 |
| Escalation principal/rule pairs | 2297 |
| Triggered rule IDs | cloudformation-001, cloudformation-002, cloudformation-003, cloudformation-004, cloudformation-005, codebuild-001, codebuild-002, codebuild-003, codebuild-004, ec2-001, ec2-002, ec2-003, ec2-005, glue-001, glue-002, glue-003, glue-004, glue-005, glue-006, glue-007, iam-001, iam-002, iam-003, iam-004, iam-005, iam-006, iam-007, iam-008, iam-009, iam-010, iam-011, iam-012, iam-013, iam-014, iam-015, iam-016, iam-017, iam-018, iam-019, iam-020, iam-021, lambda-001, lambda-002, lambda-003, lambda-004, lambda-005, lambda-006, sagemaker-001, sagemaker-002, sagemaker-003, sagemaker-004, sagemaker-005, ssm-001, ssm-002, ssm-003, stepfunctions-001, stepfunctions-002, sts-001 |
| Strict cut actions | 2170 |
| Unverified paths / broken usage | 0 / 0 |
| Verified | True |
| RelateDB graph load (s) | 75.569 |
| IAM evaluation (s) | 21.418 |
| Strict cut (s) | 22.350 |
| Verification (s) | 21.205 |
| Total wall time (s) | 140.830 |
| Python traced peak (MiB) | 19.3 |

## Reproduction

```bash
.venv/bin/python benchmarks/run_public_stress.py
```

The script expects the four shallow clones in `/tmp/leastcut_real_bench`. Exact commit hashes above pin this run's inputs. Re-running against newer upstream commits can produce different counts.
