# LeastCut Benchmark Results

_Deterministic end-to-end run over the offline datasets (evaluation instant 2026-12-03T00:00:00Z). IAM evaluation, cut, and verification times are single-run wall-clock measurements; graph query times are fastest-of-3 (fastest-of-5 for shortest-path lookups) on this machine._

The IAM benchmark creates two synthetic usage calls per principal (S3 `GetObject` and EC2 `DescribeInstances`). These fixtures do not represent production telemetry. The separate public stress benchmark uses zero usage observations and measures zero-usage strict-cut behavior.

## 1. iam-vulnerable playground (Terraform + 58 rules)

| Metric | Value |
|---|---|
| Terraform files parsed | 47 |
| Escalation rules loaded | 58 |
| IAM principals parsed | 89 |
| Policy documents parsed | 45 |
| Principals with ≥1 pre-cut escalation | 62 |
| Distinct escalation rules triggered | 58 |
| Attack paths (incl. multi-hop) | 310 |
| Post-cut attack paths | 0 |
| Cut actions | 94 |
| Cut verified | yes ✅ |
| Escalation scan time (s) | 0.028 |
| Rollback-cut time (s) | 0.060 |
| Verification time (s) | 0.039 |

### RelateDB vs NetworkX query timings

| Query | RelateDB (s) | NetworkX oracle (s) |
|---|---|---|
| Graph build/load (89 principals) | 0.072 | 0.022 |
| Escalation-path scan (310 DB / 310 oracle (principal, rule) pairs) | 0.0004 | 0.0001 |
| Single shortest-path lookup | 0.0001 | 0.0000 |

## 2. gh-aw workflow samples (15 .md + .lock.yml pairs)

| Metric | Value |
|---|---|
| Workflows parsed | 15 |
| Lock pairs parsed | 15 |
| Compiled jobs parsed | 123 |
| Unpinned action references | 122 |
| Workflows with >3 toolsets (bloat) | 1 |
| Workflows with wildcard bash | 8 |
| Workflows on network 'defaults' | 9 |
| Jobs with id-token: write | 30 |
| Workflows able to mint OIDC tokens | 15 |

## Verdict

✅ The rollback cut eliminated **all 310 attack paths** across the playground while preserving the synthetic usage observations, and verification passed.

