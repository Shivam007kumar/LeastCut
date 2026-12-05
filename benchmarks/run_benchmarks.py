#!/usr/bin/env python
"""
LeastCut deterministic end-to-end benchmark over offline fixtures and datasets.

Measures (no network, no randomness — fixed DEFAULT_NOW evaluation):
  1. iam-vulnerable playground (Terraform files from two fixture directories):
     principals, policies, pre-cut escalations, post-cut escalations (0),
     cut actions, verification time, RelateDB vs NetworkX query timings. Usage
     observations are synthetic S3 and EC2 calls allowed by the pre-cut policies.
  2. ghaw-samples (15 paired .md + .lock.yml): jobs, unpinned actions,
     toolset bloat, network defaults, id-token:write detection.

Writes the measured table to benchmarks/RESULTS.md.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT))

from leastcut.evaluator.iam_eval import evaluate_action, find_principal_escalations
from leastcut.graph.actor import GraphActor
from leastcut.graph.loader import load_environment
from leastcut.graph.queries import (
    query_escalation_paths,
    query_shortest_path_length,
)
from leastcut.graph.schema import init_schema
from leastcut.models import EvalRequest, ObservedUsage
from leastcut.parsers.ghaw_lock import parse_ghaw_lock
from leastcut.parsers.ghaw_md import parse_ghaw_markdown
from leastcut.parsers.rules import load_pathfinding_rules
from leastcut.parsers.terraform_hcl import parse_terraform_files
from leastcut.solver.pathfinder import find_attack_paths
from leastcut.solver.rollback_cut import DEFAULT_NOW, compute_rollback_cut
from leastcut.solver.verify_cut import verify_cut
from tests.oracle import OracleGraph

RULES_DIR = REPO_ROOT / "data" / "rules" / "pathfinding"
IAM_VULN = REPO_ROOT / "data" / "datasets" / "iam-vulnerable"
GHAW = REPO_ROOT / "data" / "datasets" / "ghaw-samples"
TF_VARS = {"aws_assume_role_arn": "arn:aws:iam::123456789012:role/attacker"}


def _time(fn, *args, repeat: int = 3, **kwargs):
    """Run fn repeat times; return (result, best_seconds)."""
    best = float("inf")
    result = None
    for _ in range(repeat):
        t0 = time.perf_counter()
        result = fn(*args, **kwargs)
        best = min(best, time.perf_counter() - t0)
    return result, best


def bench_iam_vulnerable() -> dict:
    rules = load_pathfinding_rules(RULES_DIR, cloud="aws")

    principals, policies, tf_files = [], [], []
    for sub in ("privesc-paths", "tool-testing"):
        files = sorted((IAM_VULN / sub).glob("*.tf"))
        tf_files.extend(files)
        ps, pols = parse_terraform_files(files, variables=TF_VARS)
        principals.extend(ps)
        policies.extend(pols)

    # Pre-cut escalations (pure-Python evaluator)
    t0 = time.perf_counter()
    triggered: dict[str, set[str]] = {}
    for p in principals:
        for r in find_principal_escalations(p, rules, now_iso=DEFAULT_NOW):
            triggered.setdefault(p.id, set()).add(r.id)
    eval_time = time.perf_counter() - t0
    pre_cut_rules = set().union(*triggered.values()) if triggered else set()

    # Attack paths via the solver
    paths = find_attack_paths(principals, rules, now_iso=DEFAULT_NOW)

    # A strict cut must preserve source permissions without granting new access.
    candidate_calls = (
        ("s3:GetObject", "arn:aws:s3:::legitimate-bucket/object"),
        ("ec2:DescribeInstances", "*"),
    )
    usages = []
    for principal in principals:
        allowed_calls = [
            (action, resource)
            for action, resource in candidate_calls
            if evaluate_action(
                principal,
                EvalRequest(principal_id=principal.id, action=action, resource=resource),
                now_iso=DEFAULT_NOW,
            ).allowed
        ]
        if allowed_calls:
            usages.append(ObservedUsage(principal_or_workflow_id=principal.id, iam_calls=allowed_calls))
    cut, cut_time = _time(
        compute_rollback_cut, principals, rules, usages, repeat=1, strict=True
    )
    t0 = time.perf_counter()
    report = verify_cut(cut, principals, rules, usages)
    verify_time = time.perf_counter() - t0

    # RelateDB timings
    with GraphActor(":memory:") as actor:
        init_schema(actor)
        t0 = time.perf_counter()
        load_environment(actor, principals, rules)
        load_time = time.perf_counter() - t0
        _, db_paths_time = _time(query_escalation_paths, actor)
        sample = next(iter(triggered)) if triggered else None
        _, db_sp_time = _time(
            query_shortest_path_length, actor, sample or "x", "iam-001", repeat=5
        )
        db_paths = query_escalation_paths(actor)
        # Count (source, rule) pairs the same way the oracle does
        db_pairs = sum(len(p.rule_ids) for p in db_paths)

    # NetworkX oracle timings (same query shape)
    oracle = OracleGraph()
    t0 = time.perf_counter()
    oracle.build(principals, rules, now_iso=DEFAULT_NOW)
    nx_build_time = time.perf_counter() - t0
    t0 = time.perf_counter()
    nx_pairs = oracle.active_escalation_pairs()
    nx_pairs_time = time.perf_counter() - t0
    sample_src = next(iter(triggered), None)
    _, nx_sp_time = _time(
        oracle.shortest_path_length, sample_src or "x", "iam-001", repeat=5
    )

    baseline_calls = sum(len(usage.iam_calls) for usage in usages)
    return {
        "rules": len(rules),
        "principals": len(principals),
        "policies": len(policies),
        "tf_files": len(tf_files),
        "pre_cut_principals": len(triggered),
        "pre_cut_rules": len(pre_cut_rules),
        "attack_paths": len(paths),
        "post_cut_paths": len(report.remaining_attack_paths),
        "cut_actions": len(cut.actions),
        "baseline_calls": baseline_calls,
        "baseline_rejected": len(principals) * len(candidate_calls) - baseline_calls,
        "unsatisfied_usages": len(cut.unsatisfied_usages),
        "broken_usages": len(report.broken_usages),
        "verified": report.verified,
        "eval_s": eval_time,
        "cut_s": cut_time,
        "verify_s": verify_time,
        "db_load_s": load_time,
        "db_paths_s": db_paths_time,
        "db_pairs": db_pairs,
        "db_shortest_s": db_sp_time,
        "nx_build_s": nx_build_time,
        "nx_pairs_s": nx_pairs_time,
        "nx_pairs": len(nx_pairs),
        "nx_shortest_s": nx_sp_time,
    }


def bench_ghaw() -> dict:
    pairs = sorted(GHAW.glob("*.md"))
    workflows, total_jobs, unpinned = [], 0, []
    toolset_bloat = 0
    wildcard_bash = 0
    network_defaults = 0
    id_token_writers = 0

    for md in pairs:
        wf = parse_ghaw_markdown(md)
        workflows.append(wf)
        lock = md.with_suffix(".lock.yml")
        if lock.exists():
            jobs = parse_ghaw_lock(lock)
            total_jobs += len(jobs)
            for j in jobs:
                unpinned.extend(j.unpinned_actions)
                if j.id_token_write:
                    id_token_writers += 1
        if len(wf.toolsets) > 3:
            toolset_bloat += 1
        if wf.bash_allowed is True or (
            isinstance(wf.bash_allowed, list) and "*" in wf.bash_allowed
        ):
            wildcard_bash += 1
        if "defaults" in wf.network_allowed:
            network_defaults += 1
        if wf.id_token_write:
            id_token_writers += 0  # counted per job above
    id_token_workflows = sum(1 for w in workflows if w.id_token_write)

    return {
        "workflows": len(workflows),
        "lock_pairs": len(list(GHAW.glob("*.lock.yml"))),
        "jobs": total_jobs,
        "unpinned": len(unpinned),
        "toolset_bloat": toolset_bloat,
        "wildcard_bash": wildcard_bash,
        "network_defaults": network_defaults,
        "id_token_jobs": id_token_writers,
        "id_token_workflows": id_token_workflows,
    }


def main() -> int:
    print("Running LeastCut benchmarks…")
    iam = bench_iam_vulnerable()
    ghaw = bench_ghaw()

    lines = []
    lines.append("# LeastCut Benchmark Results")
    lines.append("")
    lines.append(
        "_Deterministic end-to-end run over the offline datasets "
        f"(evaluation instant {DEFAULT_NOW}). IAM evaluation, cut, and verification "
        "times are single-run wall-clock measurements; graph query times are fastest-of-3 "
        "(fastest-of-5 for shortest-path lookups) on this machine._"
    )
    lines.append("")
    lines.append(
        "The IAM benchmark probes two synthetic calls per principal (S3 `GetObject` and "
        "EC2 `DescribeInstances`). The strict cut receives only calls allowed by the "
        "pre-cut fixture policies and cannot synthesize grants. The calls are fixture "
        "data. The separate public stress benchmark supplies zero usage observations."
    )
    lines.append("")

    lines.append("## 1. iam-vulnerable playground (Terraform + 58 rules)")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|---|---|")
    rows = [
        ("Terraform files parsed", iam["tf_files"]),
        ("Escalation rules loaded", iam["rules"]),
        ("IAM principals parsed", iam["principals"]),
        ("Policy documents parsed", iam["policies"]),
        ("Principals with ≥1 pre-cut escalation", iam["pre_cut_principals"]),
        ("Distinct escalation rules triggered", iam["pre_cut_rules"]),
        ("Attack paths (incl. multi-hop)", iam["attack_paths"]),
        ("Pre-cut allowed calls supplied to strict cut", iam["baseline_calls"]),
        ("Pre-cut denied candidates excluded", iam["baseline_rejected"]),
        ("Strict-cut inputs unsatisfied at baseline", iam["unsatisfied_usages"]),
        ("Post-cut attack paths", iam["post_cut_paths"]),
        ("Cut actions", iam["cut_actions"]),
        ("Broken usages after strict cut", iam["broken_usages"]),
        ("Strict cut verified", "yes ✅" if iam["verified"] else "NO ❌"),
        ("Escalation scan time (s)", f"{iam['eval_s']:.3f}"),
        ("Rollback-cut time (s)", f"{iam['cut_s']:.3f}"),
        ("Verification time (s)", f"{iam['verify_s']:.3f}"),
    ]
    for name, val in rows:
        lines.append(f"| {name} | {val} |")
    lines.append("")

    lines.append("### RelateDB vs NetworkX query timings")
    lines.append("")
    lines.append("| Query | RelateDB (s) | NetworkX oracle (s) |")
    lines.append("|---|---|---|")
    lines.append(
        f"| Graph build/load ({iam['principals']} principals) "
        f"| {iam['db_load_s']:.3f} | {iam['nx_build_s']:.3f} |"
    )
    lines.append(
        f"| Escalation-path scan ({iam['db_pairs']} DB / "
        f"{iam['nx_pairs']} oracle (principal, rule) pairs) "
        f"| {iam['db_paths_s']:.4f} | {iam['nx_pairs_s']:.4f} |"
    )
    lines.append(
        f"| Single shortest-path lookup "
        f"| {iam['db_shortest_s']:.4f} | {iam['nx_shortest_s']:.4f} |"
    )
    lines.append("")

    lines.append("## 2. gh-aw workflow samples (15 .md + .lock.yml pairs)")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|---|---|")
    for name, val in [
        ("Workflows parsed", ghaw["workflows"]),
        ("Lock pairs parsed", ghaw["lock_pairs"]),
        ("Compiled jobs parsed", ghaw["jobs"]),
        ("Unpinned action references", ghaw["unpinned"]),
        ("Workflows with >3 toolsets (bloat)", ghaw["toolset_bloat"]),
        ("Workflows with wildcard bash", ghaw["wildcard_bash"]),
        ("Workflows on network 'defaults'", ghaw["network_defaults"]),
        ("Jobs with id-token: write", ghaw["id_token_jobs"]),
        ("Workflows able to mint OIDC tokens", ghaw["id_token_workflows"]),
    ]:
        lines.append(f"| {name} | {val} |")
    lines.append("")

    lines.append("## Verdict")
    lines.append("")
    if iam["post_cut_paths"] == 0 and iam["verified"]:
        lines.append(
            f"✅ The rollback cut eliminated **all {iam['attack_paths']} attack "
            f"paths** across the playground and preserved all {iam['baseline_calls']} "
            "baseline calls without any new grants."
        )
    else:
        lines.append("❌ Cut did not fully sever the attack surface — investigate.")
    lines.append("")

    out_path = REPO_ROOT / "benchmarks" / "RESULTS.md"
    out_path.write_text("\n".join(lines) + "\n")
    print(f"Wrote {out_path}")
    print("\n".join(lines))
    return 0 if iam["verified"] and iam["unsatisfied_usages"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
