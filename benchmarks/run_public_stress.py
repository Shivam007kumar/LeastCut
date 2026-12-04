"""Run the requested public-repository and 5,000-principal proof pass.

Public clones live outside the checkout in ``/tmp/leastcut_real_bench``. The
reported peak memory is Python ``tracemalloc`` memory; RelateDB/native memory
is not included and is called out in the generated report.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import tracemalloc
from datetime import datetime
from pathlib import Path

from typer.testing import CliRunner

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH_ROOT = Path("/tmp/leastcut_real_bench")
POLICY_ROOT = BENCH_ROOT / "aws_managed_policies" / "policies"
RULES_DIR = REPO_ROOT / "data" / "rules" / "pathfinding"
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT))

from leastcut.cli import _project_files, app
from leastcut.evaluator.iam_eval import find_principal_escalations
from leastcut.evaluator.oidc_trust import evaluate_oidc_trust
from leastcut.graph.actor import GraphActor
from leastcut.graph.loader import load_environment
from leastcut.graph.queries import query_edge_counts
from leastcut.graph.schema import init_schema
from leastcut.models import IAMPrincipal
from leastcut.parsers.ghaw_lock import parse_ghaw_lock
from leastcut.parsers.ghaw_md import parse_ghaw_markdown
from leastcut.parsers.iam_json import parse_iam_policy_document
from leastcut.parsers.rules import load_pathfinding_rules
from leastcut.parsers.terraform_hcl import parse_terraform_dir
from leastcut.parsers.terraform_plan_json import parse_terraform_plan_json
from leastcut.solver.rollback_cut import DEFAULT_NOW, compute_rollback_cut
from leastcut.solver.verify_cut import verify_cut

_IGNORED = {".git", ".terraform", ".venv", "venv", "node_modules", "vendor"}
_TF_VARS = {"aws_assume_role_arn": "arn:aws:iam::123456789012:role/attacker"}
PUBLIC_REPOS = (
    "gh-aw",
    "cloudgoat",
    "terraform-aws-iam-assumed-roles",
    "aws_managed_policies",
)
PUBLIC_REPO_URLS = {
    "gh-aw": "https://github.com/github/gh-aw",
    "cloudgoat": "https://github.com/RhinoSecurityLabs/cloudgoat",
    "terraform-aws-iam-assumed-roles": "https://github.com/cloudposse/terraform-aws-iam-assumed-roles",
    "aws_managed_policies": "https://github.com/SummitRoute/aws_managed_policies",
}
PUBLIC_REPO_LABELS = {
    "terraform-aws-iam-assumed-roles": "cloudposse/terraform-aws-iam-assumed-roles",
}
RUN_STARTED_AT = datetime.now().astimezone()


def _git_commit(repo: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()[:12] if result.returncode == 0 else "unavailable"


def _walk_files(root: Path, suffix: str | None = None):
    for current, dirs, filenames in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _IGNORED]
        for filename in filenames:
            path = Path(current) / filename
            if suffix is None or path.suffix == suffix:
                yield path


def _gh_aw_audit(repo: Path) -> dict[str, object]:
    workflow_dir = repo / ".github" / "workflows"
    markdown = sorted(workflow_dir.glob("*.md")) if workflow_dir.is_dir() else []
    lock_files = sorted(workflow_dir.glob("*.lock.yml")) if workflow_dir.is_dir() else []
    jobs = 0
    unpinned: list[str] = []
    token_jobs = 0
    token_workflows = 0
    bloated = 0
    wildcard_bash = 0
    network_defaults = 0
    parse_errors = 0
    for md_path in markdown:
        try:
            workflow = parse_ghaw_markdown(md_path)
            matching_lock = md_path.with_suffix(".lock.yml")
            parsed_jobs = parse_ghaw_lock(matching_lock) if matching_lock.is_file() else []
            jobs += len(parsed_jobs)
            unpinned.extend(
                f"{md_path.name}:{job.job_id}:{ref}"
                for job in parsed_jobs
                for ref in job.unpinned_actions
            )
            token_jobs += sum(job.id_token_write for job in parsed_jobs)
            token_workflows += int(workflow.id_token_write)
            bloated += int(len(workflow.toolsets) > 3)
            wildcard_bash += int(
                workflow.bash_allowed is True
                or isinstance(workflow.bash_allowed, list) and "*" in workflow.bash_allowed
            )
            network_defaults += int("defaults" in workflow.network_allowed)
        except Exception:  # noqa: BLE001 - count rather than hide upstream parse limits
            parse_errors += 1
    return {
        "workflow_markdown": len(markdown),
        "lock_files": len(lock_files),
        "paired_locks": sum(md.with_suffix(".lock.yml").is_file() for md in markdown),
        "jobs": jobs,
        "unpinned_actions": len(unpinned),
        "toolset_bloat_over_3": bloated,
        "wildcard_bash": wildcard_bash,
        "network_defaults": network_defaults,
        "id_token_write_jobs": token_jobs,
        "id_token_write_workflows": token_workflows,
        "parse_errors": parse_errors,
        "unpinned_samples": unpinned[:10],
    }


def _source_features(repo: Path) -> dict[str, object]:
    files = list(_walk_files(repo, ".tf"))
    counts = {"module": set(), "for_each": set(), "count": set(), "local_reference": set()}
    for path in files:
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        relative = str(path.relative_to(repo))
        if re.search(r"\bmodule\s+\"", content):
            counts["module"].add(relative)
        if re.search(r"\bfor_each\s*=", content):
            counts["for_each"].add(relative)
        if re.search(r"\bcount\s*=", content):
            counts["count"].add(relative)
        if re.search(r"\blocal\.[\w-]+|\bmerge\s*\(", content):
            counts["local_reference"].add(relative)
    return {"terraform_files": len(files), **{key: len(value) for key, value in counts.items()}}


def _analyze_public_terraform(repo: Path, rules) -> dict[str, object]:
    plans, tf_dirs, _ = _project_files(repo)
    principals = []
    parse_errors = 0
    if plans:
        for plan in plans:
            try:
                parsed, _ = parse_terraform_plan_json(plan)
                principals.extend(parsed)
            except Exception:  # noqa: BLE001
                parse_errors += 1
    else:
        for tf_dir in tf_dirs:
            try:
                parsed, _ = parse_terraform_dir(tf_dir, variables=_TF_VARS)
                principals.extend(parsed)
            except Exception:  # noqa: BLE001
                parse_errors += 1
    unique = {principal.id: principal for principal in principals}
    principals = list(unique.values())
    rule_hits: set[str] = set()
    pairs: set[tuple[str, str]] = set()
    for principal in principals:
        for rule in find_principal_escalations(principal, rules, now_iso=DEFAULT_NOW):
            rule_hits.add(rule.id)
            pairs.add((principal.id, rule.id))
    oidc_roles = [
        {"role": principal.id, "risk": finding.risk_level, "reasons": finding.reasons}
        for principal in principals
        if principal.kind == "role"
        if (finding := evaluate_oidc_trust(principal)) is not None
    ]
    return {
        "principals_parsed": len(principals),
        "parse_errors": parse_errors,
        "pre_cut_rule_pairs": len(pairs),
        "triggered_rule_ids": sorted(rule_hits),
        "oidc_roles": oidc_roles,
        "principal_rule_samples": [f"{p} → {r}" for p, r in sorted(pairs)[:12]],
        "source_features": _source_features(repo),
    }


def _bulk_scan_public_root(root: Path) -> tuple[list[dict], str, float]:
    runner = CliRunner(env={"COLUMNS": "250"})
    with tempfile.TemporaryDirectory(prefix="leastcut-public-") as temp_dir:
        json_path = Path(temp_dir) / "bulk.json"
        started = time.perf_counter()
        result = runner.invoke(app, [
            "bulk-scan", str(root), "--rules-dir", str(RULES_DIR),
            "--json-out", str(json_path),
        ])
        elapsed = time.perf_counter() - started
        if result.exit_code != 0:
            raise RuntimeError(f"bulk-scan exited {result.exit_code}:\n{result.output}")
        return json.loads(json_path.read_text(encoding="utf-8")), result.output, elapsed


def _aws_policy_docs() -> tuple[list, int]:
    docs = []
    parse_errors = 0
    for path in sorted(POLICY_ROOT.iterdir()):
        if not path.is_file():
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            document = raw.get("PolicyVersion", {}).get("Document", raw)
            parsed = parse_iam_policy_document(document)
            name = path.stem
            docs.append(parsed.model_copy(update={
                "id": f"arn:aws:iam::aws:policy/{name}",
                "name": name,
                "arn": f"arn:aws:iam::aws:policy/{name}",
                "managed_by_aws": True,
            }))
        except Exception:  # noqa: BLE001 - report the upstream corpus shape honestly
            parse_errors += 1
    return docs, parse_errors


def _bench_5000_principals(rules) -> dict[str, object]:
    tracemalloc.start()
    total_start = time.perf_counter()
    policies, policy_parse_errors = _aws_policy_docs()
    if not policies:
        raise RuntimeError(f"No policy documents parsed from {POLICY_ROOT}")
    principal_count = 5000
    principals = [
        IAMPrincipal(
            id=f"arn:aws:iam::123456789012:role/leastcut-stress-{index:05d}",
            name=f"leastcut-stress-{index:05d}",
            kind="role",
            attached_policies=[policies[index % len(policies)]],
        )
        for index in range(principal_count)
    ]

    with GraphActor(":memory:") as actor:
        init_schema(actor)
        started = time.perf_counter()
        graph_stats = load_environment(actor, principals, rules)
        graph_seconds = time.perf_counter() - started
        edge_counts = query_edge_counts(actor)

        started = time.perf_counter()
        triggered_pairs = [
            (principal.id, rule.id)
            for principal in principals
            for rule in find_principal_escalations(principal, rules, now_iso=DEFAULT_NOW)
        ]
        evaluate_seconds = time.perf_counter() - started

        started = time.perf_counter()
        cut = compute_rollback_cut(principals, rules, [], strict=True)
        cut_seconds = time.perf_counter() - started

        started = time.perf_counter()
        report = verify_cut(cut, principals, rules, [])
        verify_seconds = time.perf_counter() - started

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "principals": principal_count,
        "real_policy_documents_parsed": len(policies),
        "policy_parse_errors": policy_parse_errors,
        "graph_stats": graph_stats,
        "edge_counts": edge_counts,
        "direct_escalation_principal_rule_pairs": len(triggered_pairs),
        "triggered_rule_ids": sorted({rule_id for _, rule_id in triggered_pairs}),
        "cut_actions": len(cut.actions),
        "unsatisfied_usage_count": len(cut.unsatisfied_usages),
        "remaining_paths": len(report.remaining_attack_paths),
        "broken_usages": len(report.broken_usages),
        "verified": report.verified,
        "graph_load_seconds": graph_seconds,
        "evaluate_seconds": evaluate_seconds,
        "strict_cut_seconds": cut_seconds,
        "verify_seconds": verify_seconds,
        "total_seconds": time.perf_counter() - total_start,
        "python_tracemalloc_peak_mib": peak_bytes / (1024 * 1024),
    }


def _format_public_results(report: dict) -> str:
    def table(rows):
        return "\n".join(["| Metric | Measured value |", "|---|---|"] + [f"| {key} | {value} |" for key, value in rows])

    lines = [
        "# Public Repository and Stress Results",
        "",
        f"_Run started {RUN_STARTED_AT.strftime('%Y-%m-%d %H:%M %Z')}. Public repositories were shallow-cloned under `{BENCH_ROOT}`; none of that source data is committed. Commit IDs are recorded below. The results describe parser output, not a live AWS account scan._",
        "",
        "## Revisions used",
        "",
        "| Repository | Commit |",
        "|---|---|",
    ]
    for name, commit in report["commits"].items():
        label = PUBLIC_REPO_LABELS.get(name, name)
        source = f"[{label}]({PUBLIC_REPO_URLS[name]})"
        lines.append(f"| {source} | `{commit}` |")
    lines += [
        "",
        "## A. GitHub gh-aw production workflow corpus",
        "",
        "The workflow audit parsed all direct `.github/workflows/*.md` specifications and their matching `.lock.yml` files. Toolset bloat is explicitly defined here as more than three declared toolsets. Parse errors are reported separately from clean parses.",
        "",
    ]
    ghaw = report["gh_aw"]
    lines.append(table([
        ("Markdown workflows", ghaw["workflow_markdown"]),
        ("Lock files / matching pairs", f"{ghaw['lock_files']} / {ghaw['paired_locks']}"),
        ("Compiled jobs parsed", ghaw["jobs"]),
        ("Unpinned action references", ghaw["unpinned_actions"]),
        ("Workflows with >3 toolsets", ghaw["toolset_bloat_over_3"]),
        ('Workflows with `bash: ["*"]`', ghaw["wildcard_bash"]),
        ('Workflows with `network: defaults`', ghaw["network_defaults"]),
        ('Jobs with `id-token: write`', ghaw["id_token_write_jobs"]),
        ('Workflows with `id-token: write`', ghaw["id_token_write_workflows"]),
        ("Parser errors", ghaw["parse_errors"]),
        ("Bulk-scan wall time (s)", f"{report['bulk_scan_seconds']:.3f}"),
        ("Audit command exit code", report["audit_exit_code"]),
        ("Audit command wall time (s)", f"{report['audit_seconds']:.3f}"),
    ]))
    lines += ["", "### Unpinned action examples", ""]
    if ghaw["unpinned_samples"]:
        lines.extend(f"- `{sample}`" for sample in ghaw["unpinned_samples"])
    else:
        lines.append("- None reported by the local parser.")

    lines += ["", "## B. Public Terraform repositories", ""]
    lines.append("The `bulk-scan` counts are the tool's actual parsed results. The independent static parse is shown alongside them as a cross-check. Static HCL scanning does not evaluate modules, `for_each`, `count`, or arbitrary local merges; the feature inventory below records where a saved plan should be supplied with `--plan-json` for expanded values. An unreported rule hit is not evidence that a repository is clean.")
    for name in ("cloudgoat", "terraform-aws-iam-assumed-roles"):
        item = report["terraform"][name]
        row = item["bulk_row"]
        display_name = PUBLIC_REPO_LABELS.get(name, name)
        lines += ["", f"### `{display_name}`", ""]
        lines.append(table([
            ("Bulk-scan principals", row["principals"]),
            ("Bulk-scan pre-cut paths", row["pre_cut_paths"]),
            ("Independent static principal count", item["analysis"]["principals_parsed"]),
            ("OIDC risks", row["oidc_risks"]),
            ("Unpinned actions", row["unpinned_actions"]),
            ("FinOps missing owners", row["finops_missing_owners"]),
            ("Parse errors", row["parse_errors"]),
            ("Distinct triggered rule IDs", ", ".join(item["analysis"]["triggered_rule_ids"]) or "none parsed"),
            ("HCL files with module blocks", item["analysis"]["source_features"]["module"]),
            ("HCL files with for_each", item["analysis"]["source_features"]["for_each"]),
            ("HCL files with count", item["analysis"]["source_features"]["count"]),
            ("HCL files with local refs/merge", item["analysis"]["source_features"]["local_reference"]),
        ]))
        samples = item["analysis"]["principal_rule_samples"]
        lines += ["", "Observed principal/rule samples:", ""]
        lines.extend(f"- `{sample}`" for sample in samples) if samples else lines.append("- No pair was emitted by the current static parse.")
        lines += ["", "OIDC role findings:", ""]
        roles = item["analysis"]["oidc_roles"]
        lines.extend(f"- `{finding['role']}` — {finding['risk']}: {'; '.join(finding['reasons'])}" for finding in roles[:10]) if roles else lines.append("- None emitted by the current static parse.")

    lines += ["", "## C. 5,000-principal managed-policy stress", ""]
    stress = report["stress"]
    lines.append("Each generated IAM role received one AWS managed-policy document from the public [SummitRoute corpus](https://github.com/SummitRoute/aws_managed_policies), cycling through all successfully parsed documents. The benchmark uses in-memory RelateDB and strict Deny-only rollback. Python peak is `tracemalloc`; native RelateDB allocations are excluded.")
    lines += ["", table([
        ("Principals", stress["principals"]),
        ("AWS managed-policy documents parsed", stress["real_policy_documents_parsed"]),
        ("Policy parse errors", stress["policy_parse_errors"]),
        ("Principal-policy edges", stress["graph_stats"]["has_policy_edges"]),
        ("CAN_ESCALATE edges", stress["graph_stats"]["can_escalate_edges"]),
        ("Total graph edges", stress["edge_counts"]["total"]),
        ("Escalation principal/rule pairs", stress["direct_escalation_principal_rule_pairs"]),
        ("Triggered rule IDs", ", ".join(stress["triggered_rule_ids"]) or "none"),
        ("Strict cut actions", stress["cut_actions"]),
        ("Unverified paths / broken usage", f"{stress['remaining_paths']} / {stress['broken_usages']}"),
        ("Verified", stress["verified"]),
        ("RelateDB graph load (s)", f"{stress['graph_load_seconds']:.3f}"),
        ("IAM evaluation (s)", f"{stress['evaluate_seconds']:.3f}"),
        ("Strict cut (s)", f"{stress['strict_cut_seconds']:.3f}"),
        ("Verification (s)", f"{stress['verify_seconds']:.3f}"),
        ("Total wall time (s)", f"{stress['total_seconds']:.3f}"),
        ("Python traced peak (MiB)", f"{stress['python_tracemalloc_peak_mib']:.1f}"),
    ])]
    lines += ["", "## Reproduction", "", "```bash", ".venv/bin/python benchmarks/run_public_stress.py", "```", "", "The script expects the four shallow clones in `/tmp/leastcut_real_bench`. Exact commit hashes above pin this run's inputs. Re-running against newer upstream commits can produce different counts.", ""]
    return "\n".join(lines)


def main() -> int:
    missing = [name for name in PUBLIC_REPOS if not (BENCH_ROOT / name).is_dir()]
    if missing:
        print(f"Missing public clones under {BENCH_ROOT}: {', '.join(missing)}", file=sys.stderr)
        print("Clone the public repositories listed in benchmarks/PUBLIC_RESULTS.md prerequisites.", file=sys.stderr)
        return 2

    rules = load_pathfinding_rules(RULES_DIR, cloud="aws")
    bulk_rows, bulk_output, bulk_seconds = _bulk_scan_public_root(BENCH_ROOT)
    by_name = {row["repo"]: row for row in bulk_rows}
    ghaw_repo = BENCH_ROOT / "gh-aw"
    runner = CliRunner(env={"COLUMNS": "250"})
    started = time.perf_counter()
    audit_result = runner.invoke(app, [
        "audit", "--ghaw-dir", str(ghaw_repo / ".github" / "workflows"),
        "--rules-dir", str(RULES_DIR),
    ])
    audit_seconds = time.perf_counter() - started
    ghaw = _gh_aw_audit(ghaw_repo)

    terraform_results = {}
    for name in ("cloudgoat", "terraform-aws-iam-assumed-roles"):
        repo = BENCH_ROOT / name
        analysis = _analyze_public_terraform(repo, rules)
        terraform_results[name] = {
            "bulk_row": by_name.get(name, {
                "principals": 0, "pre_cut_paths": 0, "oidc_risks": 0,
                "unpinned_actions": 0, "finops_missing_owners": 0, "parse_errors": 0,
            }),
            "analysis": analysis,
        }

    stress = _bench_5000_principals(rules)
    report = {
        "commits": {name: _git_commit(BENCH_ROOT / name) for name in PUBLIC_REPOS},
        "gh_aw": ghaw,
        "bulk_scan_seconds": bulk_seconds,
        "bulk_scan_output": bulk_output,
        "audit_seconds": audit_seconds,
        "audit_exit_code": audit_result.exit_code,
        "audit_output": audit_result.output,
        "terraform": terraform_results,
        "stress": stress,
    }
    output_path = REPO_ROOT / "benchmarks" / "PUBLIC_RESULTS.md"
    output_path.write_text(_format_public_results(report), encoding="utf-8")
    print(f"Wrote {output_path}")
    print(_format_public_results(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
