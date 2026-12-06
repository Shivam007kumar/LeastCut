"""
LeastCut CLI — Rich + Typer.

Commands:
  leastcut scan   — scan Terraform / IAM JSON / gh-aw sources for escalations,
                    OIDC risks, unpinned actions, and missing AI owner tags.
  leastcut query  — run read-only Cypher 25 on a RelateDB graph.
  leastcut cut    — run the full pipeline (parse → compute_rollback_cut →
                    verify_cut → generate_patches) with a hard safety gate:
                    patched files are NEVER written when verification fails.
  leastcut verify — verify a target directory (or .rl graph) has 0 escalation
                    paths and 100% observed-usage preservation.
  leastcut audit  — audit gh-aw workflows + usage logs for token bloat,
                    wildcard bash, excess domains, unpinned actions, and
                    missing FinOps owner tags.

Entrypoint: leastcut = "leastcut.cli:app"
"""

from __future__ import annotations

import json
import os
import re
import warnings
from pathlib import Path
from typing import Annotated

import relate
import typer
from rich.console import Console
from rich.table import Table

from leastcut.evaluator.iam_eval import find_principal_escalations
from leastcut.evaluator.oidc_trust import evaluate_oidc_trust
from leastcut.graph.actor import GraphActor
from leastcut.graph.loader import load_environment, read_verification_sources
from leastcut.graph.queries import (
    query_escalation_paths,
    query_node_counts,
)
from leastcut.graph.schema import init_schema
from leastcut.models import (
    CutResult,
    IAMPrincipal,
    ObservedUsage,
    WorkflowSpec,
)
from leastcut.parsers.ghaw_lock import parse_ghaw_lock
from leastcut.parsers.ghaw_md import parse_ghaw_markdown
from leastcut.parsers.iam_json import parse_iam_authorization_details
from leastcut.parsers.rules import load_pathfinding_rules
from leastcut.parsers.terraform_hcl import parse_terraform_dir
from leastcut.parsers.terraform_plan_json import parse_terraform_plan_json
from leastcut.parsers.usage import normalize_usage_targets, parse_usage_jsonl
from leastcut.report.html_report import render_html_report
from leastcut.report.pr_markdown import render_pr_markdown
from leastcut.solver.patchgen import generate_patches
from leastcut.solver.pathfinder import find_attack_paths
from leastcut.solver.rollback_cut import DEFAULT_NOW, compute_rollback_cut
from leastcut.solver.verify_cut import verify_cut

app = typer.Typer(
    name="leastcut",
    help="LeastCut — least-privilege IAM & agentic-workflow analyser.",
    no_args_is_help=True,
)

err = Console(stderr=True)
out = Console()

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_BEDROCK_PREFIXES = ("bedrock:", "agentcore:")
_TF_VARS = {"aws_assume_role_arn": "arn:aws:iam::123456789012:role/attacker"}
_DEFAULT_RULES_DIR = Path("data/rules/pathfinding")


def _resolve_rules_dir(rules_dir: Path) -> Path:
    requested = Path(rules_dir)
    if requested.exists():
        return requested
    if requested == _DEFAULT_RULES_DIR:
        bundled = Path(__file__).resolve().parent / "data" / "rules" / "pathfinding"
        if bundled.exists():
            return bundled
    return requested


# ---------------------------------------------------------------------------
# Shared pipeline loading
# ---------------------------------------------------------------------------


def _load_rules(rules_dir: Path):
    resolved = _resolve_rules_dir(rules_dir)
    rules = load_pathfinding_rules(resolved, cloud="aws")
    if not rules:
        err.print(f"[red]No escalation rules loaded from {resolved}[/red]")
        raise typer.Exit(code=2)
    return rules


def _load_iam_json_file(path: Path) -> tuple[list[IAMPrincipal], list]:
    """Load an IAM authorization-details JSON file (or JSON-lines)."""
    import json

    text = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # JSON lines: merge all authorization-detail objects
        merged: dict = {}
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                for key in (
                    "UserDetailList",
                    "RoleDetailList",
                    "GroupDetailList",
                    "Policies",
                ):
                    if key in obj:
                        merged.setdefault(key, []).extend(obj[key])
        data = merged
    return parse_iam_authorization_details(data)


def _load_principals(
    tf_dir: Path | None,
    iam_json: Path | None,
    plan_json: Path | None = None,
    account_id: str | None = None,
) -> list[IAMPrincipal]:
    principals: list[IAMPrincipal] = []
    if plan_json is not None:
        # A saved plan is authoritative: its resolved resource values replace
        # source-HCL evaluation, avoiding duplicate principals.
        planned_principals, _ = parse_terraform_plan_json(Path(plan_json))
        principals.extend(planned_principals)
    elif tf_dir is not None:
        ps, _ = _parse_static_terraform(Path(tf_dir), account_id)
        principals.extend(ps)
    if iam_json is not None:
        ps, _ = _load_iam_json_file(Path(iam_json))
        principals.extend(ps)
    return principals


def _validate_account_id(value: str | None) -> str | None:
    if value is not None and not re.fullmatch(r"[0-9]{12}", value):
        raise typer.BadParameter("AWS account ID must be 12 digits")
    return value


_AccountIdOption = Annotated[
    str | None,
    typer.Option(help="AWS account ID for static Terraform", callback=_validate_account_id),
]


def _parse_static_terraform(directory: Path, account_id: str | None):
    variables = dict(_TF_VARS)
    if account_id is not None:
        variables["account_id"] = account_id
    return parse_terraform_dir(directory, variables=variables, recursive=True)


def _load_workflows(
    ghaw_dir: Path | None,
    *,
    recursive: bool = False,
) -> tuple[list[WorkflowSpec], dict[str, list]]:
    workflows: list[WorkflowSpec] = []
    lock_jobs: dict[str, list] = {}
    if ghaw_dir is None:
        return workflows, lock_jobs
    root = Path(ghaw_dir)
    paths = root.rglob("*.md") if recursive else root.glob("*.md")
    for md_path in sorted(paths):
        if recursive and not (
            md_path.parent == root
            or
            md_path.with_suffix(".lock.yml").is_file()
            or ".github" in md_path.parts and "workflows" in md_path.parts
        ):
            continue
        wf = parse_ghaw_markdown(md_path)
        workflows.append(wf)
        lock_path = md_path.with_suffix(".lock.yml")
        if lock_path.exists():
            lock_jobs[wf.id] = parse_ghaw_lock(lock_path)
    return workflows, lock_jobs


def _load_usage(usage: Path | None) -> list[ObservedUsage]:
    if usage is None:
        return []
    try:
        return parse_usage_jsonl(Path(usage), strict=True)
    except (OSError, ValueError, UnicodeError, EOFError) as exc:
        err.print(f"[red]Could not load observed usage from {usage}: {exc}[/red]")
        raise typer.Exit(code=2) from exc


def _discover_project_inputs(
    project_dir: Path,
    tf_dir: Path | None,
    ghaw_dir: Path | None,
    plan_json: Path | None,
) -> tuple[Path | None, Path | None, Path | None]:
    """Fill absent source options from a project root without overriding explicit paths."""
    root = Path(project_dir).resolve()
    if not root.is_dir():
        err.print(f"[red]Project path is not a directory: {root}[/red]")
        raise typer.Exit(code=2)

    auto_skip = {".git", ".terraform", ".venv", "venv", "node_modules", "vendor"}
    if root == Path(__file__).resolve().parents[2]:
        auto_skip.update({"data", "tests", "src", "benchmarks", "web"})
    discovered_plans: list[Path] = []
    discovered_tf_dirs: set[Path] = set()
    discovered_workflow_dirs: set[Path] = set()
    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in auto_skip)
        current_path = Path(current)
        for filename in filenames:
            source = current_path / filename
            if filename in {"plan.json", "tfplan.json"}:
                discovered_plans.append(source)
            elif source.suffix == ".tf":
                discovered_tf_dirs.add(current_path)
            elif (
                source.suffix == ".md"
                and ".github" in current_path.parts
                and "workflows" in current_path.parts
            ) or (filename.endswith(".lock.yml") and current_path.name == "workflows"):
                discovered_workflow_dirs.add(current_path)

    if plan_json is None and tf_dir is None:
        candidates = sorted(discovered_plans)
        if len(candidates) == 1:
            plan_json = candidates[0]
        elif len(candidates) > 1:
            err.print(f"[red]Multiple Terraform plans found under {root}; pass --plan-json.[/red]")
            raise typer.Exit(code=2)

    if tf_dir is None and plan_json is None and discovered_tf_dirs:
        tf_dir = root

    if ghaw_dir is None:
        direct = root / ".github" / "workflows"
        if direct.is_dir() and any(direct.glob("*.md")):
            ghaw_dir = direct
        elif any(root.glob("*.md")) and any(root.glob("*.lock.yml")):
            ghaw_dir = root
        else:
            workflow_dirs = sorted(discovered_workflow_dirs)
            if len(workflow_dirs) == 1:
                ghaw_dir = workflow_dirs[0]
            elif len(workflow_dirs) > 1:
                err.print(f"[red]Multiple gh-aw workflow directories found under {root}; pass --ghaw-dir.[/red]")
                raise typer.Exit(code=2)
    return tf_dir, ghaw_dir, plan_json


def _scan_state(
    rules_dir: Path,
    tf_dir: Path | None,
    iam_json: Path | None,
    ghaw_dir: Path | None,
    usage_path: Path | None,
    plan_json: Path | None = None,
    account_id: str | None = None,
) -> tuple:
    """Load every pipeline component from disk. Returns real parsed data."""
    rules = _load_rules(rules_dir)
    principals = _load_principals(tf_dir, iam_json, plan_json, account_id)
    workflows, lock_jobs = _load_workflows(ghaw_dir)
    usage = _load_usage(usage_path)
    return rules, principals, workflows, lock_jobs, usage


def _collect_source_files(
    tf_dir: Path | None,
    ghaw_dir: Path | None,
    iam_json: Path | None,
) -> tuple[dict[Path, str], dict[Path, Path]]:
    """Read source files and map each to an output-relative path."""
    sources: dict[Path, str] = {}
    relative: dict[Path, Path] = {}
    roots = [Path(path).resolve() for path in (tf_dir, ghaw_dir) if path is not None]
    roots.sort(key=lambda path: len(path.parts), reverse=True)

    paths: set[Path] = set()
    if tf_dir is not None:
        paths.update(Path(tf_dir).rglob("*.tf"))
    if ghaw_dir is not None:
        workflow_paths = set(Path(ghaw_dir).rglob("*.md"))
        paths.update(workflow_paths)
        paths.update(Path(ghaw_dir).rglob("*.lock.yml"))
    if iam_json is not None:
        paths.add(Path(iam_json))

    used_relatives: set[Path] = set()
    for source in sorted(paths):
        resolved = source.resolve()
        source_root = next((root for root in roots if resolved.is_relative_to(root)), None)
        if source_root is not None:
            rel = resolved.relative_to(source_root)
        elif iam_json is not None and resolved == Path(iam_json).resolve():
            rel = Path(source.name)
        else:
            rel = Path(source.name)
        if rel in used_relatives:
            prefix = source_root.name if source_root is not None else "source"
            rel = Path(prefix) / rel
        used_relatives.add(rel)
        sources[source] = source.read_text(encoding="utf-8")
        relative[source] = rel
    return sources, relative


def _merge_principal_sources(principals: list[IAMPrincipal]) -> list[IAMPrincipal]:
    """Merge duplicate IDs/ARNs across Terraform and IAM JSON inputs."""
    merged: dict[str, IAMPrincipal] = {}
    id_by_arn: dict[str, str] = {}
    for principal in principals:
        merge_id = id_by_arn.get(principal.arn, principal.id) if principal.arn else principal.id
        existing = merged.get(merge_id)
        if existing is None:
            merged[principal.id] = principal
            if principal.arn:
                id_by_arn[principal.arn] = principal.id
            continue
        for field in ("attached_policies", "inline_policies"):
            target = getattr(existing, field)
            for policy in getattr(principal, field):
                if all(policy.id != item.id for item in target):
                    target.append(policy)
        existing.tags.update(principal.tags)
        if principal.assume_role_policy is not None:
            existing.assume_role_policy = principal.assume_role_policy
        if principal.permissions_boundary is not None:
            existing.permissions_boundary = principal.permissions_boundary
        if existing.account_id_inferred and not principal.account_id_inferred and principal.arn:
            id_by_arn.pop(existing.arn, None)
            existing.arn = principal.arn
            existing.account_id_inferred = False
            id_by_arn[principal.arn] = existing.id
    return list(merged.values())


def _verify_emitted_sources(
    out_dir: Path,
    sources: dict[Path, str],
    relative_paths: dict[Path, Path],
    iam_json: Path | None,
    rules,
    usages: list[ObservedUsage],
    expected_principals: list[IAMPrincipal],
    expected_workflows: list[WorkflowSpec],
    account_id: str | None = None,
) -> object:
    """Reparse the actual emitted source tree and verify its current state."""
    principals: list[IAMPrincipal] = []
    parser_diagnostics: list[str] = []
    with warnings.catch_warnings(record=True) as emitted_warnings:
        warnings.simplefilter("always")
        if any(out_dir.rglob("*.tf")):
            parsed, _ = _parse_static_terraform(out_dir, account_id)
            principals.extend(parsed)
        if iam_json is not None:
            relative = next(
                (
                    relative_paths[path]
                    for path in sources
                    if path.resolve() == Path(iam_json).resolve()
                ),
                None,
            )
            if relative is not None and (out_dir / relative).is_file():
                parsed, _ = _load_iam_json_file(out_dir / relative)
                principals.extend(parsed)
        workflows, _ = _load_workflows(out_dir, recursive=True)
    parser_diagnostics.extend(str(item.message) for item in emitted_warnings)

    principals = _merge_principal_sources(principals)
    missing_principals = [
        principal.id
        for principal in expected_principals
        if not any(
            emitted.arn == principal.arn and bool(principal.arn)
            or emitted.id == principal.id
            for emitted in principals
        )
        and len([
            emitted
            for emitted in principals
            if emitted.kind == principal.kind and emitted.name == principal.name
        ]) != 1
    ]
    emitted_workflow_ids = {workflow.id for workflow in workflows}
    missing_workflows = [
        workflow.id
        for workflow in expected_workflows
        if workflow.id not in emitted_workflow_ids
    ]
    report = verify_cut(
        CutResult(),
        principals,
        rules,
        usages,
        original_workflows=workflows,
        strict_usage_matching=True,
    )
    coverage_errors = [
        f"Emitted source tree is missing analyzed principal: {principal_id}"
        for principal_id in missing_principals
    ] + [
        f"Emitted source tree is missing analyzed workflow: {workflow_id}"
        for workflow_id in missing_workflows
    ] + [
        f"Emitted source parser warning: {diagnostic}"
        for diagnostic in parser_diagnostics
    ]
    if coverage_errors:
        return report.model_copy(update={
            "verified": False,
            "rolled_back": True,
            "reasons": report.reasons + coverage_errors,
            "broken_usages": report.broken_usages + coverage_errors,
        })
    return report


def _audit_findings(
    principals: list[IAMPrincipal],
    workflows: list[WorkflowSpec],
    lock_jobs: dict[str, list],
    usage: list[ObservedUsage],
    rules,
) -> tuple[list, list, list, list]:
    """Return (escalations, oidc_findings, unpinned, missing_owner)."""
    escalations: list[tuple] = []
    for p in principals:
        for r in find_principal_escalations(p, rules, now_iso=DEFAULT_NOW):
            escalations.append((p, r))

    oidc_findings = []
    for p in principals:
        if p.kind != "role":
            continue
        finding = evaluate_oidc_trust(p)
        if finding is not None:
            oidc_findings.append((p, finding))

    unpinned: list[tuple] = []
    for wf in workflows:
        for job in lock_jobs.get(wf.id, []):
            for ref in job.unpinned_actions:
                unpinned.append((wf, job, ref))

    missing_owner: list[IAMPrincipal] = []
    for p in principals:
        has_bedrock = False
        for pol in list(p.attached_policies) + list(p.inline_policies):
            for stmt in pol.statements:
                if stmt.effect != "Allow":
                    continue
                for act in stmt.actions:
                    if any(act.lower().startswith(x) for x in _BEDROCK_PREFIXES) or act == "*":
                        has_bedrock = True
        if has_bedrock and not _EMAIL_RE.fullmatch((p.tags or {}).get("owner", "")):
            missing_owner.append(p)

    return escalations, oidc_findings, unpinned, missing_owner


def _print_scan_tables(
    principals, workflows, lock_jobs, usage, rules, *, command: str
) -> bool:
    """Print the finding tables. Returns True when findings exist."""
    escalations, oidc_findings, unpinned, missing_owner = _audit_findings(
        principals, workflows, lock_jobs, usage, rules
    )
    findings = bool(escalations or oidc_findings or unpinned or missing_owner)

    if command in ("scan", "audit"):
        t = Table(title="Active IAM Escalations")
        t.add_column("Principal")
        t.add_column("Kind")
        t.add_column("Rule")
        t.add_column("Category")
        for p, r in escalations:
            t.add_row(p.id, p.kind, r.id, r.category)
        out.print(t)

        t = Table(title="OIDC Trust Risks")
        t.add_column("Role")
        t.add_column("Audience validated")
        t.add_column("Risk")
        t.add_column("Reasons")
        for p, f in oidc_findings:
            t.add_row(
                p.id,
                str(f.audience_validated),
                f.risk_level,
                "; ".join(f.reasons[:2]),
            )
        out.print(t)

        t = Table(title="Unpinned Actions (.lock.yml)")
        t.add_column("Workflow")
        t.add_column("Job")
        t.add_column("Ref")
        for wf, job, ref in unpinned:
            t.add_row(wf.id, job.job_id, ref)
        out.print(t)

        t = Table(title="Missing AI 'owner' Tags (FinOps)")
        t.add_column("Principal")
        t.add_column("Kind")
        for p in missing_owner:
            t.add_row(p.id, p.kind)
        out.print(t)

    return findings


# ---------------------------------------------------------------------------
# leastcut scan
# ---------------------------------------------------------------------------


@app.command()
def scan(
    tf_dir: Annotated[
        Path | None, typer.Option(help="Terraform directory to scan")
    ] = None,
    iam_json: Annotated[
        Path | None, typer.Option(help="IAM authorization-details JSON file")
    ] = None,
    ghaw_dir: Annotated[
        Path | None, typer.Option(help="gh-aw .md/.lock.yml directory")
    ] = None,
    rules_dir: Annotated[
        Path, typer.Option(help="pathfinding.cloud rules directory")
    ] = Path("data/rules/pathfinding"),
    usage: Annotated[
        Path | None, typer.Option(help="observed-usage JSONL file")
    ] = None,
    plan_json: Annotated[
        Path | None,
        typer.Option(help="terraform show -json plan file (resolved modules/resources)"),
    ] = None,
    db: Annotated[
        str, typer.Option(help="RelateDB path (:memory: or a .rl file)")
    ] = ":memory:",
    fail_on_findings: Annotated[
        bool, typer.Option("--fail-on-findings", help="exit 1 when violations exist")
    ] = False,
    project_dir: Annotated[
        Path, typer.Argument(help="project root (auto-discovers Terraform, plans, and gh-aw)")
    ] = Path("."),
    account_id: _AccountIdOption = None,
) -> None:
    """Scan IAM + gh-aw sources for escalations, OIDC risks, and governance gaps."""
    tf_dir, ghaw_dir, plan_json = _discover_project_inputs(
        project_dir, tf_dir, ghaw_dir, plan_json
    )
    rules, principals, workflows, lock_jobs, usages = _scan_state(
        rules_dir, tf_dir, iam_json, ghaw_dir, usage, plan_json, account_id
    )

    if not principals and not workflows:
        err.print(
            "[red]No principals or workflows found — "
            "pass --tf-dir / --iam-json / --ghaw-dir[/red]"
        )
        raise typer.Exit(code=2)

    with GraphActor(db) as actor:
        load_environment(actor, principals, rules, workflows, lock_jobs)
        counts = query_node_counts(actor)
        paths = query_escalation_paths(actor)

    t = Table(title="Scan Summary")
    t.add_column("Metric")
    t.add_column("Value")
    for k in ("Principal", "Rule", "Workflow"):
        t.add_row(k, str(counts.get(k, 0)))
    t.add_row("Attack paths", str(sum(len(path.rule_ids) for path in paths)))
    out.print(t)

    findings = _print_scan_tables(
        principals, workflows, lock_jobs, usages, rules, command="scan"
    )

    if findings or paths:
        out.print("[yellow]Findings detected.[/yellow]")
        if fail_on_findings:
            raise typer.Exit(code=1)
    else:
        out.print("[green]No violations found.[/green]")


@app.command()
def query(
    db_path: Annotated[
        Path,
        typer.Argument(exists=True, dir_okay=False, help="Path to an existing RelateDB .rl file"),
    ],
    cypher: Annotated[str, typer.Argument(help="Cypher 25 query")],
) -> None:
    """Run a read-only Cypher 25 query and output JSON rows."""
    try:
        with GraphActor(db_path, read_only=True) as actor:
            rows = actor.execute(cypher)
    except (relate.Error, OSError) as exc:
        typer.echo(f"RelateDB query failed: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(json.dumps(rows, indent=2, ensure_ascii=False))


# ---------------------------------------------------------------------------
# leastcut cut
# ---------------------------------------------------------------------------


@app.command()
def cut(
    tf_dir: Annotated[Path | None, typer.Option()] = None,
    iam_json: Annotated[Path | None, typer.Option()] = None,
    ghaw_dir: Annotated[Path | None, typer.Option()] = None,
    rules_dir: Annotated[Path, typer.Option()] = Path("data/rules/pathfinding"),
    usage: Annotated[Path | None, typer.Option(help="observed-usage JSONL")] = None,
    plan_json: Annotated[
        Path | None,
        typer.Option(help="terraform show -json plan file (resolved modules/resources)"),
    ] = None,
    strict: Annotated[
        bool,
        typer.Option("--strict/--no-strict", help="refuse to add permissions absent before the cut"),
    ] = True,
    out_dir: Annotated[
        Path | None, typer.Option(help="directory to write patched files")
    ] = None,
    pr_md: Annotated[
        Path | None, typer.Option(help="write PR Markdown to this path")
    ] = None,
    html: Annotated[
        Path | None, typer.Option(help="write HTML report to this path")
    ] = None,
    db: Annotated[str, typer.Option()] = ":memory:",
    project_dir: Annotated[
        Path, typer.Argument(help="project root (auto-discovers Terraform, plans, and gh-aw)")
    ] = Path("."),
    account_id: _AccountIdOption = None,
) -> None:
    """Run the full rollback-cut pipeline with a hard verification safety gate."""
    tf_dir, ghaw_dir, plan_json = _discover_project_inputs(
        project_dir, tf_dir, ghaw_dir, plan_json
    )
    rules, principals, workflows, lock_jobs, usages = _scan_state(
        rules_dir, tf_dir, iam_json, ghaw_dir, usage, plan_json, account_id
    )

    if not principals and not workflows:
        err.print(
            "[red]No principals or workflows found — "
            "pass --tf-dir / --iam-json / --ghaw-dir[/red]"
        )
        raise typer.Exit(code=2)

    try:
        resolved_usages, _ = normalize_usage_targets(
            usages, principals, workflows, strict=True
        )
    except ValueError as exc:
        err.print(f"[red]Strict usage matching failed: {exc}[/red]")
        raise typer.Exit(code=2) from exc

    attack_paths = find_attack_paths(
        principals, rules, workflows, now_iso=DEFAULT_NOW
    )

    cut_result = compute_rollback_cut(principals, rules, resolved_usages, workflows, strict=strict)
    report = verify_cut(
        cut_result,
        principals,
        rules,
        usages,
        original_workflows=workflows,
        strict_usage_matching=True,
    )

    if cut_result.unsatisfied_usages:
        err.print(
            "[yellow]Strict cut did not invent permissions. These observations "
            "were already denied in the source state:[/yellow]"
        )
        for warning in cut_result.unsatisfied_usages:
            err.print(f"[yellow]  • {warning}[/yellow]")

    if db != ":memory:":
        with GraphActor(db) as actor:
            init_schema(actor)
            load_environment(actor, principals, rules, workflows, lock_jobs)

    # ── SAFETY GATE: never write patched files on unverified cuts ──
    if not report.verified:
        failed = Table(title="Cut Result")
        failed.add_column("Metric")
        failed.add_column("Value")
        failed.add_row("Verification", "ROLLED BACK / NOT VERIFIED")
        failed.add_row("Strict mode", "enabled" if strict else "disabled")
        failed.add_row("Broken usages", str(len(report.broken_usages)))
        out.print(failed)
        err.print(
            "[red]SAFETY GATE: verify_cut returned verified=False — "
            "refusing to write patched files.[/red]"
        )
        if pr_md is not None:
            pr_md.parent.mkdir(parents=True, exist_ok=True)
            pr_md.write_text(
                render_pr_markdown(
                    principals,
                    rules,
                    workflows,
                    resolved_usages,
                    cut=cut_result,
                    report=report,
                    attack_paths=attack_paths,
                )
            )
        raise typer.Exit(code=1)

    original_files, relative_paths = _collect_source_files(tf_dir, ghaw_dir, iam_json)
    try:
        patches = generate_patches(cut_result, original_files, principals)
    except (TypeError, ValueError, KeyError) as exc:
        err.print(f"[red]Could not safely serialize the cut actions: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    if out_dir is not None:
        out_dir = Path(out_dir)
        if out_dir.exists() and any(out_dir.iterdir()):
            err.print(f"[red]Output directory must be empty: {out_dir}[/red]")
            raise typer.Exit(code=2)
        out_dir.mkdir(parents=True, exist_ok=True)
        if not original_files:
            err.print(
                "[red]No Terraform, gh-aw, or IAM JSON source files were available "
                "to emit and verify.[/red]"
            )
            raise typer.Exit(code=2)
        for src, original_text in original_files.items():
            dest = out_dir / relative_paths[src]
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(patches.get(src, original_text), encoding="utf-8")
        report = _verify_emitted_sources(
            out_dir,
            original_files,
            relative_paths,
            iam_json,
            rules,
            usages,
            principals,
            workflows,
            account_id,
        )
        if not report.verified:
            err.print(
                "[red]SAFETY GATE: emitted files failed re-parse verification; "
                "the output was written but is not verified.[/red]"
            )
            for reason in report.reasons:
                err.print(f"[red]  • {reason}[/red]")
        else:
            out.print(f"[green]Wrote and re-verified {len(patches)} patched file(s) to {out_dir}[/green]")

    t = Table(title="Cut Result")
    t.add_column("Metric")
    t.add_column("Value")
    t.add_row("Attack paths (pre-cut)", str(len(attack_paths)))
    t.add_row("Remaining paths", str(len(report.remaining_attack_paths)))
    t.add_row("Cut actions", str(len(cut_result.actions)))
    t.add_row("Total cost", f"{cut_result.total_cost:g}")
    t.add_row(
        "Verification",
        "verified" if report.verified else "ROLLED BACK / NOT VERIFIED",
    )
    t.add_row("Broken usages", str(len(report.broken_usages)))
    t.add_row("Strict mode", "enabled" if strict else "disabled")
    t.add_row("Unsatisfied pre-cut usage", str(len(cut_result.unsatisfied_usages)))
    out.print(t)

    if not report.verified:
        raise typer.Exit(code=1)

    if pr_md is not None:
        pr_md.parent.mkdir(parents=True, exist_ok=True)
        pr_md.write_text(
            render_pr_markdown(
                principals,
                rules,
                workflows,
                resolved_usages,
                cut=cut_result,
                report=report,
                patches=patches,
                attack_paths=attack_paths,
            )
        )
        out.print(f"[green]PR Markdown written to {pr_md}[/green]")

    if html is not None:
        html.parent.mkdir(parents=True, exist_ok=True)
        html.write_text(
            render_html_report(
                principals,
                rules,
                workflows,
                resolved_usages,
                cut=cut_result,
                report=report,
                attack_paths=attack_paths,
            )
        )
        out.print(f"[green]HTML report written to {html}[/green]")

    if patches:
        out.print(f"[green]{len(patches)} patch(es) generated.[/green]")


# ---------------------------------------------------------------------------
# leastcut verify
# ---------------------------------------------------------------------------


@app.command()
def verify(
    target: Annotated[
        Path | None, typer.Argument(help="patched directory, .rl graph, or omit when using --plan-json")
    ] = None,
    rules_dir: Annotated[Path, typer.Option()] = Path("data/rules/pathfinding"),
    usage: Annotated[Path | None, typer.Option()] = None,
    plan_json: Annotated[
        Path | None,
        typer.Option(help="terraform show -json plan file (resolved modules/resources)"),
    ] = None,
    account_id: _AccountIdOption = None,
) -> None:
    """Verify a patched target (or .rl graph): 0 escalations + 100% usage."""
    rules = _load_rules(rules_dir)
    usages = _load_usage(usage)
    if target is None and plan_json is None:
        err.print("[red]Pass a target directory/.rl graph or --plan-json.[/red]")
        raise typer.Exit(code=2)

    if plan_json is not None:
        principals, _ = parse_terraform_plan_json(Path(plan_json))
        workflows: list[WorkflowSpec] = []
        target = None
    else:
        target = Path(target)

    graph_paths = []
    if target is not None and target.suffix == ".rl":
        if not target.is_file():
            err.print(f"[red]Graph file not found: {target}[/red]")
            raise typer.Exit(code=2)
        if usage is None:
            with GraphActor(target, read_only=True) as actor:
                paths = query_escalation_paths(actor)
                counts = query_node_counts(actor)
            ok = len(paths) == 0
            t = Table(title="Graph Verification")
            t.add_column("Check")
            t.add_column("Result")
            t.add_row("Escalation paths", str(len(paths)) + (" ✅" if ok else " ❌"))
            t.add_row("Principals", str(counts.get("Principal", 0)))
            out.print(t)
            if not ok:
                raise typer.Exit(code=1)
            out.print("[green]Verified: 0 escalation paths.[/green]")
            return
        try:
            with GraphActor(target, read_only=True) as actor:
                principals, workflows = read_verification_sources(actor)
                graph_paths = query_escalation_paths(actor)
        except ValueError as exc:
            err.print(f"[red]Cannot verify observed usage: {exc}[/red]")
            raise typer.Exit(code=2) from exc
        if account_id is not None:
            for principal in principals:
                if principal.account_id_inferred:
                    parts = principal.arn.split(":", 5)
                    parts[4] = account_id
                    principal.arn = ":".join(parts)
                    principal.account_id_inferred = False
    elif plan_json is None:
        principals = []
        workflows = []
        if target is not None and target.is_dir():
            principals, _ = _parse_static_terraform(target, account_id)
            workflows, _ = _load_workflows(target, recursive=True)
            for json_path in sorted(target.rglob("*.json")):
                try:
                    document = json.loads(json_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError, UnicodeError):
                    continue
                if isinstance(document, dict) and any(
                    key in document
                    for key in ("UserDetailList", "RoleDetailList", "GroupDetailList")
                ):
                    parsed, _ = parse_iam_authorization_details(document)
                    principals.extend(parsed)
            principals = _merge_principal_sources(principals)
        else:
            principals, _ = _load_iam_json_file(target)
            workflows = []

    if not principals and not workflows:
        err.print("[red]No principals or workflows found in the verification target.[/red]")
        raise typer.Exit(code=2)

    try:
        normalize_usage_targets(usages, principals, workflows, strict=True)
    except ValueError as exc:
        err.print(f"[red]Strict usage matching failed: {exc}[/red]")
        raise typer.Exit(code=2) from exc

    report = verify_cut(
        CutResult(),
        principals,
        rules,
        usages,
        original_workflows=workflows,
        strict_usage_matching=True,
    )
    known_paths = {
        (tuple(path.path_nodes), rule)
        for path in report.remaining_attack_paths
        for rule in path.rule_ids
    }
    for path in graph_paths:
        if any((tuple(path.path_nodes), rule) not in known_paths for rule in path.rule_ids):
            report.remaining_attack_paths.append(path)
            report.reasons.append(f"Persisted escalation path: source={path.source}, rules={path.rule_ids}")
            report.verified = False
    finops_missing = [
        reason for reason in report.reasons if reason.startswith("FinOps:")
    ]

    t = Table(title="Verification")
    t.add_column("Check")
    t.add_column("Result")
    t.add_row("Principals", str(len(principals)))
    t.add_row(
        "Escalations",
        str(len(report.remaining_attack_paths))
        + (" ❌" if report.remaining_attack_paths else " ✅"),
    )
    t.add_row(
        "Broken usages",
        str(len(report.broken_usages)) + (" ❌" if report.broken_usages else " ✅"),
    )
    t.add_row(
        "Missing owner tags",
        str(len(finops_missing)) + (" ❌" if finops_missing else " ✅"),
    )
    out.print(t)

    if not report.verified:
        err.print("[red]Verification FAILED.[/red]")
        for reason in report.reasons:
            err.print(f"[red]  • {reason}[/red]")
        raise typer.Exit(code=1)
    out.print(
        "[green]Verified: 0 escalations, usages preserved, owner tags present.[/green]"
    )


# ---------------------------------------------------------------------------
# leastcut audit
# ---------------------------------------------------------------------------


@app.command()
def audit(
    ghaw_dir: Annotated[
        Path, typer.Option(help="gh-aw .md/.lock.yml directory")
    ] = Path("data/datasets/ghaw-samples"),
    tf_dir: Annotated[Path | None, typer.Option()] = None,
    iam_json: Annotated[Path | None, typer.Option()] = None,
    rules_dir: Annotated[Path, typer.Option()] = Path("data/rules/pathfinding"),
    usage: Annotated[
        Path | None, typer.Option(help="usage JSONL (tools/domains)")
    ] = None,
    fail_on_findings: Annotated[
        bool, typer.Option("--fail-on-findings")
    ] = False,
) -> None:
    """Audit gh-aw workflows + usage for token bloat and governance gaps."""
    rules, principals, workflows, lock_jobs, usages = _scan_state(
        rules_dir, tf_dir, iam_json, ghaw_dir, usage
    )

    if not workflows:
        err.print(f"[red]No gh-aw workflows found in {ghaw_dir}[/red]")
        raise typer.Exit(code=2)

    used_tools: dict[str, set] = {}
    used_domains: dict[str, set] = {}
    wf_ids = {w.id for w in workflows}
    for u in usages:
        if u.principal_or_workflow_id in wf_ids:
            used_tools.setdefault(u.principal_or_workflow_id, set()).update(
                u.tools_used
            )
            used_domains.setdefault(u.principal_or_workflow_id, set()).update(
                u.domains_used
            )

    t = Table(title="gh-aw Workflow Audit")
    t.add_column("Workflow")
    t.add_column("Toolsets")
    t.add_column("Bash")
    t.add_column("Network")
    t.add_column("id-token")
    findings = False
    for w in workflows:
        used_t = used_tools.get(w.id, set())
        bloated = [ts for ts in w.toolsets if ts not in used_t] if used_t else []
        used_d = used_domains.get(w.id, set())
        excess = [d for d in w.network_allowed if d not in used_d] if used_d else []
        if bloated or excess:
            findings = True
        bash = str(w.bash_allowed)
        if w.bash_allowed is True or (
            isinstance(w.bash_allowed, list) and "*" in w.bash_allowed
        ):
            bash += " ⚠️ wildcard"
        t.add_row(
            w.id,
            ", ".join(w.toolsets)
            + (f" (bloat: {', '.join(bloated)})" if bloated else ""),
            bash,
            ", ".join(w.network_allowed)
            + (f" (excess: {', '.join(excess)})" if excess else ""),
            "write" if w.id_token_write else "—",
        )
    out.print(t)

    escalations, oidc_findings, unpinned, missing_owner = _audit_findings(
        principals, workflows, lock_jobs, usages, rules
    )

    t = Table(title="Unpinned Actions")
    t.add_column("Workflow")
    t.add_column("Job")
    t.add_column("Ref")
    for wf, job, ref in unpinned:
        t.add_row(wf.id, job.job_id, ref)
    if not unpinned:
        t.add_row("—", "—", "all actions SHA-pinned ✅")
    out.print(t)

    if missing_owner:
        t = Table(title="Missing AI 'owner' Tags")
        t.add_column("Principal")
        for p in missing_owner:
            t.add_row(p.id)
        out.print(t)

    total = bool(findings or unpinned or missing_owner or escalations or oidc_findings)
    if total:
        out.print("[yellow]Audit findings detected.[/yellow]")
        if fail_on_findings:
            raise typer.Exit(code=1)
    else:
        out.print("[green]Audit clean.[/green]")


# ---------------------------------------------------------------------------
# leastcut bulk-scan
# ---------------------------------------------------------------------------


_SKIP_PROJECT_DIRS = {".git", ".terraform", ".venv", "venv", "node_modules", "vendor"}


def _has_direct_scan_sources(path: Path) -> bool:
    if any(path.glob("*.tf")) or (path / "plan.json").is_file():
        return True
    workflows = path / ".github" / "workflows"
    if workflows.is_dir() and any(workflows.glob("*.md")):
        return True
    return any(path.glob("*.md")) and any(path.glob("*.lock.yml"))


def _discover_project_roots(root: Path) -> list[Path]:
    """Find repo roots, stopping descent once a source project is identified."""
    root = root.resolve()
    found: list[Path] = []

    def walk(path: Path) -> None:
        if path.name in _SKIP_PROJECT_DIRS:
            return
        if path != root and (path / ".git").exists():
            found.append(path)
            return
        if _has_direct_scan_sources(path):
            found.append(path)
            return
        try:
            children = sorted(
                child for child in path.iterdir()
                if child.is_dir() and child.name not in _SKIP_PROJECT_DIRS
            )
        except OSError:
            return
        for child in children:
            walk(child)

    if (root / ".git").exists() or _has_direct_scan_sources(root):
        found.append(root)
    else:
        walk(root)
    return found


def _project_files(repo: Path) -> tuple[list[Path], list[Path], list[Path]]:
    """Return (plan JSONs, Terraform directories, gh-aw markdown files)."""
    plans: list[Path] = []
    tf_dirs: set[Path] = set()
    workflow_files: list[Path] = []
    for current, dirnames, filenames in os.walk(repo):
        dirnames[:] = sorted(name for name in dirnames if name not in _SKIP_PROJECT_DIRS)
        current_path = Path(current)
        for filename in filenames:
            path = current_path / filename
            if filename == "plan.json":
                plans.append(path)
            elif path.suffix == ".tf":
                tf_dirs.add(path.parent)
            elif path.suffix == ".md":
                parts = path.relative_to(repo).parts
                is_gh_aw = "gh-aw" in parts or (
                    ".github" in parts and "workflows" in parts
                )
                has_lock = path.with_suffix(".lock.yml").is_file()
                if is_gh_aw or has_lock:
                    workflow_files.append(path)
    return sorted(plans), sorted(tf_dirs), sorted(workflow_files)


def _bulk_scan_project(repo: Path, rules) -> dict[str, object]:
    plans, tf_dirs, workflow_paths = _project_files(repo)
    principals: list[IAMPrincipal] = []
    workflows: list[WorkflowSpec] = []
    lock_jobs: dict[str, list] = {}
    parse_errors = 0

    if plans:
        for plan in plans:
            try:
                planned, _ = parse_terraform_plan_json(plan)
                principals.extend(planned)
            except Exception as exc:  # noqa: BLE001 - report per-repo parse failures
                parse_errors += 1
                err.print(f"[yellow]{plan}: {exc}[/yellow]")
    else:
        for tf_dir in tf_dirs:
            try:
                parsed, _ = parse_terraform_dir(tf_dir, variables=_TF_VARS)
                principals.extend(parsed)
            except Exception as exc:  # noqa: BLE001 - report per-repo parse failures
                parse_errors += 1
                err.print(f"[yellow]{tf_dir}: {exc}[/yellow]")

    unique_principals: dict[str, IAMPrincipal] = {}
    for principal in principals:
        unique_principals.setdefault(principal.id, principal)
    principals = list(unique_principals.values())

    for md_path in workflow_paths:
        try:
            workflow = parse_ghaw_markdown(md_path)
            workflows.append(workflow)
            lock_path = md_path.with_suffix(".lock.yml")
            if lock_path.is_file():
                lock_jobs[workflow.id] = parse_ghaw_lock(lock_path)
        except Exception as exc:  # noqa: BLE001 - keep scanning sibling workflows
            parse_errors += 1
            err.print(f"[yellow]{md_path}: {exc}[/yellow]")

    attack_paths = find_attack_paths(principals, rules, workflows, now_iso=DEFAULT_NOW)
    escalations, oidc_findings, unpinned, missing_owner = _audit_findings(
        principals, workflows, lock_jobs, [], rules
    )
    # OIDC risks and escalation pairs are separate columns; escalations are
    # represented by path count in the table.
    _ = escalations
    return {
        "repo": repo.name if repo.name else str(repo),
        "path": str(repo),
        "principals": len(principals),
        "workflows": len(workflows),
        "pre_cut_paths": len(attack_paths),
        "oidc_risks": len(oidc_findings),
        "unpinned_actions": len(unpinned),
        "finops_missing_owners": len(missing_owner),
        "parse_errors": parse_errors,
    }


@app.command("bulk-scan")
def bulk_scan(
    root_dir: Annotated[Path, typer.Argument(help="root containing repositories/projects")],
    rules_dir: Annotated[Path, typer.Option(help="pathfinding.cloud rules directory")] = Path("data/rules/pathfinding"),
    json_out: Annotated[Path | None, typer.Option("--json-out", help="write machine-readable scan results")] = None,
    fail_on_findings: Annotated[bool, typer.Option("--fail-on-findings", help="exit 1 if any findings or parse errors exist")] = False,
) -> None:
    """Scan Terraform/plan JSON and gh-aw sources across multiple projects."""
    root = Path(root_dir)
    if not root.is_dir():
        err.print(f"[red]Project root is not a directory: {root}[/red]")
        raise typer.Exit(code=2)
    rules = _load_rules(Path(rules_dir))
    repos = _discover_project_roots(root)
    rows = [_bulk_scan_project(repo, rules) for repo in repos]

    table = Table(title="Multi-Repository Security Scan")
    for column in (
        "Repo", "Principals", "Workflows", "Pre-Cut Paths", "OIDC Risks",
        "Unpinned Actions", "FinOps Missing Owners", "Parse Errors",
    ):
        table.add_column(column)
    for row in rows:
        table.add_row(
            str(row["repo"]), str(row["principals"]), str(row["workflows"]),
            str(row["pre_cut_paths"]), str(row["oidc_risks"]),
            str(row["unpinned_actions"]), str(row["finops_missing_owners"]),
            str(row["parse_errors"]),
        )
    if not rows:
        table.add_row("No projects found", "0", "0", "0", "0", "0", "0", "0")
    out.print(table)

    if json_out is not None:
        target = Path(json_out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
        out.print(f"[green]JSON results written to {target}[/green]")

    findings = any(
        int(row[key]) > 0
        for row in rows
        for key in ("pre_cut_paths", "oidc_risks", "unpinned_actions", "finops_missing_owners", "parse_errors")
    )
    if findings and fail_on_findings:
        raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# leastcut serve
# ---------------------------------------------------------------------------


@app.command()
def serve(
    tf_dir: Annotated[Path | None, typer.Option(help="Terraform directory")] = None,
    ghaw_dir: Annotated[Path | None, typer.Option(help="gh-aw directory")] = None,
    rules_dir: Annotated[Path, typer.Option()] = Path("data/rules/pathfinding"),
    usage: Annotated[Path | None, typer.Option(help="observed-usage JSONL")] = None,
    plan_json: Annotated[
        Path | None,
        typer.Option(help="terraform show -json plan file (resolved modules/resources)"),
    ] = None,
    db: Annotated[
        str,
        typer.Option(help="RelateDB path (:memory: or a .rl file to persist)"),
    ] = ":memory:",
    host: Annotated[str, typer.Option(help="bind host")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="bind port")] = 8000,
    project_dir: Annotated[
        Path, typer.Argument(help="project root (auto-discovers Terraform, plans, and gh-aw)")
    ] = Path("."),
) -> None:
    """Serve the interactive web explorer (offline, zero-CDN)."""
    import uvicorn

    from leastcut.web.server import create_app

    tf_dir, ghaw_dir, plan_json = _discover_project_inputs(
        project_dir, tf_dir, ghaw_dir, plan_json
    )
    if usage is not None:
        _load_usage(usage)
    rules_path = _resolve_rules_dir(Path(rules_dir))

    web_app = create_app(
        tf_dir=str(tf_dir) if tf_dir else None,
        ghaw_dir=str(ghaw_dir) if ghaw_dir else None,
        rules_dir=str(rules_path),
        usage=str(usage) if usage else None,
        db=db,
        plan_json=str(plan_json) if plan_json else None,
    )
    out.print(
        f"[green]LeastCut explorer on http://{host}:{port} "
        f"(db: {db})[/green]"
    )
    uvicorn.run(web_app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    app()
