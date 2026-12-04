"""
GitHub PR review Markdown report for LeastCut.

render_pr_markdown(...) -> str

Sections:
  1. Blast-Radius Summary (principals/workflows scanned, paths before/after,
     verification status, cut cost)
  2. Cloud IAM Escalations Severed (rule IDs, categories, chain types)
  3. gh-aw Token-Efficiency & Least-Privilege Reductions
  4. FinOps & AI Governance (owner tags)
  5. Safety Warnings (synthesized grants, unverified cut)
  6. Collapsible Patch Diffs
"""

from __future__ import annotations

import html
import re
from pathlib import Path

from leastcut.evaluator.iam_eval import evaluate_action
from leastcut.models import (
    AttackPath,
    CutResult,
    EscalationRule,
    EvalRequest,
    IAMPrincipal,
    ObservedUsage,
    VerificationReport,
    WorkflowSpec,
)

_MAX_DIFF_CHARS = 4000


def _md_text(value: object) -> str:
    """Escape untrusted text before placing it in Markdown prose."""
    text = html.escape(str(value), quote=False)
    text = text.replace("\r", " ").replace("\n", " ")
    return re.sub(
        r"([\\`*_{}\[\]()#+\-.!|>])",
        lambda match: "\\" + match.group(1),
        text,
    )


def _md_code(value: object) -> str:
    """Render untrusted text in a safe inline code span."""
    text = html.escape(str(value).replace("\r", " ").replace("\n", " "), quote=False)
    longest = max((len(match.group()) for match in re.finditer(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    padding = " " if text.startswith(("`", " ")) or text.endswith(("`", " ")) else ""
    return f"{fence}{padding}{text}{padding}{fence}"


def _md_fence(text: str) -> str:
    """Choose a fenced-code delimiter that cannot occur in the patch body."""
    longest = max((len(match.group()) for match in re.finditer(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def _synthesized_grants(
    principals: list[IAMPrincipal],
    usage: list[ObservedUsage],
) -> list[tuple[str, str, str]]:
    """Observed-usage permissions that were NOT allowed before the cut."""
    p_map = {p.id: p for p in principals}
    out: list[tuple[str, str, str]] = []
    for u in usage:
        p = p_map.get(u.principal_or_workflow_id)
        if p is None:
            continue
        for action, resource in u.iam_calls:
            req = EvalRequest(principal_id=p.id, action=action, resource=resource)
            decision = evaluate_action(p, req)
            if not decision.allowed:
                out.append((p.id, action, resource))
    return out


def _patch_language(path: Path) -> str:
    return {".tf": "hcl", ".md": "markdown", ".json": "json"}.get(
        path.suffix.lower(), "text"
    )


def _truncate(text: str) -> str:
    if len(text) <= _MAX_DIFF_CHARS:
        return text
    return (
        text[:_MAX_DIFF_CHARS]
        + f"\n\n… (truncated, {len(text) - _MAX_DIFF_CHARS} more characters)"
    )


def render_pr_markdown(
    principals: list[IAMPrincipal],
    rules: list[EscalationRule],
    workflows: list[WorkflowSpec] | None = None,
    usage: list[ObservedUsage] | None = None,
    cut: CutResult | None = None,
    report: VerificationReport | None = None,
    patches: dict[Path, str] | None = None,
    attack_paths: list[AttackPath] | None = None,
) -> str:
    """
    Render a GitHub PR review Markdown summary.

    Args:
        principals: the scanned IAM principals (pre-cut state).
        rules: the escalation rule library.
        workflows: the scanned gh-aw workflows.
        usage: observed usage records.
        cut: the computed CutResult (None for scan-only reports).
        report: the verify_cut report (None for scan-only reports).
        patches: file patches from generate_patches.
        attack_paths: pre-cut attack paths (for the before/after counts).
    """
    wfs = list(workflows or [])
    usages = list(usage or [])
    paths = list(attack_paths or [])

    rule_map = {r.id: r for r in rules}
    remaining = list(report.remaining_attack_paths) if report is not None else []
    verified = bool(report.verified) if report is not None else None

    lines: list[str] = []
    lines.append("# LeastCut — Least-Privilege Review")
    lines.append("")

    # ── 1. Blast-Radius Summary ─────────────────────────────────────────
    lines.append("## Blast-Radius Summary")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|---|---|")
    lines.append(f"| IAM principals scanned | {len(principals)} |")
    lines.append(f"| Escalation rules loaded | {len(rules)} |")
    lines.append(f"| gh-aw workflows scanned | {len(wfs)} |")
    lines.append(f"| Attack paths before cut | {len(paths)} |")
    lines.append(
        f"| Attack paths after cut | {len(remaining) if cut is not None else '—'} |"
    )
    if report is not None:
        status = "✅ verified" if verified else "⚠️ rolled back / NOT verified"
        lines.append(f"| Verification status | {status} |")
    if cut is not None:
        lines.append(f"| Total cut cost | {cut.total_cost:g} |")
        lines.append(f"| Cut actions | {len(cut.actions)} |")
    lines.append("")

    if report is not None and not verified:
        lines.append(
            "> **⚠️ SAFETY GATE TRIPPED — this cut was NOT verified.** "
            "Patched files must not be merged: an escalation path survives "
            "or an observed usage would break. See the findings below."
        )
        lines.append("")

    # ── 2. Escalations Severed ───────────────────────────────────────────
    direct_ids = sorted({p.target for p in paths if p.path_type != "cross-plane"})
    cross_ids = sorted({p.target for p in paths if p.path_type == "cross-plane"})
    lines.append("## Cloud IAM Escalations Severed")
    lines.append("")
    if not paths and cut is None:
        lines.append("_No active escalation paths found._")
        lines.append("")
    else:
        chains = sorted({p.path_type for p in paths})
        lines.append(
            f"{len(paths)} active attack path(s) across "
            f"{len({p.source for p in paths})} source principal(s)/workflow(s), "
            f"covering {len({p.target for p in paths})} distinct escalation rules "
            f"(chain types: {', '.join(chains) if chains else 'none'})."
        )
        lines.append("")
        if direct_ids:
            lines.append("**Direct / multi-hop IAM rules:**")
            lines.append("")
            for rid in direct_ids:
                r = rule_map.get(rid)
                cat = _md_text(r.category) if r else "?"
                name = _md_text(r.name) if r else _md_text(rid)
                lines.append(f"- {_md_code(rid)} — {name} _(category: {cat})_")
            lines.append("")
        if cross_ids:
            lines.append("**OIDC cross-plane rules (workflow → role → rule):**")
            lines.append("")
            for rid in cross_ids:
                lines.append(f"- {_md_code(rid)}")
            lines.append("")
        if cut is not None:
            lines.append(
                f"Post-cut verification reports **{len(remaining)}** remaining "
                f"attack path(s)."
            )
            lines.append("")
            if remaining:
                for p in remaining[:10]:
                    lines.append(f"- ⚠️ {_md_code(p.source)} → {_md_code(p.target)}")
                lines.append("")

    # ── 3. gh-aw reductions ─────────────────────────────────────────────
    lines.append("## Agentic Workflow (gh-aw) Token-Efficiency Reductions")
    lines.append("")
    trim_toolsets = [a for a in (cut.actions if cut else []) if a.action_type == "trim_toolset"]
    trim_domains = [a for a in (cut.actions if cut else []) if a.action_type == "trim_domain"]
    if not wfs:
        lines.append("_No gh-aw workflows scanned._")
        lines.append("")
    else:
        wildcard_bash = [
            w for w in wfs
            if w.bash_allowed is True
            or (isinstance(w.bash_allowed, list) and "*" in w.bash_allowed)
        ]
        token_writers = [w for w in wfs if w.id_token_write]
        lines.append(
            f"{len(wfs)} workflow(s) scanned: "
            f"{len(wildcard_bash)} with wildcard bash, "
            f"{len(token_writers)} able to mint OIDC tokens "
            "(id-token: write)."
        )
        lines.append("")
        if trim_toolsets:
            lines.append("**Trimmed MCP toolsets:**")
            lines.append("")
            for a in trim_toolsets:
                lines.append(
                    f"- {_md_code(a.target_id)}: removed toolset "
                    f"{_md_code(a.details.get('toolset'))}"
                )
            lines.append("")
        if trim_domains:
            lines.append("**Trimmed network domains:**")
            lines.append("")
            for a in trim_domains:
                lines.append(
                    f"- {_md_code(a.target_id)}: removed domain "
                    f"{_md_code(a.details.get('domain'))}"
                )
            lines.append("")
        if not trim_toolsets and not trim_domains:
            lines.append("_No toolset or domain reductions required._")
            lines.append("")

    # ── 4. FinOps ───────────────────────────────────────────────────────
    lines.append("## FinOps & AI Governance")
    lines.append("")
    owner_actions = [
        a for a in (cut.actions if cut else []) if a.action_type == "add_owner_tag"
    ]
    if owner_actions:
        lines.append(
            f"{len(owner_actions)} principal(s) invoke Bedrock/AgentCore without "
            "a valid `owner` email tag — `add_owner_tag` action(s) applied:"
        )
        lines.append("")
        for a in owner_actions:
            lines.append(
                f"- {_md_code(a.target_id)} → owner {_md_code(a.details.get('owner'))}"
            )
        lines.append("")
    else:
        lines.append("_No missing AI `owner` tags detected._")
        lines.append("")

    # ── 5. Safety warnings ───────────────────────────────────────────────
    lines.append("## Safety Warnings")
    lines.append("")
    synth = _synthesized_grants(principals, usages)
    warned = False
    if synth:
        warned = True
        lines.append(
            "> **ℹ️ Synthesized grants:** the rollback cut grants the following "
            "observed-usage permissions that were **not present in the original "
            "policies** (they are scoped to the observed resources, but were "
            "newly granted rather than narrowed):"
        )
        lines.append("")
        for principal_id, action, resource in synth[:20]:
            lines.append(
                f"- {_md_code(principal_id)}: {_md_code(action)} on {_md_code(resource)}"
            )
        lines.append("")
    if report is not None and not verified:
        warned = True
        lines.append(
            "> **⚠️ Unverified cut:** `verify_cut` returned "
            "`verified=False` — do NOT apply these patches."
        )
        lines.append("")
        if report.broken_usages:
            lines.append("Broken usages:")
            lines.append("")
            for b in report.broken_usages[:10]:
                lines.append(f"- {_md_text(b)}")
            lines.append("")
    if not warned:
        lines.append("_None. No usage was synthesized and the cut is verified._")
        lines.append("")

    # ── 6. Patch diffs ───────────────────────────────────────────────────
    if patches:
        lines.append("## Patches")
        lines.append("")
        for path, text in sorted(patches.items(), key=lambda kv: str(kv[0])):
            lang = _patch_language(Path(path))
            lines.append(f"<details><summary>{_md_code(Path(path).name)}</summary>")
            lines.append("")
            patch_text = _truncate(text)
            fence = _md_fence(patch_text)
            lines.append(f"{fence}{lang}")
            lines.append(patch_text)
            lines.append(fence)
            lines.append("</details>")
            lines.append("")

    return "\n".join(lines)
