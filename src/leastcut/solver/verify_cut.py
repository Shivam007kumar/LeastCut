"""
Cut verification: confirms a CutResult is both sound and usage-preserving.

ANTI-TAMPER RULE: the escalation check ALWAYS re-applies cut.actions onto a
fresh copy of original_principals to derive the post-cut state. It NEVER
trusts the pre-baked cut.modified_policies for escalation — dropping or
emptying cut.actions (adversarial mutant) must be detected even when
modified_policies are intact.

The usage-preservation and FinOps checks use the modified_policies-replaced
state (oracle-compatible: the oracle verifies usage the same way), so an
over-aggressive modified_policies that denies an observed action is caught.
When modified_policies is empty (mutant), the action-applied state is used
instead — an empty mutant then fails on both escalation and usage.
"""

from __future__ import annotations

import re

from leastcut.evaluator.iam_eval import check_escalation_rule, evaluate_action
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
from leastcut.solver.diff import apply_all_cut_actions
from leastcut.solver.rollback_cut import DEFAULT_NOW

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_BEDROCK_PREFIXES = ("bedrock:", "agentcore:")


def _has_bedrock_permission(principal: IAMPrincipal) -> bool:
    for pol in list(principal.attached_policies) + list(principal.inline_policies):
        for stmt in pol.statements:
            if stmt.effect != "Allow":
                continue
            for act in stmt.actions:
                if any(act.lower().startswith(p) for p in _BEDROCK_PREFIXES) or act == "*":
                    return True
    return False


def verify_cut(
    cut: CutResult,
    original_principals: list[IAMPrincipal],
    rules: list[EscalationRule],
    usages: list[ObservedUsage],
    original_workflows: list[WorkflowSpec] | None = None,
) -> VerificationReport:
    """
    Verify a CutResult is sound (0 escalations) and usage-preserving.
    """
    wfs = list(original_workflows or [])

    # ── State A: action-applied (anti-tamper) ─────────────────────────────
    action_principals, action_workflows = apply_all_cut_actions(
        original_principals, wfs, cut.actions
    )

    # ── State B: modified_policies-replaced (oracle-compatible) ───────────
    if cut.modified_policies:
        modified_policy_map = {pol.id: pol for pol in cut.modified_policies}
        usage_principals = []
        for p in original_principals:
            new_attached = [
                modified_policy_map.get(pol.id, pol)
                for pol in p.attached_policies
            ]
            new_inline = [
                modified_policy_map.get(pol.id, pol)
                for pol in p.inline_policies
            ]
            # Attach LeastCut grant policies (usage fulfillment for
            # principals that had no policies of their own).
            grant_pol = modified_policy_map.get(f"leastcut-grants-{p.id}")
            if grant_pol is not None:
                new_inline = list(new_inline) + [grant_pol]
            usage_principals.append(
                p.model_copy(update={
                    "attached_policies": new_attached,
                    "inline_policies": new_inline,
                })
            )
    else:
        usage_principals = action_principals

    if cut.modified_workflows:
        modified_wf_map = {wf.id: wf for wf in cut.modified_workflows}
        usage_workflows = [
            modified_wf_map.get(wf.id, wf) for wf in wfs
        ]
    else:
        usage_workflows = action_workflows

    reasons: list[str] = []
    remaining_paths: list[AttackPath] = []
    broken: list[str] = []

    # ── Escalation check (action-applied state) ───────────────────────────
    for p in action_principals:
        for r in rules:
            if check_escalation_rule(p, r, now_iso=DEFAULT_NOW):
                reasons.append(
                    f"Escalation survived cut: principal={p.id}, rule={r.id}"
                )
                remaining_paths.append(AttackPath(
                    source=p.id,
                    target=r.id,
                    hops=1,
                    path_nodes=[p.id],
                    path_type="direct",
                    rule_ids=[r.id],
                ))

    # ── Usage check (modified-policies state) ─────────────────────────────
    p_map = {p.id: p for p in usage_principals}
    wf_map = {w.id: w for w in usage_workflows}

    for usage in usages:
        p = p_map.get(usage.principal_or_workflow_id)
        if p is not None:
            for action, resource in usage.iam_calls:
                req = EvalRequest(
                    principal_id=p.id, action=action, resource=resource
                )
                decision = evaluate_action(p, req)
                if not decision.allowed:
                    msg = (
                        f"Usage broken: principal={p.id}, "
                        f"action={action}, resource={resource}"
                    )
                    broken.append(msg)
                    reasons.append(msg)

        wf = wf_map.get(usage.principal_or_workflow_id)
        if wf is not None:
            for tool in usage.tools_used:
                covered = tool in wf.toolsets or (
                    wf.bash_allowed is True
                    or (isinstance(wf.bash_allowed, list) and "*" in wf.bash_allowed)
                )
                if not covered:
                    msg = (
                        f"Workflow usage broken: wf={wf.id}, tool={tool} "
                        f"not in toolsets={wf.toolsets} and bash_allowed={wf.bash_allowed}"
                    )
                    broken.append(msg)
                    reasons.append(msg)
            for domain in usage.domains_used:
                if domain not in wf.network_allowed:
                    msg = (
                        f"Workflow usage broken: wf={wf.id}, domain={domain} "
                        f"not in network_allowed={wf.network_allowed}"
                    )
                    broken.append(msg)
                    reasons.append(msg)

    # ── FinOps owner-tag check (usage state) ──────────────────────────────
    add_owner_tag_targets = {
        a.target_id: a
        for a in (cut.actions or [])
        if a.action_type == "add_owner_tag"
    }
    for p in usage_principals:
        if not _has_bedrock_permission(p):
            continue
        owner_tag = (p.tags or {}).get("owner", "")
        has_valid_tag = bool(_EMAIL_RE.fullmatch(owner_tag))
        has_cut_action = p.id in add_owner_tag_targets
        email_in_cut = (
            bool(_EMAIL_RE.fullmatch(
                str(add_owner_tag_targets[p.id].details.get("owner", ""))
            ))
            if has_cut_action
            else False
        )
        if not (has_valid_tag or email_in_cut):
            msg = (
                f"FinOps: principal={p.id} invokes Bedrock/AgentCore but has no valid "
                f"owner email tag and no add_owner_tag CutAction with a valid email"
            )
            broken.append(msg)
            reasons.append(msg)

    verified = len(reasons) == 0
    rolled_back = not verified

    return VerificationReport(
        verified=verified,
        remaining_attack_paths=remaining_paths,
        broken_usages=broken,
        reasons=reasons,
        rolled_back=rolled_back,
    )
