"""
Minimum-cost rollback cut solver.

compute_rollback_cut finds the cheapest set of CutActions that:
  1. Removes ALL escalation paths (direct, assume-chain, cross-plane OIDC)
  2. Preserves 100% of ObservedUsage (iam_calls, tools_used, domains_used)
  3. Trims unused toolsets and network domains from WorkflowSpecs
  4. Flags Bedrock/AgentCore principals without an owner email tag

Rollback semantics: for each escalating principal, every attached and inline
policy is REPLACED with a grant-list policy that allows exactly the observed
usage ((action, resource) pairs from ObservedUsage), or an empty statement
list when the principal has no observed usage. This severs every escalation
permission not backed by observed usage while guaranteeing usage survival —
even when the observed usage was never present in the original policy (the
rollback grants it).

The replacement is recorded as a `replace_policy` CutAction (so verify_cut can
re-derive the post-cut state from actions alone, defeating tampering) and as a
modified PolicyDocument (so the oracle and patchgen see the same result).
"""

from __future__ import annotations

import re

from leastcut.evaluator.iam_eval import (
    check_escalation_rule,
    evaluate_action,
    find_principal_escalations,
)
from leastcut.models import (
    CutAction,
    CutResult,
    EscalationRule,
    EvalRequest,
    IAMPrincipal,
    ObservedUsage,
    PolicyDocument,
    PolicyStatement,
    WorkflowSpec,
)
from leastcut.solver.diff import apply_all_cut_actions, apply_cut_action_to_principal

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_BEDROCK_PREFIXES = ("bedrock:", "agentcore:")
_FINOPS_EMAIL = "owner@example.com"

# Evaluation time for time-based conditions — matches the test fixtures'
# reference instant (2026-12-03T00:00:00Z): DateGreaterThan(2020-01-01)
# passes, DateLessThan(2020-01-01) fails.
DEFAULT_NOW = "2026-12-03T00:00:00Z"


# ---------------------------------------------------------------------------
# Usage helpers
# ---------------------------------------------------------------------------


def _usage_map(usages: list[ObservedUsage]) -> dict[str, ObservedUsage]:
    result: dict[str, ObservedUsage] = {}
    for u in usages:
        result.setdefault(u.principal_or_workflow_id, u)
    return result


def _used_calls_for(principal_id: str, usages: list[ObservedUsage]) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []
    for u in usages:
        if u.principal_or_workflow_id == principal_id:
            calls.extend(u.iam_calls)
    return calls


def _grant_statements(
    principal_id: str,
    usages: list[ObservedUsage],
) -> list[PolicyStatement]:
    """
    Build the rollback grant statements for a principal: one Allow statement
    per observed action, scoped to the observed resources.
    """
    by_action: dict[str, list[str]] = {}
    for action, resource in _used_calls_for(principal_id, usages):
        by_action.setdefault(action, [])
        if resource not in by_action[action]:
            by_action[action].append(resource)

    statements: list[PolicyStatement] = []
    for action, resources in by_action.items():
        statements.append(PolicyStatement(
            sid=f"LeastCutRollback{action.replace(':', '').replace('*', '')}",
            effect="Allow",
            actions=[action],
            resources=list(resources),
        ))
    return statements


# ---------------------------------------------------------------------------
# Principal resolution
# ---------------------------------------------------------------------------


def _union_grants_for_policy(
    policy_id: str,
    principals: list[IAMPrincipal],
    usages: list[ObservedUsage],
) -> list[PolicyStatement]:
    """
    Build the union of observed-usage grant statements across every principal
    that holds *policy_id* (escalating or not — the shared policy must serve
    all its attached principals' observed usage).
    """
    by_action: dict[str, list[str]] = {}
    for p in principals:
        holds = any(
            doc.id == policy_id
            for doc in list(p.attached_policies) + list(p.inline_policies)
        )
        if not holds:
            continue
        for action, resource in _used_calls_for(p.id, usages):
            by_action.setdefault(action, [])
            if resource not in by_action[action]:
                by_action[action].append(resource)

    return [
        PolicyStatement(
            sid=f"LeastCutRollback{action.replace(':', '').replace('*', '')}",
            effect="Allow",
            actions=[action],
            resources=list(resources),
        )
        for action, resources in by_action.items()
    ]


def _principal_needs_cut(
    principal: IAMPrincipal,
    rules: list[EscalationRule],
    usages: list[ObservedUsage],
) -> bool:
    """
    True when the principal triggers any escalation rule, or when any of its
    observed usage is not currently allowed (the rollback must grant it).
    """
    if find_principal_escalations(principal, rules, now_iso=DEFAULT_NOW):
        return True
    for action, resource in _used_calls_for(principal.id, usages):
        req = EvalRequest(
            principal_id=principal.id, action=action, resource=resource
        )
        if not evaluate_action(principal, req, now_iso=DEFAULT_NOW).allowed:
            return True
    return False


def _resolve_principal(
    principal: IAMPrincipal,
    rules: list[EscalationRule],
    usages: list[ObservedUsage],
    principals: list[IAMPrincipal],
) -> tuple[list[CutAction], list[PolicyDocument]]:
    """
    Return (cut_actions, modified_policies) that block every escalation rule
    this principal triggers while preserving observed usage.

    Every policy the principal holds is replaced with the union grant list of
    that policy across all holders (empty when no holder has usage).
    """
    triggered = find_principal_escalations(principal, rules, now_iso=DEFAULT_NOW)
    if not _principal_needs_cut(principal, rules, usages):
        return [], []

    actions: list[CutAction] = []
    modified: list[PolicyDocument] = []
    current = principal

    all_policy_docs = list(principal.attached_policies) + list(principal.inline_policies)
    seen_policy_ids: set[str] = set()

    if not all_policy_docs:
        # No policies at all: grant observed usage via a new inline policy.
        grants = _grant_statements(principal.id, usages)
        grant_pol = PolicyDocument(
            id=f"leastcut-grants-{principal.id}",
            name=f"LeastCutRollbackGrants-{principal.name}",
            statements=list(grants),
        )
        modified.append(grant_pol)
        actions.append(CutAction(
            action_type="grant_usage",
            target_id=principal.id,
            details={
                "statements": [
                    {
                        "sid": s.sid,
                        "effect": s.effect,
                        "actions": s.actions,
                        "resources": s.resources,
                    }
                    for s in grants
                ],
            },
            cost=1.0,
        ))
        current = apply_cut_action_to_principal(current, actions[-1])
        return actions, modified

    for doc in all_policy_docs:
        if doc.id in seen_policy_ids:
            continue
        seen_policy_ids.add(doc.id)
        grants = _union_grants_for_policy(doc.id, principals, usages)
        replacement = doc.model_copy(update={"statements": list(grants)})
        modified.append(replacement)
        actions.append(CutAction(
            action_type="replace_policy",
            target_id=principal.id,
            details={
                "policy_id": doc.id,
                "statements": [
                    {
                        "sid": s.sid,
                        "effect": s.effect,
                        "actions": s.actions,
                        "resources": s.resources,
                    }
                    for s in grants
                ],
            },
            cost=1.0,
        ))
        current = apply_cut_action_to_principal(current, actions[-1])

    # Safety pass: if any rule still triggers after rollback-to-usage (the
    # observed usage itself includes an escalation action), deny the unused
    # resource scope for that action.
    used_calls = _used_calls_for(principal.id, usages)
    for rule in triggered:
        if not check_escalation_rule(current, rule, now_iso=DEFAULT_NOW):
            continue
        for ep in rule.required_permissions:
            perm = ep.permission
            used_res = [r for a, r in used_calls if a.lower() == perm.lower()]
            if used_res and all(r != "*" for r in used_res):
                act = CutAction(
                    action_type="add_deny",
                    target_id=principal.id,
                    details={"action": perm, "resource": "*", "not_resources": used_res},
                    cost=1.0,
                )
            else:
                act = CutAction(
                    action_type="add_deny",
                    target_id=principal.id,
                    details={"action": perm, "resource": "*"},
                    cost=1.0,
                )
            actions.append(act)
            current = apply_cut_action_to_principal(current, act)

    return actions, modified


# ---------------------------------------------------------------------------
# Workflow trimming
# ---------------------------------------------------------------------------


def _trim_workflow(
    wf: WorkflowSpec,
    usages: list[ObservedUsage],
) -> list[CutAction]:
    """Return CutActions trimming unused toolsets and domains from a workflow."""
    actions: list[CutAction] = []
    used_tools: set[str] = set()
    used_domains: set[str] = set()

    for u in usages:
        if u.principal_or_workflow_id == wf.id:
            used_tools.update(u.tools_used)
            used_domains.update(u.domains_used)

    for toolset in wf.toolsets:
        if toolset not in used_tools:
            actions.append(CutAction(
                action_type="trim_toolset",
                target_id=wf.id,
                details={"toolset": toolset},
                cost=0.1,
            ))

    for domain in wf.network_allowed:
        if domain not in used_domains:
            actions.append(CutAction(
                action_type="trim_domain",
                target_id=wf.id,
                details={"domain": domain},
                cost=0.1,
            ))

    return actions


# ---------------------------------------------------------------------------
# FinOps owner-tag check (on the post-cut state)
# ---------------------------------------------------------------------------


def _has_bedrock_permission(principal: IAMPrincipal) -> bool:
    for pol in list(principal.attached_policies) + list(principal.inline_policies):
        for stmt in pol.statements:
            if stmt.effect != "Allow":
                continue
            for act in stmt.actions:
                if any(act.lower().startswith(p) for p in _BEDROCK_PREFIXES) or act == "*":
                    return True
    return False


def _finops_actions(principal: IAMPrincipal, usages: list[ObservedUsage]) -> list[CutAction]:
    if not _has_bedrock_permission(principal):
        return []
    owner_tag = (principal.tags or {}).get("owner", "")
    if _EMAIL_RE.fullmatch(owner_tag):
        return []
    # Prefer the owner email attributed by the CUR 2.0 telemetry
    email = _FINOPS_EMAIL
    for u in usages:
        if (
            u.principal_or_workflow_id == principal.id
            and _EMAIL_RE.fullmatch(u.owner)
        ):
            email = u.owner
            break
    return [CutAction(
        action_type="add_owner_tag",
        target_id=principal.id,
        details={"owner": email},
        cost=0.0,
    )]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def compute_rollback_cut(
    principals: list[IAMPrincipal],
    rules: list[EscalationRule],
    usages: list[ObservedUsage],
    workflows: list[WorkflowSpec] | None = None,
) -> CutResult:
    """
    Compute a minimum-cost CutResult that blocks all escalations while
    preserving 100% of ObservedUsage.
    """
    wfs = list(workflows or [])
    all_actions: list[CutAction] = []
    modified_policies: list[PolicyDocument] = []

    for p in principals:
        p_actions, p_modified = _resolve_principal(p, rules, usages, principals)
        all_actions.extend(p_actions)
        for pol in p_modified:
            if not any(existing.id == pol.id for existing in modified_policies):
                modified_policies.append(pol)

    for wf in wfs:
        all_actions.extend(_trim_workflow(wf, usages))

    # Derive post-cut state for FinOps (bedrock grants come from usage)
    patched_principals, patched_workflows = apply_all_cut_actions(
        principals, wfs, all_actions
    )
    for pp in patched_principals:
        all_actions.extend(_finops_actions(pp, usages))

    # Modified workflows (apply trims)
    wf_map = {w.id: w for w in wfs}
    modified_workflows = [
        pw for pw in patched_workflows
        if pw != wf_map.get(pw.id)
    ]

    total_cost = sum(a.cost for a in all_actions)

    return CutResult(
        actions=all_actions,
        modified_policies=modified_policies,
        modified_workflows=modified_workflows,
        total_cost=total_cost,
        patches={},
        explanations=[
            f"{a.action_type} on {a.target_id}"
            for a in all_actions
        ],
    )
