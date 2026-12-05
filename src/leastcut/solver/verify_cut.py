"""Verify cuts from one canonical state derived by applying their actions."""

from __future__ import annotations

import re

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
from leastcut.parsers.usage import normalize_usage_targets
from leastcut.solver.diff import apply_all_cut_actions
from leastcut.solver.pathfinder import find_attack_paths
from leastcut.solver.rollback_cut import DEFAULT_NOW

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_BEDROCK_PREFIXES = ("bedrock:", "agentcore:")


def _has_bedrock_permission(principal: IAMPrincipal) -> bool:
    for policy in principal.attached_policies + principal.inline_policies:
        for statement in policy.statements:
            if statement.effect != "Allow":
                continue
            if any(
                action == "*" or action.lower().startswith(_BEDROCK_PREFIXES)
                for action in statement.actions
            ):
                return True
    return False


def _policy_map(principals: list[IAMPrincipal]):
    return {
        policy.id: policy
        for principal in principals
        for policy in principal.attached_policies + principal.inline_policies
    }


def verify_cut(
    cut: CutResult,
    original_principals: list[IAMPrincipal],
    rules: list[EscalationRule],
    usages: list[ObservedUsage],
    original_workflows: list[WorkflowSpec] | None = None,
    *,
    strict_usage_matching: bool = False,
) -> VerificationReport:
    """Check escalation, usage, and metadata against action-applied state only.

    Cached ``modified_policies`` and ``modified_workflows`` are checked for
    consistency as a tamper signal; they never replace the state derived from
    ``cut.actions``.
    """
    workflows = list(original_workflows or [])
    reasons: list[str] = []
    broken: list[str] = []
    try:
        principals_after, workflows_after = apply_all_cut_actions(
            original_principals, workflows, cut.actions
        )
    except (TypeError, ValueError, KeyError) as exc:
        principals_after = list(original_principals)
        workflows_after = list(workflows)
        message = f"Cut actions could not be applied: {exc}"
        reasons.append(message)
        broken.append(message)

    # A cached policy/workflow view is only an assertion about the actions. A
    # stale or fabricated view is a verification failure, never source state.
    action_policies = _policy_map(principals_after)
    seen_modified: dict[str, object] = {}
    for policy in cut.modified_policies:
        canonical = action_policies.get(policy.id)
        if canonical is None or canonical.statements != policy.statements:
            message = f"Modified policy conflicts with action-derived state: {policy.id}"
            reasons.append(message)
            broken.append(message)
        previous = seen_modified.get(policy.id)
        if previous is not None and previous != policy.statements:
            message = f"Conflicting modified policy entries: {policy.id}"
            reasons.append(message)
            broken.append(message)
        seen_modified[policy.id] = policy.statements

    action_workflow_map = {workflow.id: workflow for workflow in workflows_after}
    for workflow in cut.modified_workflows:
        if action_workflow_map.get(workflow.id) != workflow:
            message = f"Modified workflow conflicts with action-derived state: {workflow.id}"
            reasons.append(message)
            broken.append(message)

    normalized_usages, unresolved = normalize_usage_targets(
        usages, principals_after, workflows_after, strict=False
    )
    if strict_usage_matching:
        for usage_id in unresolved:
            message = f"Usage could not be matched to a principal or workflow: {usage_id}"
            reasons.append(message)
            broken.append(message)

    remaining_paths: list[AttackPath] = find_attack_paths(
        principals_after,
        rules,
        workflows_after,
        now_iso=DEFAULT_NOW,
    )
    for path in remaining_paths:
        reasons.append(
            f"Escalation path survived cut: source={path.source}, "
            f"rule={path.target}, type={path.path_type}"
        )

    principal_map = {principal.id: principal for principal in principals_after}
    workflow_map = {workflow.id: workflow for workflow in workflows_after}
    for usage in normalized_usages:
        usage_id = usage.principal_or_workflow_id
        if usage_id in unresolved:
            continue
        principal = principal_map.get(usage_id)
        workflow = workflow_map.get(usage_id)
        if strict_usage_matching and (
            (usage.iam_calls and principal is None)
            or ((usage.tools_used or usage.domains_used) and workflow is None)
        ):
            message = f"Usage data does not match the target type: {usage_id}"
            broken.append(message)
            reasons.append(message)
        if principal is not None:
            policies = principal.inline_policies + principal.attached_policies
            if principal.permissions_boundary is not None:
                policies = [*policies, principal.permissions_boundary]
            unknown_policy = strict_usage_matching and any(policy.content_unknown for policy in policies)
            for action, resource in usage.iam_calls:
                decision = evaluate_action(
                    principal,
                    EvalRequest(
                        principal_id=principal.id, action=action, resource=resource
                    ),
                    now_iso=DEFAULT_NOW,
                )
                if not decision.allowed:
                    message = (
                        f"Usage broken: principal={principal.id}, "
                        f"action={action}, resource={resource}"
                    )
                elif unknown_policy:
                    message = (
                        f"Usage cannot be verified with missing policy content: "
                        f"principal={principal.id}, action={action}, resource={resource}"
                    )
                else:
                    continue
                broken.append(message)
                reasons.append(message)

        if workflow is not None:
            for tool in usage.tools_used:
                allowed = tool in workflow.toolsets or workflow.bash_allowed is True or (
                    isinstance(workflow.bash_allowed, list) and "*" in workflow.bash_allowed
                )
                if not allowed:
                    message = f"Workflow usage broken: wf={workflow.id}, tool={tool}"
                    broken.append(message)
                    reasons.append(message)
            for domain in usage.domains_used:
                if domain not in workflow.network_allowed:
                    message = f"Workflow usage broken: wf={workflow.id}, domain={domain}"
                    broken.append(message)
                    reasons.append(message)

    for principal in principals_after:
        if not _has_bedrock_permission(principal):
            continue
        if not _EMAIL_RE.fullmatch((principal.tags or {}).get("owner", "")):
            message = f"FinOps: principal={principal.id} has no valid owner email tag"
            broken.append(message)
            reasons.append(message)

    verified = not reasons
    return VerificationReport(
        verified=verified,
        remaining_attack_paths=remaining_paths,
        broken_usages=broken,
        reasons=reasons,
        rolled_back=not verified,
    )
