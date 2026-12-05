"""
Two-sided sts:AssumeRole evaluation and escalation precondition checks.

can_assume_role(caller, target_role):
  Returns True iff BOTH:
    (a) caller's identity policies allow sts:AssumeRole on target_role.arn
        (not blocked by explicit Deny or permissions boundary), AND
    (b) target_role.assume_role_policy has at least one Allow statement that
        permits the caller (via literal Principal ARN or aws:PrincipalArn
        condition) with no blocking Deny.

escalation_preconditions_met(principal, rule, all_principals):
  Convenience wrapper; returns check_escalation_rule with the passed principal
  set for rule variants that need assume-role chain evaluation.
"""

from __future__ import annotations

from leastcut.evaluator.iam_eval import (
    _action_matches,
    _eval_condition_block,
    check_escalation_rule,
    evaluate_action,
)
from leastcut.models import (
    EscalationRule,
    EvalRequest,
    IAMPrincipal,
    PolicyStatement,
)

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _account_root_matches(pattern: str, caller_arn: str) -> bool:
    """Whether an AWS account/root principal covers this caller's account."""
    principal_parts = pattern.split(":")
    caller_parts = caller_arn.split(":")
    if len(principal_parts) == 1 and principal_parts[0].isdigit():
        return len(caller_parts) >= 6 and caller_parts[4] == principal_parts[0]
    return (
        len(principal_parts) == 6
        and len(caller_parts) >= 6
        and principal_parts[0] == "arn"
        and principal_parts[2] == "iam"
        and principal_parts[3] == ""
        and principal_parts[4].isdigit()
        and principal_parts[5] == "root"
        and caller_parts[0] == "arn"
        and caller_parts[2] == "iam"
        and caller_parts[4] == principal_parts[4]
    )


def _trust_principal_matches(trust_stmt: PolicyStatement, caller_arn: str) -> bool:
    """Require a trust statement to name this AWS principal or its account."""
    if not caller_arn:
        return False
    aws_principals = trust_stmt.principals.get("AWS", [])
    for principal in aws_principals:
        if principal == "*" or principal == caller_arn:
            return True
        if _account_root_matches(principal, caller_arn):
            return True
    return False


def _trust_statement_matches(
    trust_stmt: PolicyStatement,
    effect: str,
    caller_arn: str,
    action: str,
    now_iso: str | None = None,
) -> bool:
    """
    Return True when a trust statement applies to this caller and action.

    A trust statement must name an AWS Principal. Conditions can further narrow
    that principal; they cannot substitute for a missing Principal element.
    """
    if trust_stmt.effect != effect:
        return False
    action_matches = (
        not any(_action_matches(pattern, action) for pattern in trust_stmt.not_actions)
        if trust_stmt.not_actions
        else any(_action_matches(pattern, action) for pattern in trust_stmt.actions)
    )
    if not action_matches or not _trust_principal_matches(trust_stmt, caller_arn):
        return False
    ctx: dict[str, str] = {"aws:PrincipalArn": caller_arn}
    return not trust_stmt.conditions or _eval_condition_block(
        trust_stmt.conditions, ctx, now_iso, effect=effect
    )


# ---------------------------------------------------------------------------
# Public API: can_assume_role
# ---------------------------------------------------------------------------


def can_assume_role(
    caller: IAMPrincipal,
    target_role: IAMPrincipal,
    *,
    now_iso: str | None = None,
) -> bool:
    """
    Return True iff *caller* can assume *target_role*.

    Both sides must agree:
      (a) caller's identity policies allow sts:AssumeRole on target_role.arn
      (b) target_role.assume_role_policy permits the caller AND is not Deny-blocked
    """
    # Without the target ARN the caller-side identity policy cannot be checked
    # against the actual role resource, so fail closed.
    if not caller.arn or not target_role.arn:
        return False
    target_arn = target_role.arn

    # --- Side (a): caller-side evaluation ---
    caller_req = EvalRequest(
        principal_id=caller.id,
        action="sts:AssumeRole",
        resource=target_arn,
        context={"aws:PrincipalArn": caller.arn},
    )
    caller_decision = evaluate_action(caller, caller_req, now_iso=now_iso)
    if not caller_decision.allowed:
        return False

    # --- Side (b): trust-policy evaluation ---
    trust = target_role.assume_role_policy
    if trust is None:
        return False  # No trust policy → cannot be assumed

    caller_arn = caller.arn

    # Explicit Deny in trust policy applies only when this principal is named
    # and the Deny conditions match.
    trust_deny = any(
        _trust_statement_matches(stmt, "Deny", caller_arn, "sts:AssumeRole", now_iso)
        for stmt in trust.statements
    )
    if trust_deny:
        return False

    # At least one Allow in the trust policy must name this caller.
    return any(
        _trust_statement_matches(stmt, "Allow", caller_arn, "sts:AssumeRole", now_iso)
        for stmt in trust.statements
    )


# ---------------------------------------------------------------------------
# Public API: escalation_preconditions_met
# ---------------------------------------------------------------------------


def escalation_preconditions_met(
    principal: IAMPrincipal,
    rule: EscalationRule,
    *,
    all_principals: list[IAMPrincipal] | None = None,
    now_iso: str | None = None,
) -> bool:
    """
    Return True when the principal or a role it can assume satisfies the rule.

    Traverses valid AssumeRole transitions among *all_principals*. A visited
    set prevents cycles from causing repeated work.
    """
    if check_escalation_rule(principal, rule, now_iso=now_iso):
        return True

    candidates = all_principals or [principal]
    by_id = {candidate.id: candidate for candidate in candidates}
    by_id.setdefault(principal.id, principal)

    visited = {principal.id}
    frontier = [principal]
    while frontier:
        caller = frontier.pop()
        for candidate in by_id.values():
            if candidate.id in visited or candidate.kind != "role":
                continue
            if not can_assume_role(caller, candidate, now_iso=now_iso):
                continue
            visited.add(candidate.id)
            if check_escalation_rule(candidate, rule, now_iso=now_iso):
                return True
            frontier.append(candidate)

    return False
