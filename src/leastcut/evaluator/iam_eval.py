"""
Pure-Python AWS IAM policy evaluator.

Priority order (AWS spec):
  1. Explicit Deny in any identity policy   → deny
  2. Permissions boundary blocks            → deny
  3. Any Allow in identity policies         → allow
  4. Implicit deny

NotAction / NotResource semantics are supported.
Condition operators: StringEquals, StringLike, ArnLike, StringNotEquals,
  DateGreaterThan, DateLessThan, Null — including aws:TokenIssueTime.

iam:PassedToService check: when a PassRole escalation rule's required permission
carries a passed_to_service annotation, the evaluator verifies that the
principal's PassRole Allow statement is NOT restricted (via
StringEquals iam:PassedToService) to a *different* service.

AWS-managed-policy guard: a resource constraint that resolves to
arn:aws:iam::aws:policy/… (or a glob that can ONLY match that prefix) is
considered non-exploitable for self-mutation escalation rules.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from typing import Any

from leastcut.models import (
    EscalationRule,
    EvalDecision,
    EvalRequest,
    IAMPrincipal,
    PolicyDocument,
    PolicyStatement,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_AWS_MANAGED_PREFIX = "arn:aws:iam::aws:policy/"


# ---------------------------------------------------------------------------
# Glob matching helpers (AWS IAM semantics)
# ---------------------------------------------------------------------------


@lru_cache(maxsize=4096)
def _aws_glob_regex(pattern: str) -> re.Pattern[str]:
    parts = [re.escape(part).replace(r"\?", ".") for part in re.split(r"\*+", pattern)]
    if len(parts) == 1:
        return re.compile(parts[0], re.DOTALL)
    # Take the earliest match for interior fragments so repeated stars cannot
    # cause exponential regex backtracking.
    middle = "".join(f"(?>.*?{part})" for part in parts[1:-1])
    return re.compile(f"{parts[0]}{middle}.*{parts[-1]}", re.DOTALL)


def _aws_glob_match(pattern: str, value: str, *, case_sensitive: bool) -> bool:
    """Match IAM's two wildcards, treating all other characters literally."""
    if not case_sensitive:
        pattern, value = pattern.lower(), value.lower()
    if "*" not in pattern and "?" not in pattern:
        return pattern == value
    return _aws_glob_regex(pattern).fullmatch(value) is not None


def _action_matches(pattern: str, action: str) -> bool:
    return _aws_glob_match(pattern, action, case_sensitive=False)


def _resource_matches(pattern: str, resource: str) -> bool:
    return _aws_glob_match(pattern, resource, case_sensitive=True)


def _arn_condition_matches(pattern: str, value: str) -> bool:
    pattern_parts = pattern.split(":", 5)
    value_parts = value.split(":", 5)
    return len(pattern_parts) == len(value_parts) == 6 and all(
        _aws_glob_match(p, v, case_sensitive=True)
        for p, v in zip(pattern_parts, value_parts, strict=True)
    )


# ---------------------------------------------------------------------------
# Datetime parsing
# ---------------------------------------------------------------------------


def _parse_iso(ts: str) -> datetime:
    """Parse ISO-8601 / RFC-3339 timestamp to aware UTC datetime."""
    ts = ts.rstrip("Z")
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


# ---------------------------------------------------------------------------
# Condition evaluation
# ---------------------------------------------------------------------------


def _eval_condition_block(
    conditions: dict[str, dict[str, Any]],
    context: dict[str, Any],
    now_iso: str | None,
    *,
    effect: str = "Allow",
) -> bool:
    """Evaluate IAM conditions; unknown operators match Deny and reject Allow."""
    negative_ops = {
        "stringnotequals", "stringnotlike", "stringnotequalsignorecase",
        "arnnotequals", "arnnotlike", "notipaddress",
        "numericnotequals", "datenotequals",
    }

    def values(raw: Any) -> list[Any]:
        return list(raw) if isinstance(raw, (list, tuple, set)) else [raw]

    def parse_date(raw: Any) -> datetime:
        value = str(raw).replace("Z", "+00:00")
        parsed = datetime.fromisoformat(value)
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)

    def compare(operator: str, actual: Any, expected: list[Any], key: str) -> bool:
        actual_text = str(actual)
        expected_text = [str(value) for value in expected]
        if operator == "stringequals":
            return actual_text in expected_text
        if operator in {"stringequalsignorecase"}:
            return actual_text.casefold() in {value.casefold() for value in expected_text}
        if operator in {"stringlike", "stringnotlike"}:
            matched = any(_aws_glob_match(value, actual_text, case_sensitive=True) for value in expected_text)
            return matched if operator == "stringlike" else not matched
        if operator in {"arnequals", "arnlike", "arnnotequals", "arnnotlike"}:
            matched = any(_arn_condition_matches(value, actual_text) for value in expected_text)
            return matched if operator in {"arnequals", "arnlike"} else not matched
        if operator == "stringnotequals":
            return actual_text not in expected_text
        if operator == "stringnotequalsignorecase":
            return actual_text.casefold() not in {value.casefold() for value in expected_text}
        if operator == "bool":
            actual_bool = actual if isinstance(actual, bool) else actual_text.casefold() == "true"
            expected_bools = {
                value if isinstance(value, bool) else str(value).casefold() == "true"
                for value in expected
            }
            return actual_bool in expected_bools
        if operator in {"ipaddress", "notipaddress"}:
            try:
                address = ipaddress.ip_address(actual_text)
                matched = any(address in ipaddress.ip_network(value, strict=False) for value in expected_text)
            except ValueError:
                matched = False
            return matched if operator == "ipaddress" else not matched
        if operator.startswith("numeric"):
            try:
                actual_number = Decimal(actual_text)
                expected_numbers = [Decimal(value) for value in expected_text]
            except (InvalidOperation, ValueError):
                return False
            if operator == "numericequals":
                return actual_number in expected_numbers
            if operator == "numericnotequals":
                return actual_number not in expected_numbers
            predicates = {
                "numericlessthan": lambda value: actual_number < value,
                "numericlessthanequals": lambda value: actual_number <= value,
                "numericgreaterthan": lambda value: actual_number > value,
                "numericgreaterthanequals": lambda value: actual_number >= value,
            }
            predicate = predicates.get(operator)
            return any(predicate(value) for value in expected_numbers) if predicate else False
        if operator.startswith("date"):
            try:
                actual_time = parse_date(actual)
                expected_times = [parse_date(value) for value in expected]
            except (TypeError, ValueError, OverflowError):
                return False
            if operator == "dateequals":
                return actual_time in expected_times
            if operator == "datenotequals":
                return actual_time not in expected_times
            predicates = {
                "dategreaterthan": lambda value: actual_time > value,
                "dategreaterthanequals": lambda value: actual_time >= value,
                "datelessthan": lambda value: actual_time < value,
                "datelessthanequals": lambda value: actual_time <= value,
            }
            predicate = predicates.get(operator)
            return any(predicate(value) for value in expected_times) if predicate else False
        return False

    for operator, key_vals in conditions.items():
        raw_operator = operator.casefold()
        set_mode = ""
        base_operator = raw_operator
        if ":" in raw_operator:
            prefix, base_operator = raw_operator.split(":", 1)
            if prefix not in {"foranyvalue", "forallvalues"}:
                if effect == "Deny":
                    continue
                return False
            set_mode = "any" if prefix == "foranyvalue" else "all"
        if_exists = base_operator.endswith("ifexists")
        if if_exists:
            base_operator = base_operator[:-8]
        supported = {
            "stringequals", "stringequalsignorecase", "stringlike", "stringnotequals",
            "stringnotlike", "stringnotequalsignorecase", "arnequals", "arnnotequals",
            "arnlike", "arnnotlike", "bool", "ipaddress", "notipaddress",
            "numericequals", "numericnotequals", "numericlessthan", "numericlessthanequals",
            "numericgreaterthan", "numericgreaterthanequals", "dateequals", "datenotequals",
            "dategreaterthan", "dategreaterthanequals", "datelessthan", "datelessthanequals",
            "null",
        }
        if base_operator not in supported:
            # A misspelled/unknown operator must never disable an explicit Deny.
            if effect != "Deny":
                return False
            continue
        if not isinstance(key_vals, dict):
            if effect == "Deny":
                continue
            return False
        for cond_key, expected_raw in key_vals.items():
            expected_list = values(expected_raw)
            present = cond_key in context
            actual_values = values(context[cond_key]) if present else []
            empty_set = not actual_values or actual_values == [""]
            if base_operator == "null":
                expected_null = any(str(value).casefold() == "true" for value in expected_list)
                matched = empty_set == expected_null
            elif set_mode and empty_set:
                matched = set_mode == "all"
            elif not present and if_exists:
                matched = True
            elif not present and base_operator in {"dategreaterthan", "dategreaterthanequals", "datelessthan", "datelessthanequals"} and now_iso:
                actual_values = [now_iso]
                matched = compare(base_operator, now_iso, expected_list, cond_key)
            elif not actual_values:
                matched = False
            else:
                per_value = [compare(base_operator, actual, expected_list, cond_key) for actual in actual_values]
                if set_mode == "any":
                    matched = any(per_value)
                elif set_mode == "all" or base_operator in negative_ops:
                    matched = all(per_value)
                else:
                    matched = any(per_value)
            if not matched:
                return False

    return True


# ---------------------------------------------------------------------------
# Statement-level matching
# ---------------------------------------------------------------------------


def _statement_allows(
    stmt: PolicyStatement,
    action: str,
    resource: str,
    context: dict[str, Any],
    now_iso: str | None,
) -> bool:
    """True when this Allow statement covers (action, resource) with conditions met."""
    if stmt.effect != "Allow":
        return False
    # Action matching
    if stmt.not_actions:
        # NotAction: allowed only if action does NOT match any excluded pattern
        if any(_action_matches(na, action) for na in stmt.not_actions):
            return False
    else:
        if not any(_action_matches(a, action) for a in stmt.actions):
            return False
    # Resource matching
    if stmt.not_resources:
        if any(_resource_matches(nr, resource) for nr in stmt.not_resources):
            return False
    else:
        if not any(_resource_matches(r, resource) for r in stmt.resources):
            return False
    # Conditions
    return not (stmt.conditions and not _eval_condition_block(stmt.conditions, context, now_iso, effect="Allow"))


def _statement_denies(
    stmt: PolicyStatement,
    action: str,
    resource: str,
    context: dict[str, Any],
    now_iso: str | None,
    *,
    default_resource_wildcard: bool = False,
) -> bool:
    """True when this Deny statement covers (action, resource) with conditions met."""
    if stmt.effect != "Deny":
        return False
    if stmt.not_actions:
        if any(_action_matches(na, action) for na in stmt.not_actions):
            return False
    else:
        if not any(_action_matches(a, action) for a in stmt.actions):
            return False
    if stmt.not_resources:
        if any(_resource_matches(nr, resource) for nr in stmt.not_resources):
            return False
    elif (stmt.resources or not default_resource_wildcard) and not any(
        _resource_matches(r, resource) for r in stmt.resources
    ):
        return False
    return not (stmt.conditions and not _eval_condition_block(stmt.conditions, context, now_iso, effect="Deny"))


# ---------------------------------------------------------------------------
# AWS-managed-policy immutability helpers
# ---------------------------------------------------------------------------


def _policy_is_aws_managed(policy: PolicyDocument) -> bool:
    if policy.managed_by_aws:
        return True
    return bool(policy.arn and policy.arn.startswith(_AWS_MANAGED_PREFIX))


def _resource_is_aws_managed(resource: str) -> bool:
    """
    True when the resource constraint can ONLY refer to AWS-managed policies.

    A glob like "arn:aws:iam::aws:policy/*" matches exclusively AWS-managed ARNs.
    A glob like "arn:aws:iam::*:policy/*" can match customer-managed ARNs too,
    so it is NOT considered exclusively AWS-managed.
    """
    # Literal AWS-managed ARN
    if resource.startswith(_AWS_MANAGED_PREFIX):
        return True
    # Glob that ONLY matches aws-managed prefix — the account segment must be
    # the literal "aws", not a wildcard that could match account IDs.
    # We check that the pattern cannot match a 12-digit account ARN by
    # attempting to match a customer ARN against the pattern.
    sample_customer = "arn:aws:iam::123456789012:policy/anything"
    if _resource_matches(resource, sample_customer):
        # Pattern can match a customer-managed ARN → not exclusively AWS-managed
        return False
    # Pattern cannot match the sample customer ARN.
    # Also verify it *can* match an AWS-managed ARN to avoid false-negatives.
    sample_aws = f"{_AWS_MANAGED_PREFIX}test"
    return _resource_matches(resource, sample_aws)


# ---------------------------------------------------------------------------
# Public API: evaluate_action
# ---------------------------------------------------------------------------


def evaluate_action(
    principal: IAMPrincipal,
    request: EvalRequest,
    *,
    now_iso: str | None = None,
) -> EvalDecision:
    """
    Evaluate whether *principal* may perform *request.action* on *request.resource*.

    Follows AWS evaluation logic:
      1. Explicit Deny in an identity policy or boundary → deny (explicit_deny=True)
      2. Permissions boundary blocks → deny (boundary_blocked=True)
      3. Allow in any identity policy → allow
      4. Implicit deny
    """
    action = request.action
    resource = request.resource
    ctx: dict[str, Any] = dict(request.context)

    all_policies: list[PolicyDocument] = list(principal.attached_policies) + list(
        principal.inline_policies
    )

    # Step 1: explicit Deny scan, including the permissions boundary.
    boundary = principal.permissions_boundary
    deny_policies = [*all_policies, boundary] if boundary is not None else all_policies
    deny_sids: list[str] = []
    for policy in deny_policies:
        for stmt in policy.statements:
            if _statement_denies(stmt, action, resource, ctx, now_iso):
                deny_sids.append(stmt.sid or "(unnamed)")

    if deny_sids:
        return EvalDecision(
            allowed=False,
            explicit_deny=True,
            matching_deny_sids=deny_sids,
        )

    # Step 2: permissions boundary
    if boundary is not None and not boundary.content_unknown:
        boundary_allows = any(
            _statement_allows(stmt, action, resource, ctx, now_iso)
            for stmt in boundary.statements
        )
        if not boundary_allows:
            return EvalDecision(allowed=False, boundary_blocked=True)

    # Step 3: Allow scan
    allow_sids: list[str] = []
    for policy in all_policies:
        for stmt in policy.statements:
            if _statement_allows(stmt, action, resource, ctx, now_iso):
                allow_sids.append(stmt.sid or "(unnamed)")

    if allow_sids:
        return EvalDecision(allowed=True, matching_allow_sids=allow_sids)

    # A referenced policy whose body is absent from the snapshot may contain an
    # Allow. Over-approximate it so incomplete inventory cannot look safe.
    unknown_policies = [policy for policy in all_policies if policy.content_unknown]
    if unknown_policies:
        return EvalDecision(
            allowed=True,
            matching_allow_sids=[
                f"{policy.id} (unknown policy content)" for policy in unknown_policies
            ],
        )

    # Step 4: implicit deny
    return EvalDecision(allowed=False)


# ---------------------------------------------------------------------------
# PassedToService checking helpers
# ---------------------------------------------------------------------------


def _default_resource_witness(action: str) -> str:
    """Choose a representative non-AWS-managed ARN for a broad resource grant."""
    service, _, operation = action.partition(":")
    if service.lower() == "iam":
        resource_type = "role" if operation.lower() == "passrole" else "policy"
        return f"arn:aws:iam::123456789012:{resource_type}/leastcut-candidate"
    if service.lower() == "s3":
        return "arn:aws:s3:::leastcut-candidate/object"
    return f"arn:aws:{service.lower()}:us-east-1:123456789012:resource/leastcut-candidate"


def _resource_witnesses(pattern: str, action: str) -> list[str]:
    """Create concrete candidate ARNs that can be checked against a resource glob."""
    if pattern == "*":
        base = _default_resource_witness(action)
        return [base, base.replace("leastcut-candidate", "leastcut-other")]

    if not pattern.lower().startswith("arn:"):
        return [pattern.replace("*", "leastcut-candidate").replace("?", "x")]

    variants: list[str] = []
    for label in ("leastcut-candidate", "leastcut-other"):
        parts = pattern.split(":")
        for index, part in enumerate(parts):
            if index == 4 and ("*" in part or "?" in part):
                parts[index] = "123456789012"
            else:
                parts[index] = part.replace("*", label).replace("?", "x")
        variants.append(":".join(parts))
    return list(dict.fromkeys(variants))


def _action_allowed_on_some_resource(
    principal: IAMPrincipal,
    action: str,
    now_iso: str | None,
    context: dict[str, Any],
) -> bool:
    """
    Return True when the principal has at least one non-denied Allow statement
    that covers *action* on some resource that is NOT exclusively AWS-managed.

    Used as a fallback when the rule resource constraint resolves to "*" but the
    principal's policy only allows the action on a specific ARN pattern.

    Candidate resources are passed through the full evaluator, so explicit Denies
    and a permissions boundary are applied to the same concrete ARN as the Allow.
    """
    all_policies = list(principal.attached_policies) + list(principal.inline_policies)

    for policy in all_policies:
        for stmt in policy.statements:
            if stmt.effect != "Allow":
                continue
            action_ok = (
                not any(_action_matches(na, action) for na in stmt.not_actions)
                if stmt.not_actions
                else any(_action_matches(a, action) for a in stmt.actions)
            )
            if not action_ok:
                continue
            patterns = ["*"] if stmt.not_resources else stmt.resources
            for pattern in patterns:
                for candidate in _resource_witnesses(pattern, action):
                    if _resource_is_aws_managed(candidate):
                        continue
                    request = EvalRequest(
                        principal_id=principal.id,
                        action=action,
                        resource=candidate,
                        context=context,
                    )
                    if evaluate_action(principal, request, now_iso=now_iso).allowed:
                        return True
    return False


# ---------------------------------------------------------------------------
# Public API: check_escalation_rule
# ---------------------------------------------------------------------------


def check_escalation_rule(
    principal: IAMPrincipal,
    rule: EscalationRule,
    *,
    all_principals: list[IAMPrincipal] | None = None,
    now_iso: str | None = None,
) -> bool:
    """
    Return True iff the principal satisfies ALL required_permissions of the rule.

    Checks ONLY required_permissions (never additional_permissions).

    Special handling:
    - AWS-managed-policy resource constraints → non-exploitable → False
    - iam:PassRole with passed_to_service annotation → check service constraint
    """
    for ep in rule.required_permissions:
        raw_resource = ep.resource_constraints or "*"

        # Resolve a plain-text resource constraint to an evaluable ARN.
        # For human-readable strings like "Target role ARN must be in Resource",
        # we fall back to "*" so evaluate_action is permissive.
        evaluable_resource = _resolve_resource_constraint(raw_resource)

        # AWS-managed-policy immutability guard: if the resource constraint
        # resolves exclusively to AWS-managed-policy ARNs, this path is not
        # exploitable by the customer.
        if _resource_is_aws_managed(evaluable_resource):
            return False

        # Build a minimal EvalRequest for this permission
        context: dict[str, Any] = {}
        if ep.permission.lower() == "iam:passrole" and ep.passed_to_service:
            context["iam:PassedToService"] = ep.passed_to_service
        req = EvalRequest(
            principal_id=principal.id,
            action=ep.permission,
            resource=evaluable_resource,
            context=context,
        )
        decision = evaluate_action(principal, req, now_iso=now_iso)
        if not decision.allowed:
            # Secondary check: if the rule uses a free-text resource constraint
            # (resolved to "*"), the principal may be allowed on a specific ARN
            # pattern rather than "*". Verify by checking each Allow statement
            # directly for any non-AWS-managed resource coverage.
            if evaluable_resource == "*":
                if not _action_allowed_on_some_resource(
                    principal, ep.permission, now_iso, context
                ):
                    return False
            else:
                return False

    return True


def _resolve_resource_constraint(rc: str) -> str:
    """
    Convert a human-readable resource-constraint string to an evaluable ARN glob.

    Rules:
    - If it looks like an ARN or ARN glob (starts with "arn:"), return as-is.
    - If it is "*", return "*".
    - Otherwise (plain English description), return "*" so the evaluator is permissive.
    """
    if not rc:
        return "*"
    stripped = rc.strip()
    if stripped == "*" or stripped.startswith("arn:"):
        return stripped
    # Plain English description → permissive
    return "*"


# ---------------------------------------------------------------------------
# Public API: find_principal_escalations
# ---------------------------------------------------------------------------


def find_principal_escalations(
    principal: IAMPrincipal,
    rules: list[EscalationRule],
    *,
    all_principals: list[IAMPrincipal] | None = None,
    now_iso: str | None = None,
) -> list[EscalationRule]:
    """Return every EscalationRule triggered by this principal."""
    return [
        rule
        for rule in rules
        if check_escalation_rule(
            principal, rule, all_principals=all_principals, now_iso=now_iso
        )
    ]
