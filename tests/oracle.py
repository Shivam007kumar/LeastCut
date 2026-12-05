"""
Independent ground-truth oracle for LeastCut.

Imports ONLY stdlib, networkx, pydantic, and leastcut.models.
No imports from leastcut.evaluator, leastcut.graph, or leastcut.solver.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation

import networkx as nx

from leastcut.models import (
    CutResult,
    EscalationRule,
    IAMPrincipal,
    ObservedUsage,
    OIDCRiskFinding,
    PolicyDocument,
    PolicyStatement,
    WorkflowSpec,
)

# ---------------------------------------------------------------------------
# AWS IAM condition key name used by PassedToService checks
# ---------------------------------------------------------------------------

_AWS_MANAGED_PREFIX = "arn:aws:iam::aws:policy/"


# ---------------------------------------------------------------------------
# Glob matching that replicates AWS IAM action/resource glob rules
# ---------------------------------------------------------------------------

def _glob_match(pattern: str, value: str) -> bool:
    """Match only IAM wildcards and literal characters."""
    regex = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.fullmatch(regex, value, re.DOTALL) is not None


def _arn_matches(pattern: str, arn: str) -> bool:
    expected, actual = pattern.split(":", 5), arn.split(":", 5)
    return len(expected) == len(actual) == 6 and all(
        _glob_match(part, value) for part, value in zip(expected, actual, strict=True)
    )


def _action_matches(pattern: str, action: str) -> bool:
    """True if action matches the IAM action pattern (glob, case-insensitive)."""
    return _glob_match(pattern.lower(), action.lower())


def _resource_matches(pattern: str, resource: str) -> bool:
    """True if the resource matches the case-sensitive IAM pattern."""
    return _glob_match(pattern, resource)


# ---------------------------------------------------------------------------
# Condition operator evaluation
# ---------------------------------------------------------------------------

def _parse_iso(ts: str) -> datetime:
    """Parse ISO-8601 datetime to aware UTC datetime."""
    ts = ts.rstrip("Z")
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def _eval_condition_block(
    conditions: dict[str, dict[str, list[str] | str]],
    context: dict[str, str | list[str]],
    now_iso: str | None,
    *,
    effect: str = "Allow",
) -> bool:
    """Independent reference evaluator for IAM condition operators."""
    def as_values(value):
        return list(value) if isinstance(value, (list, tuple, set)) else [value]

    def parse_date(value):
        raw = str(value).replace("Z", "+00:00")
        parsed = datetime.fromisoformat(raw)
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)

    def compare(op, actual, expected):
        actual_s = str(actual)
        expected_s = [str(value) for value in expected]
        if op == "stringequals":
            return actual_s in expected_s
        if op == "stringequalsignorecase":
            return actual_s.casefold() in {value.casefold() for value in expected_s}
        if op == "stringlike":
            return any(_glob_match(value, actual_s) for value in expected_s)
        if op in {"arnequals", "arnlike"}:
            return any(_arn_matches(value, actual_s) for value in expected_s)
        if op in {"arnnotequals", "arnnotlike"}:
            return all(not _arn_matches(value, actual_s) for value in expected_s)
        if op == "stringnotequals":
            return actual_s not in expected_s
        if op == "stringnotequalsignorecase":
            return actual_s.casefold() not in {value.casefold() for value in expected_s}
        if op == "stringnotlike":
            return not any(_glob_match(value, actual_s) for value in expected_s)
        if op == "bool":
            actual_b = actual if isinstance(actual, bool) else actual_s.casefold() == "true"
            return actual_b in {
                value if isinstance(value, bool) else str(value).casefold() == "true"
                for value in expected
            }
        if op in {"ipaddress", "notipaddress"}:
            try:
                address = ipaddress.ip_address(actual_s)
                found = any(address in ipaddress.ip_network(value, strict=False) for value in expected_s)
            except ValueError:
                found = False
            return found if op == "ipaddress" else not found
        if op.startswith("numeric"):
            try:
                number = Decimal(actual_s)
                bounds = [Decimal(value) for value in expected_s]
            except (InvalidOperation, ValueError):
                return False
            comparisons = {
                "numericequals": lambda bound: number == bound,
                "numericnotequals": lambda bound: number != bound,
                "numericlessthan": lambda bound: number < bound,
                "numericlessthanequals": lambda bound: number <= bound,
                "numericgreaterthan": lambda bound: number > bound,
                "numericgreaterthanequals": lambda bound: number >= bound,
            }
            return any(comparisons[op](bound) for bound in bounds) if op in comparisons else False
        if op.startswith("date"):
            try:
                value = parse_date(actual)
                bounds = [parse_date(raw) for raw in expected]
            except (TypeError, ValueError, OverflowError):
                return False
            comparisons = {
                "dateequals": lambda bound: value == bound,
                "datenotequals": lambda bound: value != bound,
                "dategreaterthan": lambda bound: value > bound,
                "dategreaterthanequals": lambda bound: value >= bound,
                "datelessthan": lambda bound: value < bound,
                "datelessthanequals": lambda bound: value <= bound,
            }
            return any(comparisons[op](bound) for bound in bounds) if op in comparisons else False
        return False

    negative = {"stringnotequals", "stringnotlike", "stringnotequalsignorecase", "arnnotequals", "arnnotlike", "notipaddress", "numericnotequals", "datenotequals"}
    for operator, key_vals in conditions.items():
        raw_op = operator.casefold()
        set_mode = ""
        op = raw_op
        if ":" in raw_op:
            prefix, op = raw_op.split(":", 1)
            if prefix not in {"foranyvalue", "forallvalues"}:
                if effect == "Deny":
                    continue
                return False
            set_mode = "any" if prefix == "foranyvalue" else "all"
        if_exists = op.endswith("ifexists")
        if if_exists:
            op = op[:-8]
        supported = {"stringequals", "stringequalsignorecase", "stringlike", "stringnotequals", "stringnotlike", "stringnotequalsignorecase", "arnequals", "arnnotequals", "arnlike", "arnnotlike", "bool", "ipaddress", "notipaddress", "numericequals", "numericnotequals", "numericlessthan", "numericlessthanequals", "numericgreaterthan", "numericgreaterthanequals", "dateequals", "datenotequals", "dategreaterthan", "dategreaterthanequals", "datelessthan", "datelessthanequals", "null"}
        if op not in supported:
            if effect == "Deny":
                continue
            return False
        if not isinstance(key_vals, dict):
            if effect == "Deny":
                continue
            return False
        for cond_key, expected_raw in key_vals.items():
            expected = as_values(expected_raw)
            present = cond_key in context
            actuals = as_values(context[cond_key]) if present else []
            if op == "null":
                absent = not present or not actuals or actuals == [""]
                matched = absent == any(str(value).casefold() == "true" for value in expected)
            elif set_mode and (not actuals or actuals == [""]):
                matched = set_mode == "all"
            elif not present and if_exists:
                matched = True
            elif not present and op in {"dategreaterthan", "dategreaterthanequals", "datelessthan", "datelessthanequals"} and now_iso:
                matched = compare(op, now_iso, expected)
            elif not present or not actuals:
                matched = set_mode == "all"
            else:
                results = [compare(op, value, expected) for value in actuals]
                matched = any(results) if set_mode == "any" else all(results) if set_mode == "all" or op in negative else any(results)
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
    context: dict[str, str | list[str]],
    now_iso: str | None,
) -> bool:
    """True when this Allow statement covers (action, resource) with conditions met."""
    if stmt.effect != "Allow":
        return False
    # Action matching
    if stmt.not_actions:
        # NotAction: allowed if action does NOT match any pattern in not_actions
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
    if stmt.conditions and not _eval_condition_block(stmt.conditions, context, now_iso, effect="Allow"):  # noqa: SIM103
        return False
    return True


def _statement_denies(
    stmt: PolicyStatement,
    action: str,
    resource: str,
    context: dict[str, str | list[str]],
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
    if stmt.conditions and not _eval_condition_block(stmt.conditions, context, now_iso, effect="Deny"):  # noqa: SIM103
        return False
    return True


def _trust_principal_matches(stmt: PolicyStatement, caller_arn: str) -> bool:
    """Check the AWS Principal element in a role trust statement."""
    if not caller_arn:
        return False
    caller_parts = caller_arn.split(":")
    for principal in stmt.principals.get("AWS", []):
        if principal in ("*", caller_arn):
            return True
        if principal.isdigit() and len(caller_parts) >= 6 and principal == caller_parts[4]:
            return True
        principal_parts = principal.split(":")
        if (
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
        ):
            return True
    return False


def _trust_statement_matches(
    stmt: PolicyStatement,
    effect: str,
    caller_arn: str,
    now_iso: str | None,
) -> bool:
    """Independently match a role trust statement to an AWS caller."""
    if stmt.effect != effect or not _trust_principal_matches(stmt, caller_arn):
        return False
    context: dict[str, str | list[str]] = {"aws:PrincipalArn": caller_arn}
    if stmt.not_actions:
        action_applies = all(not _action_matches(p, "sts:AssumeRole") for p in stmt.not_actions)
    else:
        action_applies = any(_action_matches(p, "sts:AssumeRole") for p in stmt.actions)
    return action_applies and _eval_condition_block(stmt.conditions, context, now_iso, effect=effect)


# ---------------------------------------------------------------------------
# AWS-managed policy immutability check
# ---------------------------------------------------------------------------

def _is_aws_managed_policy(policy: PolicyDocument) -> bool:
    """True when the policy is an AWS-managed policy (arn:aws:iam::aws:policy/...)."""
    if policy.managed_by_aws:
        return True
    return bool(policy.arn and policy.arn.startswith(_AWS_MANAGED_PREFIX))


def _resource_is_aws_managed(resource: str) -> bool:
    """True when a resource ARN refers to an AWS-managed policy."""
    return resource.startswith(_AWS_MANAGED_PREFIX)


# ---------------------------------------------------------------------------
# Public oracle evaluation
# ---------------------------------------------------------------------------

class OracleEvalResult:
    """Returned by oracle_evaluate_action."""

    def __init__(
        self,
        allowed: bool,
        explicit_deny: bool = False,
        boundary_blocked: bool = False,
        matching_allow_sids: list[str] | None = None,
        matching_deny_sids: list[str] | None = None,
    ) -> None:
        self.allowed = allowed
        self.explicit_deny = explicit_deny
        self.boundary_blocked = boundary_blocked
        self.matching_allow_sids: list[str] = matching_allow_sids or []
        self.matching_deny_sids: list[str] = matching_deny_sids or []


def oracle_evaluate_action(
    principal: IAMPrincipal,
    action: str,
    resource: str = "*",
    context: dict[str, str | list[str]] | None = None,
    now_iso: str | None = None,
) -> OracleEvalResult:
    """
    Reference AWS IAM evaluation logic.

    Priority order (AWS spec):
      1. Explicit Deny in any policy  →  deny
      2. Permissions boundary blocks  →  deny
      3. Any Allow in identity policies  →  allow
      4. Implicit deny

    Does NOT evaluate resource-based policies or SCPs (out of scope).
    """
    ctx = context or {}

    all_policies: list[PolicyDocument] = list(principal.attached_policies) + list(
        principal.inline_policies
    )

    # --- Step 1: Explicit Deny scan across identity policies and the boundary ---
    boundary = principal.permissions_boundary
    deny_policies = all_policies + ([boundary] if boundary is not None else [])
    deny_sids: list[str] = []
    for policy in deny_policies:
        for stmt in policy.statements:
            if _statement_denies(stmt, action, resource, ctx, now_iso):
                deny_sids.append(stmt.sid or "(unnamed)")

    if deny_sids:
        return OracleEvalResult(
            allowed=False,
            explicit_deny=True,
            matching_deny_sids=deny_sids,
        )

    # --- Step 2: Permissions boundary check ---
    if boundary is not None and not boundary.content_unknown:
        boundary_allows = any(
            _statement_allows(stmt, action, resource, ctx, now_iso)
            for stmt in boundary.statements
        )
        if not boundary_allows:
            return OracleEvalResult(allowed=False, boundary_blocked=True)

    # --- Step 3: Allow scan in identity policies ---
    allow_sids: list[str] = []
    for policy in all_policies:
        for stmt in policy.statements:
            if _statement_allows(stmt, action, resource, ctx, now_iso):
                allow_sids.append(stmt.sid or "(unnamed)")

    if allow_sids:
        return OracleEvalResult(allowed=True, matching_allow_sids=allow_sids)

    unknown_policies = [policy for policy in all_policies if policy.content_unknown]
    if unknown_policies:
        return OracleEvalResult(
            allowed=True,
            matching_allow_sids=[
                f"{policy.id} (unknown policy content)" for policy in unknown_policies
            ],
        )

    # --- Step 4: Implicit deny ---
    return OracleEvalResult(allowed=False)


# ---------------------------------------------------------------------------
# Escalation rule check (oracle version — required_permissions only)
# ---------------------------------------------------------------------------

def oracle_check_escalation_rule(
    principal: IAMPrincipal,
    rule: EscalationRule,
    now_iso: str | None = None,
) -> bool:
    """
    Returns True iff the principal holds ALL required_permissions of the rule,
    considering Deny / boundary / condition semantics.

    Does NOT consider additional_permissions (intentionally).
    For PassedToService constraints: a resource-scoped iam:PassRole must be
    checked against the resource in the permission's resourceConstraints; if
    None we use '*'.
    """
    for ep in rule.required_permissions:
        raw_resource = (ep.resource_constraints or "*").strip()
        resource = raw_resource if raw_resource == "*" or raw_resource.startswith("arn:") else "*"
        # AWS-managed-policy resource → not exploitable
        if _resource_is_aws_managed(resource):
            return False
        context: dict[str, str] = {}
        if ep.permission.lower() == "iam:passrole" and ep.passed_to_service:
            context["iam:PassedToService"] = ep.passed_to_service
        result = oracle_evaluate_action(
            principal, ep.permission, resource, context=context, now_iso=now_iso
        )
        if not result.allowed and (
            resource != "*" or not _oracle_action_allowed_on_some_resource(
                principal, ep.permission, context, now_iso
            )
        ):
            return False
    return True


def _oracle_default_resource_witness(action: str) -> str:
    service, _, operation = action.partition(":")
    if service.lower() == "iam":
        resource_type = "role" if operation.lower() == "passrole" else "policy"
        return f"arn:aws:iam::123456789012:{resource_type}/oracle-candidate"
    if service.lower() == "s3":
        return "arn:aws:s3:::oracle-candidate/object"
    return f"arn:aws:{service.lower()}:us-east-1:123456789012:resource/oracle-candidate"


def _oracle_resource_witnesses(pattern: str, action: str) -> list[str]:
    """Produce concrete non-AWS-managed candidates for a policy resource pattern."""
    if pattern == "*":
        base = _oracle_default_resource_witness(action)
        return [base, base.replace("oracle-candidate", "oracle-other")]
    if not pattern.lower().startswith("arn:"):
        return [pattern.replace("*", "oracle-candidate").replace("?", "x")]

    witnesses = []
    for label in ("oracle-candidate", "oracle-other"):
        parts = pattern.split(":")
        for index, part in enumerate(parts):
            if index == 4 and ("*" in part or "?" in part):
                parts[index] = "123456789012"
            else:
                parts[index] = part.replace("*", label).replace("?", "x")
        witnesses.append(":".join(parts))
    return list(dict.fromkeys(witnesses))


def _oracle_action_allowed_on_some_resource(
    principal: IAMPrincipal,
    action: str,
    context: dict[str, str],
    now_iso: str | None,
) -> bool:
    """Independently check a free-text escalation rule on concrete resource witnesses."""
    policies = list(principal.attached_policies) + list(principal.inline_policies)
    for policy in policies:
        for stmt in policy.statements:
            if stmt.effect != "Allow":
                continue
            action_matches = (
                not any(_action_matches(pattern, action) for pattern in stmt.not_actions)
                if stmt.not_actions
                else any(_action_matches(pattern, action) for pattern in stmt.actions)
            )
            if not action_matches:
                continue
            resource_patterns = ["*"] if stmt.not_resources else stmt.resources
            for pattern in resource_patterns:
                for candidate in _oracle_resource_witnesses(pattern, action):
                    if _resource_is_aws_managed(candidate):
                        continue
                    if oracle_evaluate_action(
                        principal, action, candidate, context=context, now_iso=now_iso
                    ).allowed:
                        return True
    return False


def oracle_find_principal_escalations(
    principal: IAMPrincipal,
    rules: list[EscalationRule],
    now_iso: str | None = None,
) -> list[EscalationRule]:
    return [r for r in rules if oracle_check_escalation_rule(principal, r, now_iso)]


# ---------------------------------------------------------------------------
# OIDC oracle
# ---------------------------------------------------------------------------

def oracle_evaluate_oidc_trust(role: IAMPrincipal) -> OIDCRiskFinding | None:
    """
    Independently compute OIDCRiskFinding for a role's assume_role_policy.
    Returns None when the trust policy contains no GitHub OIDC condition.
    """
    trust = role.assume_role_policy
    if trust is None:
        return None

    GITHUB_ISSUER = "token.actions.githubusercontent.com"
    STS_AUD = "sts.amazonaws.com"

    oidc_stmts = []
    for stmt in trust.statements:
        if stmt.effect != "Allow":
            continue
        if stmt.not_actions:
            action_matches = not any(
                _action_matches(pattern, "sts:AssumeRoleWithWebIdentity")
                for pattern in stmt.not_actions
            )
        else:
            action_matches = any(
                _action_matches(pattern, "sts:AssumeRoleWithWebIdentity")
                for pattern in stmt.actions
            )
        federated_principals = stmt.principals.get("Federated", [])
        # Risk analysis still inspects GitHub issuer conditions when a synthetic
        # test statement omits Principal; condition claims identify its intent.
        # Runtime claim matching remains strict about an explicit Federated block.
        github_principal_matches = not federated_principals or any(
            principal == "*"
            or principal == GITHUB_ISSUER
            or principal.endswith(f"/{GITHUB_ISSUER}")
            for principal in federated_principals
        )
        if not action_matches or not github_principal_matches:
            continue
        # We detect OIDC by the presence of the GitHub issuer in conditions
        raw_conds = stmt.conditions
        is_oidc = False
        for op, kv in raw_conds.items():
            for key, val in kv.items():
                vals = [val] if isinstance(val, str) else list(val)
                for v in vals:
                    if GITHUB_ISSUER in v or GITHUB_ISSUER in key:
                        is_oidc = True
        if is_oidc:
            oidc_stmts.append(stmt)

    if not oidc_stmts:
        return None

    audience_validated = True
    allows_wildcard_org = False
    allows_wildcard_repo = False
    allows_fork_pr = False
    subject_overbroad = False
    reasons: list[str] = []

    for stmt in oidc_stmts:
        statement_audience_validated = False
        statement_has_subject = False
        for op, kv in stmt.conditions.items():
            op_lower = op.lower()
            for key, val in kv.items():
                vals = [val] if isinstance(val, str) else list(val)
                # Audience check
                aud_key = f"{GITHUB_ISSUER}:aud"
                if (
                    (key == aud_key or key == "aud")
                    and op_lower == "stringequals"
                    and vals == [STS_AUD]
                ):
                    statement_audience_validated = True
                # Subject / sub checks
                sub_key = f"{GITHUB_ISSUER}:sub"
                if key == sub_key or key == "sub":
                    statement_has_subject = True
                    for v in vals:
                        if op_lower == "stringlike":
                            # wildcard org: repo:*
                            if re.match(r"repo:\*", v) or re.match(r"repo:[^/]+/\*", v):
                                allows_wildcard_org = True
                                reasons.append(f"StringLike sub='{v}' allows wildcard org/repo")
                            # wildcard repo: repo:org/*
                            if re.match(r"repo:[^/]+/\*", v):
                                allows_wildcard_repo = True
                                reasons.append(f"StringLike sub='{v}' allows wildcard repo")
                            # fork PRs: :pull_request or refs/pull
                            if "pull_request" in v or "refs/pull" in v or v.endswith("*"):
                                allows_fork_pr = True
                                reasons.append(f"StringLike sub='{v}' may allow fork PRs")
                    if op_lower not in ("stringequals", "stringlike"):
                        subject_overbroad = True
                        reasons.append(
                            f"{op} on the GitHub sub claim does not restrict it to an explicit subject"
                        )

        audience_validated = audience_validated and statement_audience_validated
        if not statement_has_subject:
            subject_overbroad = True
            reasons.append("GitHub OIDC Allow statement has no sub claim constraint")

    if not audience_validated:
        reasons.append("No StringEquals check on aud == sts.amazonaws.com")

    # Risk level logic
    if allows_wildcard_org:
        risk = "critical"
    elif (
        allows_wildcard_repo
        or allows_fork_pr
        or subject_overbroad
        or not audience_validated
    ):
        risk = "high"
    else:
        risk = "low"

    # Collect allowed_subjects
    allowed_subjects: list[str] = []
    for stmt in oidc_stmts:
        for op, kv in stmt.conditions.items():
            for key, val in kv.items():
                if "sub" in key:
                    vals = [val] if isinstance(val, str) else list(val)
                    allowed_subjects.extend(vals)

    return OIDCRiskFinding(
        role_id=role.id,
        issuer=GITHUB_ISSUER,
        allowed_subjects=allowed_subjects,
        audience_validated=audience_validated,
        allows_wildcard_org=allows_wildcard_org,
        allows_wildcard_repo=allows_wildcard_repo,
        allows_fork_pr=allows_fork_pr,
        risk_level=risk,  # type: ignore[arg-type]
        reasons=reasons,
    )


def oracle_matches_oidc_claim(
    trust_policy: PolicyDocument,
    claims: dict[str, str],
) -> bool:
    """
    Returns True iff the trust_policy's OIDC Allow conditions are satisfied by claims.
    """
    GITHUB_ISSUER = "token.actions.githubusercontent.com"
    action = "sts:AssumeRoleWithWebIdentity"

    def action_matches(stmt: PolicyStatement) -> bool:
        if stmt.not_actions:
            return not any(_action_matches(pattern, action) for pattern in stmt.not_actions)
        return any(_action_matches(pattern, action) for pattern in stmt.actions)

    def github_principal_matches(stmt: PolicyStatement) -> bool:
        return any(
            principal == "*"
            or principal == GITHUB_ISSUER
            or principal.endswith(f"/{GITHUB_ISSUER}")
            for principal in stmt.principals.get("Federated", [])
        )

    for stmt in trust_policy.statements:
        if (
            stmt.effect == "Deny"
            and action_matches(stmt)
            and github_principal_matches(stmt)
            and _eval_condition_block(stmt.conditions, dict(claims), None, effect="Deny")
        ):
            return False

    for stmt in trust_policy.statements:
        if (
            stmt.effect != "Allow"
            or not action_matches(stmt)
            or not github_principal_matches(stmt)
        ):
            continue
        # Only consider OIDC-relevant statements
        raw_conds = stmt.conditions
        is_oidc = False
        for kv in raw_conds.values():
            for key, val in kv.items():
                if GITHUB_ISSUER in str(val) or GITHUB_ISSUER in key:
                    is_oidc = True
        if not is_oidc:
            continue
        # Evaluate all conditions against claims
        if _eval_condition_block(raw_conds, dict(claims), None, effect="Allow"):
            return True
    return False


# ---------------------------------------------------------------------------
# OracleGraph: NetworkX-backed independent graph engine
# ---------------------------------------------------------------------------

class OracleGraph:
    """
    Independent graph oracle backed by networkx.DiGraph.

    Node labels follow the same taxonomy as GraphActor:
      Principal, Rule, Workflow
    Edge types:
      HAS_PERMISSION, CAN_ESCALATE, OIDC_TRUSTS
    """

    def __init__(self) -> None:
        self.g: nx.DiGraph = nx.DiGraph()

    def build(
        self,
        principals: list[IAMPrincipal],
        rules: list[EscalationRule],
        workflows: list[WorkflowSpec] | None = None,
        now_iso: str | None = None,
    ) -> None:
        """Populate the graph from principals, rules, and workflows."""
        wfs = workflows or []

        # Add principal nodes
        for p in principals:
            self.g.add_node(p.id, label="Principal", name=p.name, kind=p.kind)

        # Add rule nodes
        for r in rules:
            self.g.add_node(r.id, label="Rule", name=r.name)

        # Add workflow nodes
        for wf in wfs:
            self.g.add_node(wf.id, label="Workflow", name=wf.name)

        # Add CAN_ESCALATE edges (principal → rule) when rule is triggered.
        # Deny-blocked principals (explicit Deny covers ALL required_permissions
        # of the rule) must NOT get a CAN_ESCALATE edge.
        for p in principals:
            for r in rules:
                if oracle_check_escalation_rule(p, r, now_iso):
                    self.g.add_edge(
                        p.id,
                        r.id,
                        edge_type="CAN_ESCALATE",
                        rule_id=r.id,
                    )

        # Add ASSUMES edges (principal → role) when BOTH sides agree:
        #   (a) principal's identity policies allow sts:AssumeRole on target_role.arn
        #       without being Deny-blocked, AND
        #   (b) target_role.assume_role_policy exists and has an Allow statement that
        #       covers principal.arn (or the account root) and is not Deny-blocked.
        for p in principals:
            for candidate in principals:
                if candidate.id == p.id:
                    continue
                if candidate.kind != "role" or not p.arn or not candidate.arn:
                    continue
                # (a) Caller side: does principal allow sts:AssumeRole on this role?
                caller_result = oracle_evaluate_action(
                    p,
                    "sts:AssumeRole",
                    candidate.arn,
                    context={"aws:PrincipalArn": p.arn},
                    now_iso=now_iso,
                )
                if not caller_result.allowed:
                    continue
                # (b) Trust side: does target_role.assume_role_policy permit principal?
                trust = candidate.assume_role_policy
                if trust is None:
                    continue  # No trust policy → cannot be assumed
                # Walk the trust policy statements looking for an Allow that
                # names this AWS principal and permits sts:AssumeRole.
                trust_deny = any(
                    _trust_statement_matches(stmt, "Deny", p.arn, now_iso)
                    for stmt in trust.statements
                )
                if trust_deny:
                    continue
                trust_allows = any(
                    _trust_statement_matches(stmt, "Allow", p.arn, now_iso)
                    for stmt in trust.statements
                )
                if trust_allows:
                    self.g.add_edge(
                        p.id,
                        candidate.id,
                        edge_type="ASSUMES",
                    )

        # Add OIDC_TRUSTS edges (workflow → role) when workflow has id_token_write.
        # Exclude roles where the trust policy has an explicit Deny on the OIDC action.
        for wf in wfs:
            if wf.id_token_write:
                for p in principals:
                    if p.kind == "role" and p.assume_role_policy is not None:
                        trust_statements = p.assume_role_policy.statements

                        def oidc_stmt_matches(stmt: PolicyStatement) -> bool:
                            if stmt.not_actions:
                                action_ok = not any(
                                    _action_matches(
                                        pattern, "sts:AssumeRoleWithWebIdentity"
                                    )
                                    for pattern in stmt.not_actions
                                )
                            else:
                                action_ok = any(
                                    _action_matches(
                                        pattern, "sts:AssumeRoleWithWebIdentity"
                                    )
                                    for pattern in stmt.actions
                                )
                            principal_ok = any(
                                principal == "*"
                                or principal == "token.actions.githubusercontent.com"
                                or principal.endswith(
                                    "/token.actions.githubusercontent.com"
                                )
                                for principal in stmt.principals.get("Federated", [])
                            )
                            return action_ok and principal_ok

                        has_github_allow = any(
                            stmt.effect == "Allow" and oidc_stmt_matches(stmt)
                            for stmt in trust_statements
                        )
                        has_blocking_deny = any(
                            (
                                not stmt.principals
                                or "*" in stmt.principals.get("AWS", [])
                                or oidc_stmt_matches(stmt)
                            )
                            and _statement_denies(
                                stmt, "sts:AssumeRoleWithWebIdentity", p.arn or "*", {}, now_iso,
                                default_resource_wildcard=True,
                            )
                            for stmt in trust_statements
                        )
                        if has_github_allow and not has_blocking_deny:
                            self.g.add_edge(
                                wf.id, p.id, edge_type="OIDC_TRUSTS"
                            )

    def node_counts(self) -> dict[str, int]:
        """Return counts keyed by label."""
        counts: dict[str, int] = {}
        for _, data in self.g.nodes(data=True):
            label = data.get("label", "Unknown")
            counts[label] = counts.get(label, 0) + 1
        return counts

    def active_escalation_pairs(self) -> set[tuple[str, str]]:
        """Return set of (principal_id, rule_id) for all CAN_ESCALATE edges."""
        return {
            (u, v)
            for u, v, d in self.g.edges(data=True)
            if d.get("edge_type") == "CAN_ESCALATE"
        }

    def shortest_path_length(self, source_id: str, target_id: str) -> int | None:
        """Return shortest path length or None when unreachable."""
        try:
            return nx.shortest_path_length(self.g, source=source_id, target=target_id)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def cross_plane_oidc_paths(self) -> list[tuple[str, str, str]]:
        """
        Return (workflow_id, via_role_id, escalation_rule_id) triples for
        Workflow -[OIDC_TRUSTS]-> Role -[CAN_ESCALATE]-> Rule chains.
        """
        paths = []
        for wf_id, role_id, d1 in self.g.edges(data=True):
            if d1.get("edge_type") != "OIDC_TRUSTS":
                continue
            for _, rule_id, d2 in self.g.out_edges(role_id, data=True):
                if d2.get("edge_type") == "CAN_ESCALATE":
                    paths.append((wf_id, role_id, rule_id))
        return paths

    def attack_edge_count(self) -> dict[str, int]:
        """
        Return counts of attack-graph edges keyed by edge_type.
        Only CAN_ESCALATE, ASSUMES, and OIDC_TRUSTS are counted here.
        """
        counts: dict[str, int] = {}
        for _, _, d in self.g.edges(data=True):
            et = d.get("edge_type")
            if et in ("CAN_ESCALATE", "ASSUMES", "OIDC_TRUSTS"):
                counts[et] = counts.get(et, 0) + 1
        return counts

    def total_edge_count(self) -> int:
        """Return total number of edges in the oracle graph."""
        return self.g.number_of_edges()


# ---------------------------------------------------------------------------
# Post-cut verification oracle
# ---------------------------------------------------------------------------

def oracle_verify_cut(
    cut: CutResult,
    original_principals: list[IAMPrincipal],
    rules: list[EscalationRule],
    usages: list[ObservedUsage],
    original_workflows: list[WorkflowSpec] | None = None,
    now_iso: str | None = None,
) -> tuple[bool, list[str]]:
    """
    Independently verify a CutResult.

    Returns (verified, reasons):
      - verified=True  iff 0 remaining escalation paths AND 100% observed usage preserved.
      - reasons lists every failure.

    Checks:
      1. Zero remaining escalation paths on modified principals.
      2. 100% IAM observed usage preserved.
      3. modified_workflows: tools_used covered by toolsets/bash_allowed,
         domains_used covered by network_allowed,
         add_owner_tag actions present for Bedrock roles missing owner tag.
    """
    # Build a modified principal set by applying cut actions
    modified_policy_map = {p.id: p for p in cut.modified_policies}
    # Build modified principals
    patched: list[IAMPrincipal] = []
    for p in original_principals:
        new_attached = [
            modified_policy_map.get(pol.id, pol) for pol in p.attached_policies
        ]
        new_inline = [
            modified_policy_map.get(pol.id, pol) for pol in p.inline_policies
        ]
        patched.append(
            p.model_copy(update={"attached_policies": new_attached, "inline_policies": new_inline})
        )

    # Build modified workflow set
    modified_wf_map = {wf.id: wf for wf in (cut.modified_workflows or [])}
    patched_workflows: list[WorkflowSpec] = []
    for wf in (original_workflows or []):
        patched_workflows.append(modified_wf_map.get(wf.id, wf))

    # Check 0 remaining escalations
    reasons: list[str] = []
    for p in patched:
        for r in rules:
            if oracle_check_escalation_rule(p, r, now_iso):
                reasons.append(
                    f"Escalation survived cut: principal={p.id}, rule={r.id}"
                )

    # Check 100% observed IAM usage preserved
    p_map = {p.id: p for p in patched}
    wf_map = {wf.id: wf for wf in patched_workflows}
    for usage in usages:
        p = p_map.get(usage.principal_or_workflow_id)
        if p is not None:
            for action, resource in usage.iam_calls:
                result = oracle_evaluate_action(p, action, resource, now_iso=now_iso)
                if not result.allowed:
                    reasons.append(
                        f"Usage broken: principal={p.id}, action={action}, resource={resource}"
                    )

        # Check workflow-level observed usage
        wf = wf_map.get(usage.principal_or_workflow_id)
        if wf is not None:
            # tools_used must be covered by wf.toolsets or bash_allowed
            for tool in usage.tools_used:
                covered_by_toolset = tool in wf.toolsets
                covered_by_bash = (
                    wf.bash_allowed is True
                    or (isinstance(wf.bash_allowed, list) and "*" in wf.bash_allowed)
                )
                if not (covered_by_toolset or covered_by_bash):
                    reasons.append(
                        f"Workflow usage broken: wf={wf.id}, tool={tool} "
                        f"not in toolsets={wf.toolsets} and bash_allowed={wf.bash_allowed}"
                    )

            # domains_used must be covered by wf.network_allowed
            for domain in usage.domains_used:
                if domain not in wf.network_allowed:
                    reasons.append(
                        f"Workflow usage broken: wf={wf.id}, domain={domain} "
                        f"not in network_allowed={wf.network_allowed}"
                    )

    # Check add_owner_tag actions: any principal that can invoke bedrock:* or agentcore:*
    # and lacks a valid email owner tag in tags["owner"] MUST have a matching
    # add_owner_tag CutAction with a valid email in cut.actions.
    # Strict email regex: local@domain.tld (no spaces, one @, dot after @).
    _EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    _BEDROCK_PREFIXES = ("bedrock:", "agentcore:")
    add_owner_tag_targets = {
        a.target_id: a
        for a in (cut.actions or [])
        if a.action_type == "add_owner_tag"
    }
    for p in patched:
        all_pols = list(p.attached_policies) + list(p.inline_policies)
        has_bedrock = False
        for pol in all_pols:
            for stmt in pol.statements:
                if stmt.effect != "Allow":
                    continue
                for act in stmt.actions:
                    if any(act.lower().startswith(prefix) for prefix in _BEDROCK_PREFIXES):
                        has_bedrock = True
        if not has_bedrock:
            continue
        # Principal invokes Bedrock/AgentCore — a valid email owner tag is required
        # on the IAM role/user itself, OR the cut must supply one via add_owner_tag.
        # ObservedUsage.owner_tag does NOT waive this requirement.
        owner_tag = (p.tags or {}).get("owner", "")
        has_valid_tag = bool(_EMAIL_RE.match(owner_tag))
        has_cut_action = p.id in add_owner_tag_targets
        email_in_cut = (
            bool(_EMAIL_RE.match(
                str(add_owner_tag_targets[p.id].details.get("owner", ""))
            ))
            if has_cut_action
            else False
        )
        if not (has_valid_tag or email_in_cut):
            reasons.append(
                f"FinOps: principal={p.id} invokes Bedrock/AgentCore but has no valid "
                f"owner email tag and no add_owner_tag CutAction with a valid email"
            )

    verified = len(reasons) == 0
    return verified, reasons
