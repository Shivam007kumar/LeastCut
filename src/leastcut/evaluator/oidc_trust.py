"""
GitHub OIDC trust evaluator for IAM roles.

evaluate_oidc_trust: analyse an assume-role trust policy for GitHub OIDC
  misconfigurations and return an OIDCRiskFinding.

matches_oidc_claim: evaluate a trust policy's OIDC Allow conditions against
  a supplied OIDC claim set, returning True iff at least one Allow statement
  is satisfied.
"""

from __future__ import annotations

import re
from typing import Any

from leastcut.models import IAMPrincipal, OIDCRiskFinding, PolicyDocument

# The GitHub OIDC issuer token for GitHub Actions
GITHUB_ISSUER = "token.actions.githubusercontent.com"
STS_AUD = "sts.amazonaws.com"

_AUD_KEY = f"{GITHUB_ISSUER}:aud"
_SUB_KEY = f"{GITHUB_ISSUER}:sub"


# ---------------------------------------------------------------------------
# Internal helpers — shared with oracle for consistency
# ---------------------------------------------------------------------------


def _glob_match(pattern: str, value: str) -> bool:
    """Case-insensitive IAM glob match (only * and ?)."""
    import fnmatch

    return fnmatch.fnmatchcase(value.lower(), pattern.lower())


def _eval_condition_block(
    conditions: dict[str, dict[str, Any]],
    context: dict[str, Any],
    now_iso: str | None = None,
) -> bool:
    """
    Evaluate all condition operators. Returns True only when every condition passes.

    Mirrors oracle._eval_condition_block; kept here so oidc_trust.py has no
    runtime import of evaluator.iam_eval (avoids circular deps).
    """
    from datetime import UTC, datetime

    def _parse_iso(ts: str) -> datetime:
        ts = ts.rstrip("Z")
        dt = datetime.fromisoformat(ts)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)

    for operator, key_vals in conditions.items():
        for cond_key, expected_raw in key_vals.items():
            expected_list: list[str] = (
                [expected_raw] if isinstance(expected_raw, str) else list(expected_raw)
            )
            ctx_val = context.get(cond_key, "")
            ctx_vals: list[str] = (
                [ctx_val] if isinstance(ctx_val, str) else list(ctx_val)
            )
            op = operator.lower()

            if op == "stringequals":
                if not any(cv == ev for cv in ctx_vals for ev in expected_list):
                    return False
            elif op == "stringlike" or op == "arnlike":
                if not any(
                    _glob_match(ev, cv) for cv in ctx_vals for ev in expected_list
                ):
                    return False
            elif op == "stringnotequals":
                if any(cv == ev for cv in ctx_vals for ev in expected_list):
                    return False
            elif op == "dategreaterthan":
                threshold = _parse_iso(expected_list[0])
                raw = context.get(cond_key)
                actual = (
                    _parse_iso(raw if isinstance(raw, str) else raw[0])
                    if raw is not None
                    else _parse_iso(now_iso)
                    if now_iso
                    else None
                )
                if actual is None or not (actual > threshold):
                    return False
            elif op == "datelessthan":
                threshold = _parse_iso(expected_list[0])
                raw = context.get(cond_key)
                actual = (
                    _parse_iso(raw if isinstance(raw, str) else raw[0])
                    if raw is not None
                    else _parse_iso(now_iso)
                    if now_iso
                    else None
                )
                if actual is None or not (actual < threshold):
                    return False
            elif op == "null":
                is_absent = cond_key not in context or ctx_vals == [""]
                expected_bool = expected_list[0].lower() == "true"
                if expected_bool != is_absent:
                    return False
            else:
                return False  # Unknown operator — fail closed

    return True


def _is_github_oidc_statement(stmt_conditions: dict[str, dict[str, Any]]) -> bool:
    """Return True when the statement's conditions reference the GitHub OIDC issuer."""
    for kv in stmt_conditions.values():
        for key, val in kv.items():
            vals = [val] if isinstance(val, str) else list(val)
            for v in vals:
                if GITHUB_ISSUER in str(v) or GITHUB_ISSUER in key:
                    return True
    return False


def _action_matches_statement(stmt: Any, action: str) -> bool:
    """Match an IAM action against Action or NotAction in a statement."""
    if stmt.not_actions:
        return not any(_glob_match(pattern, action) for pattern in stmt.not_actions)
    return any(_glob_match(pattern, action) for pattern in stmt.actions)


def _github_oidc_principal_matches(stmt: Any) -> bool:
    """
    True when the statement's Federated Principal is GitHub's registered OIDC
    provider — or the statement carries no Principal block at all, in which
    case conditions naming the GitHub issuer still identify it as GitHub OIDC
    (matching the oracle's detection semantics).
    """
    federated = stmt.principals.get("Federated", [])
    if not federated:
        return True
    return any(
        principal == "*"
        or principal == GITHUB_ISSUER
        or principal.endswith(f"/{GITHUB_ISSUER}")
        for principal in federated
    )


def _strict_github_federated(stmt: Any) -> bool:
    """
    Require an explicit GitHub (or wildcard) Federated Principal block.

    Used for claim matching: a trust statement without a Federated principal
    cannot accept a web-identity token, so it must never match claims.
    """
    federated = stmt.principals.get("Federated", [])
    return any(
        principal == "*"
        or principal == GITHUB_ISSUER
        or principal.endswith(f"/{GITHUB_ISSUER}")
        for principal in federated
    )


# ---------------------------------------------------------------------------
# Subject-claim risk analysis helpers
# ---------------------------------------------------------------------------


def _sub_risk(
    op_lower: str,
    vals: list[str],
) -> tuple[bool, bool, bool, list[str]]:
    """
    Analyse sub claim values for risky patterns.

    Returns (allows_wildcard_org, allows_wildcard_repo, allows_fork_pr, reasons).

    Definitions:
    - allows_wildcard_org  : sub matches any org  ("repo:*" or "repo:org/*")
    - allows_wildcard_repo : sub matches any repo within a specific org
                             ("repo:org/*") — subset of wildcard_org for scoring
    - allows_fork_pr       : sub may match fork PRs ("pull_request", "refs/pull",
                             or a trailing * that could match ref=refs/pull/…)
    """
    wildcard_org = False
    wildcard_repo = False
    fork_pr = False
    reasons: list[str] = []

    for v in vals:
        if op_lower == "stringlike":
            # "repo:*" — any org/repo
            if re.match(r"repo:\*", v):
                wildcard_org = True
                reasons.append(f"StringLike sub='{v}' allows any org/repo (wildcard org)")
            # "repo:org/*" — any repo within a specific org
            elif re.match(r"repo:[^/*]+/\*", v):
                wildcard_repo = True
                wildcard_org = True  # treat as wildcard_org for critical scoring
                reasons.append(f"StringLike sub='{v}' allows wildcard repo within org")
            # trailing * that isn't just the repo — could allow anything after
            elif v.endswith("*") and v.count("/") >= 1:
                wildcard_repo = True
                reasons.append(f"StringLike sub='{v}' allows wildcard suffix (may allow fork PRs)")
            # pull_request / refs/pull pattern
            if "pull_request" in v or "refs/pull" in v:
                fork_pr = True
                reasons.append(f"StringLike sub='{v}' allows fork PR refs")
            # Trailing * on a repo:org/repo:* pattern — could match PR refs
            if re.match(r"repo:[^/*]+/[^/*]+:\*", v) or v.endswith(":*"):
                fork_pr = True
                if f"StringLike sub='{v}' allows fork PR refs" not in reasons:
                    reasons.append(
                        f"StringLike sub='{v}' trailing * may allow fork PR refs"
                    )

    return wildcard_org, wildcard_repo, fork_pr, reasons


# ---------------------------------------------------------------------------
# Public API: evaluate_oidc_trust
# ---------------------------------------------------------------------------


def evaluate_oidc_trust(role: IAMPrincipal) -> OIDCRiskFinding | None:
    """
    Analyse *role*'s assume_role_policy for GitHub OIDC misconfigurations.

    Returns None when the trust policy contains no GitHub OIDC condition.

    Risk level logic:
      - critical : allows_wildcard_org=True (any org can assume the role)
      - high     : allows_wildcard_repo=True OR allows_fork_pr=True
                   OR audience_validated=False (missing aud check is high risk)
      - low      : all checks pass (strict StringEquals sub, aud validated)
      - none     : (reserved; not emitted here)
    """
    trust = role.assume_role_policy
    if trust is None:
        return None

    # Collect OIDC-relevant Allow statements
    oidc_stmts = [
        stmt
        for stmt in trust.statements
        if (
            stmt.effect == "Allow"
            and _action_matches_statement(stmt, "sts:AssumeRoleWithWebIdentity")
            and _github_oidc_principal_matches(stmt)
            and _is_github_oidc_statement(stmt.conditions)
        )
    ]

    if not oidc_stmts:
        return None

    audience_validated = True
    allows_wildcard_org = False
    allows_wildcard_repo = False
    allows_fork_pr = False
    subject_overbroad = False
    reasons: list[str] = []
    allowed_subjects: list[str] = []

    for stmt in oidc_stmts:
        statement_audience_validated = False
        statement_has_subject = False
        for op, kv in stmt.conditions.items():
            op_lower = op.lower()
            for key, val in kv.items():
                vals = [val] if isinstance(val, str) else list(val)

                # Audience check
                if (
                    key in (_AUD_KEY, "aud")
                    and op_lower == "stringequals"
                    and vals == [STS_AUD]
                ):
                    statement_audience_validated = True

                # Subject / sub checks
                if key in (_SUB_KEY, "sub"):
                    statement_has_subject = True
                    allowed_subjects.extend(vals)
                    wo, wr, fp, r = _sub_risk(op_lower, vals)
                    if wo:
                        allows_wildcard_org = True
                    if wr:
                        allows_wildcard_repo = True
                    if fp:
                        allows_fork_pr = True
                    reasons.extend(r)

                    if op_lower not in ("stringequals", "stringlike"):
                        subject_overbroad = True
                        reasons.append(
                            f"{op} on the GitHub sub claim does not restrict it to an explicit subject"
                        )

        # Every relevant Allow statement must constrain both audience and
        # subject. A safe sibling statement cannot narrow a separate broad one.
        audience_validated = audience_validated and statement_audience_validated
        if not statement_has_subject:
            subject_overbroad = True
            reasons.append("GitHub OIDC Allow statement has no sub claim constraint")

    if not audience_validated:
        reasons.append(
            f"No StringEquals check on {_AUD_KEY} == {STS_AUD}"
        )

    # Determine risk level
    if allows_wildcard_org:
        risk_level = "critical"
    elif (
        allows_wildcard_repo
        or allows_fork_pr
        or subject_overbroad
        or not audience_validated
    ):
        risk_level = "high"
    else:
        risk_level = "low"

    return OIDCRiskFinding(
        role_id=role.id,
        issuer=GITHUB_ISSUER,
        allowed_subjects=allowed_subjects,
        audience_validated=audience_validated,
        allows_wildcard_org=allows_wildcard_org,
        allows_wildcard_repo=allows_wildcard_repo,
        allows_fork_pr=allows_fork_pr,
        risk_level=risk_level,
        reasons=reasons,
    )


# ---------------------------------------------------------------------------
# Public API: matches_oidc_claim
# ---------------------------------------------------------------------------


def matches_oidc_claim(
    trust_policy: PolicyDocument,
    claims: dict[str, str],
) -> bool:
    """
    Return True iff a GitHub OIDC Allow statement matches *claims* and no
    applicable AssumeRoleWithWebIdentity Deny statement matches them.

    Only Allow statements that reference the GitHub OIDC issuer are considered.
    """
    action = "sts:AssumeRoleWithWebIdentity"
    for stmt in trust_policy.statements:
        if (
            stmt.effect == "Deny"
            and _action_matches_statement(stmt, action)
            and _strict_github_federated(stmt)
            and _eval_condition_block(stmt.conditions, dict(claims), None)
        ):
            return False

    return any(
        stmt.effect == "Allow"
        and _action_matches_statement(stmt, action)
        and _strict_github_federated(stmt)
        and _is_github_oidc_statement(stmt.conditions)
        and _eval_condition_block(stmt.conditions, dict(claims), None)
        for stmt in trust_policy.statements
    )
