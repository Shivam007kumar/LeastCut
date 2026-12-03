"""Focused regressions for IAM, role-trust, and OIDC security decisions."""

from __future__ import annotations

from leastcut.evaluator.iam_eval import check_escalation_rule, evaluate_action
from leastcut.evaluator.oidc_trust import evaluate_oidc_trust, matches_oidc_claim
from leastcut.evaluator.states import can_assume_role, escalation_preconditions_met
from leastcut.models import (
    EscalationPermission,
    EscalationRule,
    EvalRequest,
    IAMPrincipal,
    PolicyDocument,
    PolicyStatement,
)
from leastcut.parsers.iam_json import parse_iam_authorization_details
from tests.oracle import (
    OracleGraph,
    oracle_check_escalation_rule,
    oracle_evaluate_oidc_trust,
    oracle_matches_oidc_claim,
)

GITHUB_ISSUER = "token.actions.githubusercontent.com"
AUD_KEY = f"{GITHUB_ISSUER}:aud"
SUB_KEY = f"{GITHUB_ISSUER}:sub"
CLAIMS = {
    AUD_KEY: "sts.amazonaws.com",
    SUB_KEY: "repo:acme/service:environment:production",
}


def _iam_rule(action: str, resource: str = "*") -> EscalationRule:
    return EscalationRule(
        id="test-rule",
        required_permissions=[
            EscalationPermission(
                permission=action,
                resource_constraints=resource,
            )
        ],
    )


def _oidc_statement(
    *,
    effect: str = "Allow",
    sub: str = "repo:acme/service:environment:production",
    include_aud: bool = True,
) -> PolicyStatement:
    conditions: dict[str, dict[str, str]] = {"StringEquals": {SUB_KEY: sub}}
    if include_aud:
        conditions["StringEquals"][AUD_KEY] = "sts.amazonaws.com"
    return PolicyStatement(
        effect=effect,
        actions=["sts:AssumeRoleWithWebIdentity"],
        resources=["*"],
        principals={
            "Federated": [
                ("arn:aws:iam::123456789012:oidc-provider/"
                 "token.actions.githubusercontent.com")
            ]
        },
        conditions=conditions,
    )


def test_customer_managed_policy_wildcard_is_found_and_oracle_agrees() -> None:
    principal = IAMPrincipal(
        id="policy-editor",
        name="policy-editor",
        kind="user",
        arn="arn:aws:iam::123456789012:user/policy-editor",
        attached_policies=[
            PolicyDocument(
                id="customer-policy-grant",
                statements=[
                    PolicyStatement(
                        actions=["iam:CreatePolicyVersion"],
                        resources=["arn:aws:iam::*:policy/fn2-*"],
                    )
                ],
            )
        ],
    )
    rule = _iam_rule("iam:CreatePolicyVersion", "Target policy ARN must be in Resource")

    assert check_escalation_rule(principal, rule) is True
    assert oracle_check_escalation_rule(principal, rule) is True


def test_unknown_permissions_boundary_is_retained_and_overapproximated() -> None:
    allow = {"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}
    data = {
        "UserDetailList": [
            {
                "UserName": "bounded-user",
                "Arn": "arn:aws:iam::123456789012:user/bounded-user",
                "AttachedManagedPolicies": [
                    {"PolicyArn": "arn:aws:iam::aws:policy/UnknownIdentityPolicy"}
                ],
                "PermissionsBoundary": {
                    "PermissionsBoundaryArn": "arn:aws:iam::aws:policy/unknown-boundary"
                },
            }
        ],
        "RoleDetailList": [
            {
                "RoleName": "bounded-role",
                "Arn": "arn:aws:iam::123456789012:role/bounded-role",
                "RolePolicyList": [
                    {"PolicyName": "allow-s3", "PolicyDocument": allow}
                ],
                "PermissionsBoundary": {
                    "PermissionsBoundaryArn": "arn:aws:iam::aws:policy/unknown-boundary"
                },
            }
        ],
    }
    principals, _ = parse_iam_authorization_details(data)

    assert len(principals) == 2
    for principal in principals:
        assert principal.permissions_boundary is not None
        assert principal.permissions_boundary.managed_by_aws is True
        assert principal.permissions_boundary.content_unknown is True
        decision = evaluate_action(
            principal,
            EvalRequest(
                principal_id=principal.id,
                action="s3:GetObject",
                resource="arn:aws:s3:::test-bucket/object",
            ),
        )
        assert decision.allowed is True
        assert decision.boundary_blocked is False
        rule = _iam_rule("s3:GetObject")
        assert check_escalation_rule(principal, rule) is True
        assert oracle_check_escalation_rule(principal, rule) is True


def test_matching_explicit_deny_blocks_resource_witness_escalation() -> None:
    principal = IAMPrincipal(
        id="denied-policy-editor",
        name="denied-policy-editor",
        kind="user",
        arn="arn:aws:iam::123456789012:user/denied-policy-editor",
        attached_policies=[
            PolicyDocument(
                id="customer-policy-grant",
                statements=[
                    PolicyStatement(
                        actions=["iam:CreatePolicyVersion"],
                        resources=["arn:aws:iam::*:policy/fn2-*"],
                    ),
                    PolicyStatement(
                        effect="Deny",
                        actions=["iam:CreatePolicyVersion"],
                        resources=["arn:aws:iam::123456789012:policy/fn2-*"],
                    ),
                ],
            )
        ],
    )
    rule = _iam_rule("iam:CreatePolicyVersion", "Target policy ARN must be in Resource")

    assert check_escalation_rule(principal, rule) is False
    assert oracle_check_escalation_rule(principal, rule) is False


def test_lambda_passrole_context_rejects_glue_only_permission() -> None:
    principal = IAMPrincipal(
        id="lambda-caller",
        name="lambda-caller",
        kind="user",
        arn="arn:aws:iam::123456789012:user/lambda-caller",
        attached_policies=[
            PolicyDocument(
                id="service-scoped-grant",
                statements=[
                    PolicyStatement(
                        actions=["iam:PassRole"],
                        resources=["*"],
                        conditions={
                            "StringEquals": {
                                "iam:PassedToService": "glue.amazonaws.com"
                            }
                        },
                    ),
                    PolicyStatement(
                        actions=["lambda:CreateFunction"], resources=["*"]
                    ),
                ],
            )
        ],
    )
    rule = EscalationRule(
        id="lambda-rule",
        required_permissions=[
            EscalationPermission(
                permission="iam:PassRole",
                passed_to_service="lambda.amazonaws.com",
            ),
            EscalationPermission(permission="lambda:CreateFunction"),
        ],
    )

    assert check_escalation_rule(principal, rule) is False
    assert oracle_check_escalation_rule(principal, rule) is False


def test_lambda_passrole_context_accepts_matching_service() -> None:
    principal = IAMPrincipal(
        id="lambda-caller",
        name="lambda-caller",
        kind="user",
        arn="arn:aws:iam::123456789012:user/lambda-caller",
        attached_policies=[
            PolicyDocument(
                id="service-scoped-grant",
                statements=[
                    PolicyStatement(
                        actions=["iam:PassRole"],
                        resources=["*"],
                        conditions={
                            "StringEquals": {
                                "iam:PassedToService": "lambda.amazonaws.com"
                            }
                        },
                    ),
                    PolicyStatement(
                        actions=["lambda:CreateFunction"], resources=["*"]
                    ),
                ],
            )
        ],
    )
    rule = EscalationRule(
        id="lambda-rule",
        required_permissions=[
            EscalationPermission(
                permission="iam:PassRole",
                passed_to_service="lambda.amazonaws.com",
            ),
            EscalationPermission(permission="lambda:CreateFunction"),
        ],
    )

    assert check_escalation_rule(principal, rule) is True
    assert oracle_check_escalation_rule(principal, rule) is True


def test_assume_role_requires_a_matching_trust_principal() -> None:
    caller_arn = "arn:aws:iam::123456789012:user/caller"
    target_arn = "arn:aws:iam::123456789012:role/target"
    caller = IAMPrincipal(
        id="caller",
        name="caller",
        kind="user",
        arn=caller_arn,
        attached_policies=[
            PolicyDocument(
                id="assume-role-grant",
                statements=[
                    PolicyStatement(actions=["sts:AssumeRole"], resources=[target_arn])
                ],
            )
        ],
    )

    def target(principals: dict[str, list[str]]) -> IAMPrincipal:
        return IAMPrincipal(
            id="target",
            name="target",
            kind="role",
            arn=target_arn,
            assume_role_policy=PolicyDocument(
                id="trust",
                statements=[
                    PolicyStatement(
                        actions=["sts:AssumeRole"],
                        resources=["*"],
                        principals=principals,
                    )
                ],
            ),
        )

    assert can_assume_role(caller, target({})) is False
    assert can_assume_role(caller, target({"AWS": ["arn:aws:iam::999999999999:root"]})) is False
    assert can_assume_role(caller, target({"AWS": [caller_arn]})) is True
    assert can_assume_role(caller, target({"AWS": ["arn:aws:iam::123456789012:root"]})) is True


def test_assume_role_trust_deny_overrides_matching_allow() -> None:
    caller_arn = "arn:aws:iam::123456789012:user/caller"
    target_arn = "arn:aws:iam::123456789012:role/target"
    caller = IAMPrincipal(
        id="caller",
        name="caller",
        kind="user",
        arn=caller_arn,
        attached_policies=[
            PolicyDocument(
                id="assume-role-grant",
                statements=[
                    PolicyStatement(actions=["sts:AssumeRole"], resources=[target_arn])
                ],
            )
        ],
    )
    target = IAMPrincipal(
        id="target",
        name="target",
        kind="role",
        arn=target_arn,
        assume_role_policy=PolicyDocument(
            id="trust",
            statements=[
                PolicyStatement(
                    actions=["sts:AssumeRole"],
                    resources=["*"],
                    principals={"AWS": [caller_arn]},
                ),
                PolicyStatement(
                    effect="Deny",
                    actions=["sts:AssumeRole"],
                    resources=["*"],
                    principals={"AWS": [caller_arn]},
                ),
            ],
        ),
    )

    assert can_assume_role(caller, target) is False


def test_oracle_graph_requires_trust_principal_for_assume_edge() -> None:
    caller_arn = "arn:aws:iam::123456789012:user/caller"
    target_arn = "arn:aws:iam::123456789012:role/target"
    caller = IAMPrincipal(
        id="caller",
        name="caller",
        kind="user",
        arn=caller_arn,
        attached_policies=[
            PolicyDocument(
                id="assume-role-grant",
                statements=[
                    PolicyStatement(actions=["sts:AssumeRole"], resources=[target_arn])
                ],
            )
        ],
    )
    target = IAMPrincipal(
        id="target",
        name="target",
        kind="role",
        arn=target_arn,
        assume_role_policy=PolicyDocument(
            id="missing-principal-trust",
            statements=[
                PolicyStatement(actions=["sts:AssumeRole"], resources=["*"])
            ],
        ),
    )
    graph = OracleGraph()
    graph.build([caller, target], [])

    assert graph.attack_edge_count().get("ASSUMES", 0) == 0


def test_escalation_preconditions_follows_assume_role_chain() -> None:
    caller_arn = "arn:aws:iam::123456789012:user/caller"
    target_arn = "arn:aws:iam::123456789012:role/target"
    target_policy_arn = "arn:aws:iam::123456789012:policy/escalation-target"
    caller = IAMPrincipal(
        id="caller",
        name="caller",
        kind="user",
        arn=caller_arn,
        attached_policies=[
            PolicyDocument(
                id="assume-role-grant",
                statements=[
                    PolicyStatement(actions=["sts:AssumeRole"], resources=[target_arn])
                ],
            )
        ],
    )
    target = IAMPrincipal(
        id="target",
        name="target",
        kind="role",
        arn=target_arn,
        attached_policies=[
            PolicyDocument(
                id="escalation-grant",
                statements=[
                    PolicyStatement(
                        actions=["iam:CreatePolicyVersion"],
                        resources=[target_policy_arn],
                    )
                ],
            )
        ],
        assume_role_policy=PolicyDocument(
            id="target-trust",
            statements=[
                PolicyStatement(
                    actions=["sts:AssumeRole"],
                    resources=["*"],
                    principals={"AWS": [caller_arn]},
                )
            ],
        ),
    )
    rule = _iam_rule("iam:CreatePolicyVersion", target_policy_arn)

    assert check_escalation_rule(caller, rule, all_principals=[caller, target]) is False
    assert (
        escalation_preconditions_met(
            caller,
            rule,
            all_principals=[caller, target],
        )
        is True
    )


def test_oidc_explicit_deny_overrides_matching_allow() -> None:
    trust = PolicyDocument(
        id="oidc-trust",
        statements=[_oidc_statement(), _oidc_statement(effect="Deny")],
    )

    assert matches_oidc_claim(trust, CLAIMS) is False
    assert oracle_matches_oidc_claim(trust, CLAIMS) is False


def test_oidc_match_requires_github_federated_principal() -> None:
    missing_principal = _oidc_statement()
    missing_principal.principals = {}
    other_provider_deny = _oidc_statement(effect="Deny")
    other_provider_deny.principals = {
        "Federated": [
            "arn:aws:iam::123456789012:oidc-provider/other.example.com"
        ]
    }
    trust = PolicyDocument(
        id="oidc-trust",
        statements=[_oidc_statement(), missing_principal, other_provider_deny],
    )

    assert matches_oidc_claim(trust, CLAIMS) is True
    assert oracle_matches_oidc_claim(trust, CLAIMS) is True

    only_missing_principal = PolicyDocument(
        id="invalid-oidc-trust", statements=[missing_principal]
    )
    assert matches_oidc_claim(only_missing_principal, CLAIMS) is False
    assert oracle_matches_oidc_claim(only_missing_principal, CLAIMS) is False


def test_oidc_risk_requires_each_allow_to_pin_audience_and_subject() -> None:
    role = IAMPrincipal(
        id="broad-oidc-role",
        name="broad-oidc-role",
        kind="role",
        assume_role_policy=PolicyDocument(
            id="oidc-trust",
            statements=[
                _oidc_statement(),
                _oidc_statement(include_aud=False, sub="repo:acme/service:ref:main"),
            ],
        ),
    )
    finding = evaluate_oidc_trust(role)
    oracle_finding = oracle_evaluate_oidc_trust(role)

    assert finding is not None and oracle_finding is not None
    assert finding.audience_validated is False
    assert finding.risk_level == "high"
    assert finding.audience_validated == oracle_finding.audience_validated
    assert finding.risk_level == oracle_finding.risk_level


def test_oidc_allow_without_sub_is_high_risk() -> None:
    role = IAMPrincipal(
        id="unscoped-oidc-role",
        name="unscoped-oidc-role",
        kind="role",
        assume_role_policy=PolicyDocument(
            id="oidc-trust",
            statements=[
                PolicyStatement(
                    actions=["sts:AssumeRoleWithWebIdentity"],
                    resources=["*"],
                    principals={
                        "Federated": [
                            ("arn:aws:iam::123456789012:oidc-provider/"
                             "token.actions.githubusercontent.com")
                        ]
                    },
                    conditions={"StringEquals": {AUD_KEY: "sts.amazonaws.com"}},
                )
            ],
        ),
    )
    finding = evaluate_oidc_trust(role)
    oracle_finding = oracle_evaluate_oidc_trust(role)

    assert finding is not None and oracle_finding is not None
    assert finding.risk_level == "high"
    assert finding.risk_level == oracle_finding.risk_level
