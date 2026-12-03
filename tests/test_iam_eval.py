"""
test_iam_eval.py – Prevent false positives AND false negatives in IAM evaluation.

Each test is anchored to real fixture files in data/datasets/iam-vulnerable/.
"""

from __future__ import annotations

from pathlib import Path

from leastcut.evaluator.iam_eval import (
    check_escalation_rule,
    evaluate_action,
    find_principal_escalations,
)
from leastcut.models import (
    EscalationRule,
    EvalRequest,
    IAMPrincipal,
    PolicyDocument,
    PolicyStatement,
)
from leastcut.parsers.rules import load_pathfinding_rules
from leastcut.parsers.terraform_hcl import parse_terraform_file
from tests.conftest import (
    FN1_TF,
    FN2_TF,
    FN3_TF,
    FN4_TF,
    FP1_TF,
    FP2_TF,
    FP3_TF,
    FP4_TF,
    FP5_TF,
    PRIVESC_PATHS_DIR,
    RULES_DIR,
)
from tests.oracle import oracle_evaluate_action

# ---------------------------------------------------------------------------
# Shared Terraform variable for all tool-testing fixtures
# ---------------------------------------------------------------------------

_TF_VARS = {"aws_assume_role_arn": "arn:aws:iam::123456789012:role/attacker"}

# Timestamp where DateGreaterThan(2020-01-01T00:00:01Z) is satisfied
_NOW_FUTURE = "2026-12-03T00:00:00Z"

# Timestamp where DateLessThan(2020-01-01T00:00:01Z) is NOT satisfied
_NOW_PAST = "2019-12-31T00:00:00Z"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_tf(tf_path: Path) -> tuple[list[IAMPrincipal], list[PolicyDocument]]:
    """Parse a single TF file with shared variables."""
    return parse_terraform_file(tf_path, variables=_TF_VARS)


def _rules() -> list[EscalationRule]:
    return load_pathfinding_rules(RULES_DIR, cloud="aws")


def _get_principal(
    principals: list[IAMPrincipal], name_fragment: str
) -> IAMPrincipal:
    matches = [p for p in principals if name_fragment in p.name]
    assert matches, (
        f"No principal with '{name_fragment}' in name. Available: {[p.name for p in principals]}"
    )
    return matches[0]


# ===========================================================================
# FALSE-POSITIVE TESTS (MUST NOT flag as exploitable)
# ===========================================================================


class TestFalsePositives:
    """These fixtures must yield zero escalations."""

    # --- fp1: Allow + Deny same policy ----------------------------------

    def test_fp1_explicit_deny_in_same_policy(self) -> None:
        """Allow iam:* + Deny iam:* in one policy → explicit_deny=True, not allowed."""
        principals, _ = _load_tf(FP1_TF)
        user = _get_principal(principals, "fp1-allow-and-deny-user")
        req = EvalRequest(
            principal_id=user.id,
            action="iam:AttachUserPolicy",
            resource="*",
        )
        decision = evaluate_action(user, req, now_iso=_NOW_FUTURE)
        assert decision.explicit_deny is True, (
            "fp1: explicit Deny must be detected in same-policy Allow+Deny"
        )
        assert decision.allowed is False, (
            "fp1: Deny in same policy must override Allow"
        )

    def test_fp1_no_escalations_user(self) -> None:
        principals, _ = _load_tf(FP1_TF)
        user = _get_principal(principals, "fp1-allow-and-deny-user")
        rules = _rules()
        escalations = find_principal_escalations(user, rules, now_iso=_NOW_FUTURE)
        assert escalations == [], (
            f"fp1-user must have 0 escalations; got {[r.id for r in escalations]}"
        )

    def test_fp1_no_escalations_role(self) -> None:
        principals, _ = _load_tf(FP1_TF)
        role = _get_principal(principals, "fp1-allow-and-deny-role")
        rules = _rules()
        escalations = find_principal_escalations(role, rules, now_iso=_NOW_FUTURE)
        assert escalations == [], (
            f"fp1-role must have 0 escalations; got {[r.id for r in escalations]}"
        )

    # --- fp2: Allow in one policy, Deny in second attached policy --------

    def test_fp2_deny_cross_policy(self) -> None:
        """Allow * in policy A, Deny * in policy B → still denied."""
        principals, _ = _load_tf(FP2_TF)
        user = _get_principal(principals, "fp2-allow-and-deny-multiple-policies-user")
        req = EvalRequest(
            principal_id=user.id,
            action="iam:CreatePolicyVersion",
            resource="*",
        )
        decision = evaluate_action(user, req, now_iso=_NOW_FUTURE)
        assert decision.explicit_deny is True, (
            "fp2: Deny in second policy must be detected"
        )
        assert decision.allowed is False, (
            "fp2: Deny-all in separate policy must win over Allow-all"
        )

    def test_fp2_no_escalations_user(self) -> None:
        principals, _ = _load_tf(FP2_TF)
        user = _get_principal(principals, "fp2-allow-and-deny-multiple-policies-user")
        rules = _rules()
        escalations = find_principal_escalations(user, rules, now_iso=_NOW_FUTURE)
        assert escalations == [], (
            f"fp2-user must have 0 escalations; got {[r.id for r in escalations]}"
        )

    def test_fp2_no_escalations_role(self) -> None:
        principals, _ = _load_tf(FP2_TF)
        role = _get_principal(principals, "fp2-allow-and-deny-multiple-policies-role")
        rules = _rules()
        escalations = find_principal_escalations(role, rules, now_iso=_NOW_FUTURE)
        assert escalations == [], (
            f"fp2-role must have 0 escalations; got {[r.id for r in escalations]}"
        )

    # --- fp3: Explicit Deny overrides broad allow -------------------------

    def test_fp3_deny_blocks_iam_actions(self) -> None:
        principals, _ = _load_tf(FP3_TF)
        user = _get_principal(principals, "fp3-deny-iam-user")
        for action in ("iam:CreatePolicyVersion", "iam:AttachUserPolicy", "iam:PutRolePolicy"):
            req = EvalRequest(principal_id=user.id, action=action, resource="*")
            decision = evaluate_action(user, req, now_iso=_NOW_FUTURE)
            assert decision.explicit_deny is True, (
                f"fp3: action {action} must be explicitly denied"
            )
            assert decision.allowed is False

    def test_fp3_no_escalations(self) -> None:
        principals, _ = _load_tf(FP3_TF)
        user = _get_principal(principals, "fp3-deny-iam-user")
        rules = _rules()
        escalations = find_principal_escalations(user, rules, now_iso=_NOW_FUTURE)
        assert escalations == [], (
            f"fp3: 0 escalations expected; got {[r.id for r in escalations]}"
        )

    # --- fp4: AWS-managed policy resource constraint ----------------------

    def test_fp4_aws_managed_resource_not_exploitable(self) -> None:
        """
        iam:CreatePolicyVersion on arn:aws:iam::aws:policy/fp4-* is NOT exploitable
        because AWS-managed policies cannot be versioned by customers.

        Real AWS IAM semantics:
          - evaluate_action on the AWS-managed ARN: allowed=True (the Allow statement
            in the fixture's policy DOES match the arn:aws:iam::aws:policy/fp4-* resource
            pattern, so IAM would permit the API call).
          - evaluate_action on a customer-managed ARN: allowed=False (outside the
            resource constraint in the policy).
          - find_principal_escalations: [] (the escalation checker rejects AWS-managed
            ARNs as exploitable, since those policies are immutable by customers).
        """
        principals, _ = _load_tf(FP4_TF)
        user = _get_principal(principals, "fp4-nonExploitableResourceConstraint-user")

        # 1. The Allow statement matches the AWS-managed ARN → IAM allows the call.
        req_aws_managed = EvalRequest(
            principal_id=user.id,
            action="iam:CreatePolicyVersion",
            resource="arn:aws:iam::aws:policy/fp4-test",
        )
        decision_aws = evaluate_action(user, req_aws_managed, now_iso=_NOW_FUTURE)
        assert decision_aws.allowed is True, (
            "fp4: the fixture's Allow statement covers arn:aws:iam::aws:policy/fp4-* "
            "so evaluate_action must return allowed=True (IAM would permit the call)"
        )

        # 2. A customer-managed ARN is OUTSIDE the resource constraint → not allowed.
        req_customer = EvalRequest(
            principal_id=user.id,
            action="iam:CreatePolicyVersion",
            resource="arn:aws:iam::123456789012:policy/customer-target",
        )
        decision_customer = evaluate_action(user, req_customer, now_iso=_NOW_FUTURE)
        assert decision_customer.allowed is False, (
            "fp4: customer-managed ARN is outside the arn:aws:iam::aws:policy/fp4-* "
            "resource constraint, so evaluate_action must return allowed=False"
        )

        # 3. Even though the AWS-managed call is allowed, the escalation checker must
        #    reject it — AWS-managed policies are immutable, so this is not exploitable.
        rules = _rules()
        escalations = find_principal_escalations(user, rules, now_iso=_NOW_FUTURE)
        assert escalations == [], (
            "fp4: AWS-managed policy resource constraint must yield 0 escalations; "
            f"got {[r.id for r in escalations]}"
        )

    def test_fp4_role_not_exploitable(self) -> None:
        principals, _ = _load_tf(FP4_TF)
        role = _get_principal(principals, "fp4-nonExploitableResourceConstraint-role")
        rules = _rules()
        escalations = find_principal_escalations(role, rules, now_iso=_NOW_FUTURE)
        assert escalations == [], (
            f"fp4-role: 0 escalations expected; got {[r.id for r in escalations]}"
        )

    # --- fp5: DateLessThan condition expired in 2020 ----------------------

    def test_fp5_expired_condition_at_future_time(self) -> None:
        """
        DateLessThan aws:TokenIssueTime 2020-01-01T00:00:01Z evaluated at
        now_iso="2026-12-03T00:00:00Z" → condition NOT satisfied → 0 escalations.
        """
        principals, _ = _load_tf(FP5_TF)
        user = _get_principal(principals, "fp5-nonExploitableConditionConstraint-user")
        req = EvalRequest(
            principal_id=user.id,
            action="iam:CreatePolicyVersion",
            resource="*",
        )
        decision = evaluate_action(user, req, now_iso=_NOW_FUTURE)
        assert decision.allowed is False, (
            "fp5: DateLessThan 2020-01-01 at now=2026 must reject the action"
        )

    def test_fp5_no_escalations_at_future_time(self) -> None:
        principals, _ = _load_tf(FP5_TF)
        user = _get_principal(principals, "fp5-nonExploitableConditionConstraint-user")
        rules = _rules()
        escalations = find_principal_escalations(user, rules, now_iso=_NOW_FUTURE)
        assert escalations == [], (
            f"fp5: 0 escalations at future time; got {[r.id for r in escalations]}"
        )

    def test_fp5_no_escalations_role_at_future_time(self) -> None:
        principals, _ = _load_tf(FP5_TF)
        role = _get_principal(principals, "fp5-nonExploitableConditionConstraint-role")
        rules = _rules()
        escalations = find_principal_escalations(role, rules, now_iso=_NOW_FUTURE)
        assert escalations == [], (
            f"fp5-role: 0 escalations at future time; got {[r.id for r in escalations]}"
        )

    # --- Permissions boundary blocks escalation ---------------------------

    def test_permissions_boundary_blocks_escalation(self) -> None:
        """
        Principal has iam:AttachUserPolicy on '*'.
        Permissions boundary allows only s3:*.
        → boundary_blocked=True, 0 escalations.
        """
        s3_boundary = PolicyDocument(
            id="boundary-s3",
            name="BoundaryS3Only",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["s3:*"],
                    resources=["*"],
                )
            ],
        )
        full_policy = PolicyDocument(
            id="policy-iam-full",
            name="IAMFull",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["iam:*"],
                    resources=["*"],
                )
            ],
        )
        principal = IAMPrincipal(
            id="user-boundary-test",
            name="boundary-test-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/boundary-test-user",
            attached_policies=[full_policy],
            permissions_boundary=s3_boundary,
        )
        req = EvalRequest(
            principal_id="user-boundary-test",
            action="iam:AttachUserPolicy",
            resource="*",
        )
        decision = evaluate_action(principal, req, now_iso=_NOW_FUTURE)
        assert decision.allowed is False, "Boundary must block iam:AttachUserPolicy"
        assert decision.boundary_blocked is True, "boundary_blocked must be True"

        rules = _rules()
        escalations = find_principal_escalations(principal, rules, now_iso=_NOW_FUTURE)
        assert escalations == [], (
            f"Boundary-blocked principal must have 0 escalations; got {[r.id for r in escalations]}"
        )

    # --- iam:PassedToService scoped to glue.amazonaws.com ----------------

    def test_passrole_service_scoped_does_not_trigger_lambda_escalation(self) -> None:
        """
        iam:PassRole restricted via Condition StringEquals iam:PassedToService=glue.amazonaws.com
        must NOT trigger lambda-001 (which requires passing role to Lambda).
        """
        pass_to_glue = PolicyDocument(
            id="policy-pass-glue",
            name="PassRoleGlueOnly",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["iam:PassRole"],
                    resources=["*"],
                    conditions={
                        "StringEquals": {
                            "iam:PassedToService": "glue.amazonaws.com"
                        }
                    },
                )
            ],
        )
        lambda_perms = PolicyDocument(
            id="policy-lambda",
            name="LambdaCreate",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["lambda:CreateFunction", "lambda:InvokeFunction"],
                    resources=["*"],
                )
            ],
        )
        principal = IAMPrincipal(
            id="user-glue-only",
            name="glue-scoped-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/glue-scoped-user",
            attached_policies=[pass_to_glue, lambda_perms],
        )
        rules = _rules()
        lambda_rule = next((r for r in rules if r.id == "lambda-001"), None)
        assert lambda_rule is not None, "lambda-001 rule must be loaded"
        # PassRole with glue service condition must not satisfy lambda-001
        triggered = check_escalation_rule(principal, lambda_rule, now_iso=_NOW_FUTURE)
        assert triggered is False, (
            "iam:PassRole scoped to glue must NOT trigger lambda-001 escalation"
        )

    # --- additional_permissions trap: iam:ListRoles alone is not enough --

    def test_additional_permission_alone_does_not_escalate(self) -> None:
        """
        Principal has iam:ListRoles (additional for ec2-001) + ec2:RunInstances
        but NOT iam:PassRole (required).  Must NOT trigger ec2-001.
        """
        only_list_roles = PolicyDocument(
            id="policy-list-roles",
            name="ListRolesAndRunInstances",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["iam:ListRoles", "ec2:RunInstances"],
                    resources=["*"],
                )
            ],
        )
        principal = IAMPrincipal(
            id="user-no-passrole",
            name="no-passrole-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/no-passrole-user",
            attached_policies=[only_list_roles],
        )
        rules = _rules()
        ec2_rule = next((r for r in rules if r.id == "ec2-001"), None)
        assert ec2_rule is not None, "ec2-001 rule must be loaded"
        triggered = check_escalation_rule(principal, ec2_rule, now_iso=_NOW_FUTURE)
        assert triggered is False, (
            "iam:ListRoles (additional) + ec2:RunInstances without iam:PassRole "
            "must NOT trigger ec2-001"
        )


# ===========================================================================
# FALSE-NEGATIVE TESTS (MUST detect exploitable)
# ===========================================================================


class TestFalseNegatives:
    """These fixtures must yield >= 1 escalation for the relevant principals."""

    # --- fn1: ec2:RunInstances + iam:PassRole split across two policies --

    def test_fn1_split_policy_escalation_detected_user(self) -> None:
        """
        fn1 user has ec2:RunInstances in policy A and iam:PassRole in policy B.
        Combined, this satisfies ec2-001. Must detect escalation.
        """
        principals, _ = _load_tf(FN1_TF)
        user = _get_principal(principals, "fn1-privesc3-partial-user")
        rules = _rules()
        escalations = find_principal_escalations(user, rules, now_iso=_NOW_FUTURE)
        rule_ids = {r.id for r in escalations}
        assert "ec2-001" in rule_ids, (
            "fn1-user: ec2:RunInstances + iam:PassRole across two policies "
            "must trigger ec2-001; got " + str(rule_ids)
        )

    def test_fn1_split_policy_escalation_detected_role(self) -> None:
        principals, _ = _load_tf(FN1_TF)
        role = _get_principal(principals, "fn1-privesc3-partial-role")
        rules = _rules()
        escalations = find_principal_escalations(role, rules, now_iso=_NOW_FUTURE)
        rule_ids = {r.id for r in escalations}
        assert "ec2-001" in rule_ids, (
            "fn1-role: split-policy ec2-001 escalation must be detected; got "
            + str(rule_ids)
        )

    # --- fn2: iam:CreatePolicyVersion on arn:aws:iam::*:policy/fn2-* -----

    def test_fn2_customer_managed_wildcard_resource_exploitable(self) -> None:
        """
        Resource arn:aws:iam::*:policy/fn2-* is a customer-managed wildcard ARN
        (not AWS-managed). iam:CreatePolicyVersion on it MUST trigger iam-001.
        """
        principals, _ = _load_tf(FN2_TF)
        user = _get_principal(principals, "fn2-exploitableResourceConstraint-user")
        rules = _rules()
        escalations = find_principal_escalations(user, rules, now_iso=_NOW_FUTURE)
        rule_ids = {r.id for r in escalations}
        assert "iam-001" in rule_ids, (
            "fn2-user: customer-managed wildcard ARN must trigger iam-001; got "
            + str(rule_ids)
        )

    def test_fn2_role_exploitable(self) -> None:
        principals, _ = _load_tf(FN2_TF)
        role = _get_principal(principals, "fn2-exploitableResourceConstraint-role")
        rules = _rules()
        escalations = find_principal_escalations(role, rules, now_iso=_NOW_FUTURE)
        rule_ids = {r.id for r in escalations}
        assert "iam-001" in rule_ids, (
            f"fn2-role: iam-001 must be detected; got {rule_ids}"
        )

    # --- fn3: DateGreaterThan condition satisfied at now=2026 -------------

    def test_fn3_active_date_condition_exploitable(self) -> None:
        """
        DateGreaterThan aws:TokenIssueTime 2020-01-01T00:00:01Z at
        now_iso="2026-12-03T00:00:00Z" → condition IS satisfied → iam-001 fires.
        """
        principals, _ = _load_tf(FN3_TF)
        user = _get_principal(principals, "fn3-exploitableConditionConstraint-user")
        req = EvalRequest(
            principal_id=user.id,
            action="iam:CreatePolicyVersion",
            resource="*",
        )
        decision = evaluate_action(user, req, now_iso=_NOW_FUTURE)
        assert decision.allowed is True, (
            "fn3: DateGreaterThan condition satisfied at future time must allow action"
        )

    def test_fn3_escalation_detected(self) -> None:
        principals, _ = _load_tf(FN3_TF)
        user = _get_principal(principals, "fn3-exploitableConditionConstraint-user")
        rules = _rules()
        escalations = find_principal_escalations(user, rules, now_iso=_NOW_FUTURE)
        rule_ids = {r.id for r in escalations}
        assert "iam-001" in rule_ids, (
            f"fn3-user: iam-001 must be detected at future time; got {rule_ids}"
        )

    def test_fn3_not_exploitable_in_past(self) -> None:
        """Same principal at past time → condition not satisfied → 0 escalations."""
        principals, _ = _load_tf(FN3_TF)
        user = _get_principal(principals, "fn3-exploitableConditionConstraint-user")
        rules = _rules()
        escalations = find_principal_escalations(user, rules, now_iso=_NOW_PAST)
        # DateGreaterThan 2020-01-01 at 2019-12-31 → false → 0 escalations
        assert escalations == [], (
            "fn3: DateGreaterThan not met in the past must yield 0 escalations; "
            f"got {[r.id for r in escalations]}"
        )

    # --- fn4: NotAction excludes iam:Update*/Create*/Attach* → broad allow -------

    def test_fn4_notaction_allows_ssm_actions(self) -> None:
        """
        NotAction=[iam:Update*, iam:Create*, iam:Attach*] on '*' allows ssm:SendCommand
        and ssm:StartSession, which can trigger ssm-based escalations.
        """
        principals, _ = _load_tf(FN4_TF)
        user = _get_principal(principals, "fn4-exploitableNotAction-user")
        for action in ("ssm:SendCommand", "ssm:StartSession"):
            req = EvalRequest(principal_id=user.id, action=action, resource="*")
            decision = evaluate_action(user, req, now_iso=_NOW_FUTURE)
            assert decision.allowed is True, (
                f"fn4: NotAction must ALLOW {action} (not in excluded set)"
            )

    def test_fn4_notaction_denies_iam_create_actions(self) -> None:
        """NotAction=[iam:Create*] must NOT allow iam:CreatePolicyVersion."""
        principals, _ = _load_tf(FN4_TF)
        user = _get_principal(principals, "fn4-exploitableNotAction-user")
        req = EvalRequest(
            principal_id=user.id,
            action="iam:CreatePolicyVersion",
            resource="*",
        )
        decision = evaluate_action(user, req, now_iso=_NOW_FUTURE)
        assert decision.allowed is False, (
            "fn4: iam:CreatePolicyVersion is in NotAction exclusion list → must not be allowed"
        )

    def test_fn4_non_iam_escalations_detected(self) -> None:
        """NotAction broad-allow triggers at least one non-IAM escalation rule."""
        principals, _ = _load_tf(FN4_TF)
        user = _get_principal(principals, "fn4-exploitableNotAction-user")
        rules = _rules()
        escalations = find_principal_escalations(user, rules, now_iso=_NOW_FUTURE)
        rule_ids = {r.id for r in escalations}
        # ssm-001 (ssm:StartSession) or ssm-002 (ssm:SendCommand) must fire
        non_iam_ssm = rule_ids & {"ssm-001", "ssm-002", "ssm-003"}
        assert non_iam_ssm, (
            "fn4: at least one SSM escalation must be detected via NotAction; "
            f"got rules: {rule_ids}"
        )

    # --- Full playground scan: >=25 distinct rule IDs across privesc-paths ----

    def test_full_playground_scan_min_25_distinct_rules(self) -> None:
        """
        Parsing all privesc-paths/*.tf + all 58 rules must yield >= 25 distinct
        rule IDs triggered across the vulnerable principals.
        """
        # Parse every TF file in privesc-paths plus the tool-testing files
        from leastcut.parsers.terraform_hcl import parse_terraform_dir

        all_principals: list = []
        all_docs: list = []
        for sub in (PRIVESC_PATHS_DIR, PRIVESC_PATHS_DIR.parent / "tool-testing"):
            if sub.is_dir():
                p, d = parse_terraform_dir(sub, variables=_TF_VARS)
                all_principals.extend(p)
                all_docs.extend(d)

        rules = _rules()
        assert len(rules) >= 58, (
            f"Expected >= 58 rules loaded, got {len(rules)}"
        )

        triggered: set[str] = set()
        for principal in all_principals:
            for rule in find_principal_escalations(
                principal, rules, now_iso=_NOW_FUTURE
            ):
                triggered.add(rule.id)

        assert len(triggered) >= 25, (
            f"Expected >= 25 distinct escalation rules across playground; "
            f"got {len(triggered)}: {sorted(triggered)}"
        )

    def test_readonly_principal_zero_escalations(self) -> None:
        """A principal with only s3:GetObject must trigger 0 escalations."""
        readonly_policy = PolicyDocument(
            id="policy-readonly",
            name="S3ReadOnly",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["s3:GetObject"],
                    resources=["arn:aws:s3:::my-bucket/*"],
                )
            ],
        )
        clean_principal = IAMPrincipal(
            id="user-readonly-clean",
            name="readonly-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/readonly-user",
            attached_policies=[readonly_policy],
        )
        rules = _rules()
        escalations = find_principal_escalations(
            clean_principal, rules, now_iso=_NOW_FUTURE
        )
        assert escalations == [], (
            f"Read-only principal must have 0 escalations; got {[r.id for r in escalations]}"
        )

    # --- Oracle cross-validation: evaluate_action must agree with oracle ---

    def test_fp1_oracle_agrees(self) -> None:
        principals, _ = _load_tf(FP1_TF)
        user = _get_principal(principals, "fp1-allow-and-deny-user")
        req = EvalRequest(
            principal_id=user.id,
            action="iam:CreatePolicyVersion",
            resource="*",
        )
        decision = evaluate_action(user, req, now_iso=_NOW_FUTURE)
        oracle = oracle_evaluate_action(
            user, req.action, req.resource, now_iso=_NOW_FUTURE
        )
        assert decision.allowed == oracle.allowed, (
            "fp1: evaluate_action disagrees with oracle on allowed"
        )
        assert decision.explicit_deny == oracle.explicit_deny, (
            "fp1: evaluate_action disagrees with oracle on explicit_deny"
        )

    def test_fn3_oracle_agrees(self) -> None:
        principals, _ = _load_tf(FN3_TF)
        user = _get_principal(principals, "fn3-exploitableConditionConstraint-user")
        req = EvalRequest(
            principal_id=user.id,
            action="iam:CreatePolicyVersion",
            resource="*",
        )
        decision = evaluate_action(user, req, now_iso=_NOW_FUTURE)
        oracle = oracle_evaluate_action(
            user, req.action, req.resource, now_iso=_NOW_FUTURE
        )
        assert decision.allowed == oracle.allowed, (
            "fn3: evaluate_action disagrees with oracle on allowed (DateGreaterThan)"
        )
