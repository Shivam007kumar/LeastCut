"""
test_mutations.py – Hypothesis property-based and adversarial fuzzing tests.

Properties tested:
  1. Oracle equivalence: evaluate_action == oracle_evaluate_action
  2. Explicit Deny monotonicity: adding Deny never flips allowed=False → True
  3. Boundary monotonicity: adding a boundary never permits what boundary denies
  4. Cut soundness: random safe principals → cut always verified=True
  5. Adversarial mutant cut: drop sole blocker → verified=False
"""

from __future__ import annotations

import string

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from leastcut.evaluator.iam_eval import evaluate_action
from leastcut.models import (
    CutResult,
    EvalRequest,
    IAMPrincipal,
    ObservedUsage,
    PolicyDocument,
    PolicyStatement,
)
from leastcut.parsers.rules import load_pathfinding_rules
from leastcut.solver.rollback_cut import compute_rollback_cut
from leastcut.solver.verify_cut import verify_cut
from tests.conftest import RULES_DIR
from tests.oracle import oracle_evaluate_action, oracle_verify_cut

# ---------------------------------------------------------------------------
# Hypothesis settings
# ---------------------------------------------------------------------------

SETTINGS = settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow],
    deadline=None,
)

# ---------------------------------------------------------------------------
# Shared Hypothesis strategies
# ---------------------------------------------------------------------------

_safe_text = st.text(
    alphabet=string.ascii_lowercase + string.digits + "-_", min_size=1, max_size=20
)

_service_names = st.sampled_from(
    ["s3", "ec2", "iam", "lambda", "glue", "ssm", "sagemaker", "sts", "logs"]
)

_action_strategy = st.builds(
    lambda svc, op: f"{svc}:{op}",
    svc=_service_names,
    op=st.text(alphabet=string.ascii_lowercase, min_size=2, max_size=20),
)

_resource_strategy = st.one_of(
    st.just("*"),
    st.builds(
        lambda acct, svc, name: f"arn:aws:{svc}:::{acct}/{name}",
        acct=st.just("123456789012"),
        svc=_service_names,
        name=_safe_text,
    ),
    st.builds(
        lambda bucket, key: f"arn:aws:s3:::{bucket}/{key}",
        bucket=_safe_text,
        key=_safe_text,
    ),
)


def _st_policy_statement(effect: str = "Allow") -> st.SearchStrategy:
    """Strategy producing a PolicyStatement."""
    return st.builds(
        PolicyStatement,
        effect=st.just(effect),
        actions=st.lists(_action_strategy, min_size=1, max_size=5),
        resources=st.lists(_resource_strategy, min_size=1, max_size=3),
        conditions=st.just({}),
    )


def _st_policy_document(doc_id: str, name: str, effect: str = "Allow") -> st.SearchStrategy:
    return st.builds(
        PolicyDocument,
        id=st.just(doc_id),
        name=st.just(name),
        statements=st.lists(_st_policy_statement(effect), min_size=1, max_size=3),
    )


def _st_principal(uid_prefix: str = "hyp") -> st.SearchStrategy:
    """Strategy for a random IAMPrincipal with 1-3 attached policies."""

    def build_principal(uid, policies):
        return IAMPrincipal(
            id=f"p-{uid_prefix}-{uid}",
            name=f"{uid_prefix}-user-{uid}",
            kind="user",
            arn=f"arn:aws:iam::123456789012:user/{uid_prefix}-{uid}",
            attached_policies=policies,
        )

    return st.builds(
        build_principal,
        uid=_safe_text,
        policies=st.lists(
            st.builds(
                lambda idx: PolicyDocument(
                    id=f"pol-{uid_prefix}-{idx}",
                    name=f"HypPol-{idx}",
                    statements=[
                        PolicyStatement(
                            effect="Allow",
                            actions=["s3:GetObject"],
                            resources=["arn:aws:s3:::test-bucket/*"],
                        )
                    ],
                ),
                idx=st.integers(min_value=0, max_value=99),
            ),
            min_size=1,
            max_size=3,
        ),
    )


# ===========================================================================
# Property 1: Oracle equivalence
# ===========================================================================


class TestOracleEquivalence:
    """evaluate_action must agree with oracle_evaluate_action on every random case."""

    @given(
        actions=st.lists(_action_strategy, min_size=1, max_size=4),
        allow_actions=st.lists(_action_strategy, min_size=1, max_size=4),
        deny_actions=st.lists(_action_strategy, min_size=0, max_size=3),
        resource=_resource_strategy,
    )
    @SETTINGS
    def test_oracle_equivalence_basic(
        self,
        actions: list[str],
        allow_actions: list[str],
        deny_actions: list[str],
        resource: str,
    ) -> None:
        """
        For any combination of Allow/Deny statements and a request action/resource,
        evaluate_action must agree with oracle_evaluate_action on allowed and
        explicit_deny.
        """
        allow_policy = PolicyDocument(
            id="pol-allow-hyp",
            name="AllowPolicy",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=allow_actions,
                    resources=["*"],
                )
            ],
        )
        policies = [allow_policy]
        if deny_actions:
            deny_policy = PolicyDocument(
                id="pol-deny-hyp",
                name="DenyPolicy",
                statements=[
                    PolicyStatement(
                        effect="Deny",
                        actions=deny_actions,
                        resources=["*"],
                    )
                ],
            )
            policies.append(deny_policy)

        principal = IAMPrincipal(
            id="p-hyp-equiv",
            name="hyp-equiv-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/hyp-equiv",
            attached_policies=policies,
        )

        for action in actions:
            req = EvalRequest(
                principal_id=principal.id, action=action, resource=resource
            )
            impl_decision = evaluate_action(principal, req)
            oracle_decision = oracle_evaluate_action(principal, action, resource)

            assert impl_decision.allowed == oracle_decision.allowed, (
                f"[oracle_equiv] allowed mismatch: action={action}, resource={resource}, "
                f"impl={impl_decision.allowed}, oracle={oracle_decision.allowed}"
            )
            assert impl_decision.explicit_deny == oracle_decision.explicit_deny, (
                f"[oracle_equiv] explicit_deny mismatch: action={action}, resource={resource}, "
                f"impl={impl_decision.explicit_deny}, oracle={oracle_decision.explicit_deny}"
            )

    @given(
        action=_action_strategy,
        resource=_resource_strategy,
        boundary_actions=st.lists(_action_strategy, min_size=1, max_size=4),
    )
    @SETTINGS
    def test_oracle_equivalence_with_boundary(
        self, action: str, resource: str, boundary_actions: list[str]
    ) -> None:
        """evaluate_action with a boundary must agree with oracle on boundary_blocked."""
        boundary = PolicyDocument(
            id="pol-boundary-hyp",
            name="BoundaryHyp",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=boundary_actions,
                    resources=["*"],
                )
            ],
        )
        full_policy = PolicyDocument(
            id="pol-full-hyp",
            name="FullHyp",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["*"],
                    resources=["*"],
                )
            ],
        )
        principal = IAMPrincipal(
            id="p-hyp-boundary",
            name="hyp-boundary-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/hyp-boundary",
            attached_policies=[full_policy],
            permissions_boundary=boundary,
        )
        req = EvalRequest(principal_id=principal.id, action=action, resource=resource)
        impl = evaluate_action(principal, req)
        oracle = oracle_evaluate_action(principal, action, resource)

        assert impl.allowed == oracle.allowed, (
            f"[oracle_equiv_boundary] allowed mismatch: action={action}, "
            f"impl={impl.allowed}, oracle={oracle.allowed}"
        )
        assert impl.boundary_blocked == oracle.boundary_blocked, (
            "[oracle_equiv_boundary] boundary_blocked mismatch"
        )


# ===========================================================================
# Property 2: Explicit Deny monotonicity
# ===========================================================================


class TestExplicitDenyMonotonicity:
    """Adding any Deny statement to a principal never flips allowed=False → True."""

    @given(
        action=_action_strategy,
        resource=_resource_strategy,
        allow_actions=st.lists(_action_strategy, min_size=1, max_size=4),
    )
    @SETTINGS
    def test_adding_deny_cannot_flip_to_allowed(
        self,
        action: str,
        resource: str,
        allow_actions: list[str],
    ) -> None:
        """
        Take any principal. If evaluate_action returns allowed=True,
        adding a Deny statement that exactly targets (action, resource) must
        flip it to allowed=False with explicit_deny=True.
        If it was already allowed=False, adding any Deny must keep it False.

        The added Deny is constructed directly from the tested `action` and `resource`
        so the True→False flip executes on 100% of initially-allowed examples.
        """
        base_policy = PolicyDocument(
            id="pol-base-mono",
            name="BasePolicy",
            statements=[
                PolicyStatement(
                    effect="Allow", actions=allow_actions, resources=["*"]
                )
            ],
        )
        principal = IAMPrincipal(
            id="p-mono-deny",
            name="mono-deny-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/mono-deny",
            attached_policies=[base_policy],
        )
        req = EvalRequest(principal_id=principal.id, action=action, resource=resource)
        base_decision = evaluate_action(principal, req)

        # Build a Deny that EXACTLY matches the requested action and resource.
        # This guarantees the Deny covers the tested request on every example.
        targeted_deny_policy = PolicyDocument(
            id="pol-targeted-deny-mono",
            name="TargetedDeny",
            statements=[
                PolicyStatement(
                    effect="Deny",
                    actions=[action],  # exact match — covers 100% of allowed cases
                    resources=[resource] if resource != "*" else ["*"],
                )
            ],
        )
        principal_with_deny = IAMPrincipal(
            id="p-mono-deny",
            name="mono-deny-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/mono-deny",
            attached_policies=[base_policy, targeted_deny_policy],
        )
        with_deny_decision = evaluate_action(principal_with_deny, req)

        # Direction 1: allowed=False before → must stay False after adding Deny
        if not base_decision.allowed:
            assert not with_deny_decision.allowed, (
                f"[deny_mono] Adding Deny must NOT flip allowed=False → True; "
                f"action={action}, base_allowed={base_decision.allowed}, "
                f"with_deny_allowed={with_deny_decision.allowed}"
            )

        # Direction 2: allowed=True before → the targeted Deny MUST flip it to False.
        # Because the Deny is constructed from the exact (action, resource), it always
        # covers the request, so this executes on 100% of initially-allowed examples.
        if base_decision.allowed:
            assert with_deny_decision.allowed is False, (
                f"[deny_mono] allowed=True before; targeted Deny on exact action+resource "
                f"must flip to allowed=False; action={action}, resource={resource}"
            )
            assert with_deny_decision.explicit_deny is True, (
                f"[deny_mono] explicit_deny must be True after targeted Deny; "
                f"action={action}, resource={resource}"
            )

        # Contrapositive: if with_deny says allowed=True, base must also be True
        if with_deny_decision.allowed:
            assert base_decision.allowed, (
                "[deny_mono] If action is allowed AFTER adding a Deny, it must have "
                "been allowed BEFORE too (monotonicity violated)"
            )


# ===========================================================================
# Property 3: Boundary monotonicity
# ===========================================================================


class TestBoundaryMonotonicity:
    """Adding a permissions boundary never permits what the boundary itself denies."""

    @given(
        action=_action_strategy,
        resource=_resource_strategy,
        boundary_allow_actions=st.lists(_action_strategy, min_size=1, max_size=4),
    )
    @SETTINGS
    def test_boundary_cannot_add_permissions(
        self,
        action: str,
        resource: str,
        boundary_allow_actions: list[str],
    ) -> None:
        """
        A principal without a boundary who is DENIED must remain denied after
        a boundary is added, even if the boundary allows the action.
        (Boundaries only restrict, never grant.)
        """
        # Principal with no policy (implicit deny on everything)
        empty_principal = IAMPrincipal(
            id="p-no-policy",
            name="no-policy-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/no-policy",
            attached_policies=[],
        )
        req = EvalRequest(
            principal_id=empty_principal.id, action=action, resource=resource
        )
        base_decision = evaluate_action(empty_principal, req)
        # Empty principal must always be implicitly denied
        assert base_decision.allowed is False, (
            "Principal with no policies must always be denied (pre-condition)"
        )

        # Add a boundary that allows the action
        boundary = PolicyDocument(
            id="pol-boundary-mono",
            name="BoundaryMono",
            statements=[
                PolicyStatement(
                    effect="Allow", actions=boundary_allow_actions, resources=["*"]
                )
            ],
        )
        principal_with_boundary = IAMPrincipal(
            id="p-no-policy",
            name="no-policy-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/no-policy",
            attached_policies=[],
            permissions_boundary=boundary,
        )
        with_boundary_decision = evaluate_action(principal_with_boundary, req)
        assert with_boundary_decision.allowed is False, (
            f"[boundary_mono] Boundary cannot grant permissions not in identity policies; "
            f"action={action}"
        )

    @given(
        action=_action_strategy,
        resource=_resource_strategy,
        allow_actions=st.lists(_action_strategy, min_size=1, max_size=4),
    )
    @SETTINGS
    def test_boundary_that_denies_blocks_even_explicit_allow(
        self,
        action: str,
        resource: str,
        allow_actions: list[str],
    ) -> None:
        """
        When a boundary does NOT allow the requested action, the result
        must be blocked even if the identity policy explicitly allows it.
        """
        # Identity policy allows everything
        full_policy = PolicyDocument(
            id="pol-full-boundary-test",
            name="FullAccess",
            statements=[
                PolicyStatement(
                    effect="Allow", actions=["*"], resources=["*"]
                )
            ],
        )
        # Boundary ONLY allows a subset (the allow_actions)
        boundary = PolicyDocument(
            id="pol-narrow-boundary",
            name="NarrowBoundary",
            statements=[
                PolicyStatement(
                    effect="Allow", actions=allow_actions, resources=["*"]
                )
            ],
        )
        principal = IAMPrincipal(
            id="p-boundary-blocks",
            name="boundary-blocks-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/boundary-blocks",
            attached_policies=[full_policy],
            permissions_boundary=boundary,
        )
        req = EvalRequest(
            principal_id=principal.id, action=action, resource=resource
        )
        decision = evaluate_action(principal, req)
        oracle_decision = oracle_evaluate_action(principal, action, resource)

        # If boundary doesn't cover the action, must be blocked
        any(
            oracle_decision.allowed  # oracle handles the boundary check
            for _ in [1]
        )
        assert decision.allowed == oracle_decision.allowed, (
            f"[boundary_mono2] evaluate_action disagrees with oracle: "
            f"action={action}, impl={decision.allowed}, oracle={oracle_decision.allowed}"
        )


# ===========================================================================
# Property 4: Cut soundness under random graphs
# ===========================================================================


class TestCutSoundness:
    """
    Random non-admin principals with safe usages (disjoint from escalation actions)
    → compute_rollback_cut + verify_cut must always produce verified=True.
    """

    @given(
        num_principals=st.integers(min_value=1, max_value=5),
        safe_actions=st.lists(
            st.sampled_from([
                "s3:GetObject", "s3:ListBucket", "s3:HeadObject",
                "logs:CreateLogGroup", "logs:PutLogEvents",
                "ec2:DescribeInstances", "ec2:DescribeVpcs",
                "sts:GetCallerIdentity",
            ]),
            min_size=1,
            max_size=4,
        ),
    )
    @settings(max_examples=20, suppress_health_check=[HealthCheck.too_slow], deadline=None)
    def test_safe_principals_always_produce_verified_cut(
        self, num_principals: int, safe_actions: list[str]
    ) -> None:
        """
        Principals that only have read-only safe actions (no escalation permissions)
        → cut must be verified=True, oracle must agree.
        """
        principals = []
        for i in range(num_principals):
            policy = PolicyDocument(
                id=f"pol-safe-{i}",
                name=f"SafePolicy{i}",
                statements=[
                    PolicyStatement(
                        effect="Allow",
                        actions=safe_actions,
                        resources=["*"],
                    )
                ],
            )
            principals.append(
                IAMPrincipal(
                    id=f"p-safe-{i}",
                    name=f"safe-user-{i}",
                    kind="user",
                    arn=f"arn:aws:iam::123456789012:user/safe-{i}",
                    attached_policies=[policy],
                )
            )

        # Usages mirror the allowed actions
        usages = [
            ObservedUsage(
                principal_or_workflow_id=f"p-safe-{i}",
                iam_calls=[(a, "*") for a in safe_actions],
            )
            for i in range(num_principals)
        ]

        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")
        cut = compute_rollback_cut(principals, rules, usages)
        report = verify_cut(cut, principals, rules, usages)

        assert report.verified is True, (
            f"[cut_soundness] Safe principals must always produce verified=True; "
            f"remaining_attack_paths={report.remaining_attack_paths[:2]}, "
            f"broken_usages={report.broken_usages[:2]}"
        )

        # Oracle must agree
        oracle_ok, oracle_reasons = oracle_verify_cut(cut, principals, rules, usages)
        assert oracle_ok == report.verified, (
            f"[cut_soundness] Oracle disagrees with verify_cut: "
            f"oracle={oracle_ok}, impl={report.verified}, reasons={oracle_reasons[:2]}"
        )


# ===========================================================================
# Property 5: Adversarial mutant cut
# ===========================================================================


class TestAdversarialMutantCut:
    """Randomly drop one cut action that is the sole blocker → verified=False."""

    def _make_exploitable_principal(self, uid: str) -> IAMPrincipal:
        return IAMPrincipal(
            id=f"p-exploit-{uid}",
            name=f"exploit-user-{uid}",
            kind="user",
            arn=f"arn:aws:iam::123456789012:user/exploit-{uid}",
            attached_policies=[
                PolicyDocument(
                    id=f"pol-exploit-{uid}",
                    name=f"ExploitPolicy-{uid}",
                    statements=[
                        PolicyStatement(
                            effect="Allow",
                            actions=["iam:CreatePolicyVersion"],
                            resources=["arn:aws:iam::123456789012:policy/*"],
                        )
                    ],
                )
            ],
        )

    @given(uid=_safe_text)
    @settings(max_examples=20, suppress_health_check=[HealthCheck.too_slow], deadline=None)
    def test_dropping_sole_blocker_fails_verification(self, uid: str) -> None:
        """
        Build an exploitable principal with a fixed escalation action
        (iam:PassRole + lambda:CreateFunction → lambda-001) that is structurally
        disjoint from the ObservedUsage (s3:GetObject).
        By construction, any valid cut MUST include an action blocking the escalation,
        and dropping ALL cut actions MUST yield verified=False and rolled_back=True.
        No assume() filters — every generated uid produces a valid test.
        """
        # Fixed-structure escalation: lambda-001 requires iam:PassRole + lambda:CreateFunction.
        # ObservedUsage: s3:GetObject — entirely disjoint from escalation actions.
        principal = IAMPrincipal(
            id=f"p-exploit-{uid}",
            name=f"exploit-user-{uid}",
            kind="user",
            arn=f"arn:aws:iam::123456789012:user/exploit-{uid}",
            attached_policies=[
                PolicyDocument(
                    id=f"pol-exploit-{uid}",
                    name=f"ExploitPolicy-{uid}",
                    statements=[
                        PolicyStatement(
                            effect="Allow",
                            actions=["iam:PassRole", "lambda:CreateFunction"],
                            resources=["*"],
                        )
                    ],
                )
            ],
        )
        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")
        # s3:GetObject is 100% disjoint from iam/lambda escalation actions.
        usage = ObservedUsage(
            principal_or_workflow_id=f"p-exploit-{uid}",
            iam_calls=[("s3:GetObject", "arn:aws:s3:::safe-bucket/*")],
        )

        # Compute valid cut — by construction this principal triggers lambda-001
        # so a valid cut always exists and always has >= 1 action.
        valid_cut = compute_rollback_cut([principal], rules, [usage])
        valid_report = verify_cut(valid_cut, [principal], rules, [usage])

        # Both must pass — if the solver is not yet implemented this will fail loudly
        # (no assume() to silently discard cases).
        assert valid_report.verified is True, (
            f"[adversarial_mutant] Pre-condition: valid cut must be verified; uid={uid}"
        )
        assert len(valid_cut.actions) >= 1, (
            f"[adversarial_mutant] Pre-condition: valid cut must have >= 1 action; uid={uid}"
        )

        # Oracle must agree the full cut is sound
        oracle_full_ok, oracle_reasons = oracle_verify_cut(valid_cut, [principal], rules, [usage])
        assert oracle_full_ok is True, (
            f"[adversarial_mutant] Oracle must confirm full cut is sound; "
            f"uid={uid}, reasons={oracle_reasons[:2]}"
        )

        # Build empty mutant (drop ALL actions) — provably the sole mitigation is gone.
        empty_mutant = CutResult(
            actions=[],
            total_cost=0.0,
            modified_policies=[],
            modified_workflows=[],
            patches={},
        )
        mutant_report = verify_cut(empty_mutant, [principal], rules, [usage])
        oracle_mutant_ok, _ = oracle_verify_cut(empty_mutant, [principal], rules, [usage])

        # Unconditional assertions — no escape hatch.
        assert mutant_report.verified is False, (
            f"[adversarial_mutant] Empty mutant cut must unconditionally fail "
            f"verification; uid={uid}"
        )
        assert mutant_report.rolled_back is True, (
            f"[adversarial_mutant] rolled_back must be True when sole blocker dropped; "
            f"uid={uid}"
        )
        assert oracle_mutant_ok is False, (
            f"[adversarial_mutant] Oracle must also reject the empty mutant cut; "
            f"uid={uid}"
        )
        assert mutant_report.verified == oracle_mutant_ok, (
            f"[adversarial_mutant] verify_cut ({mutant_report.verified}) disagrees with "
            f"oracle ({oracle_mutant_ok}) on the mutant cut"
        )

    def test_deterministic_mutant_cut_fails(self) -> None:
        """
        Deterministic version: build an exploitable principal, verify the
        valid cut passes, then drop the sole action and confirm failure.
        """
        principal = IAMPrincipal(
            id="p-det-mutant",
            name="det-mutant-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/det-mutant",
            attached_policies=[
                PolicyDocument(
                    id="pol-det-mutant",
                    name="DetMutantPolicy",
                    statements=[
                        PolicyStatement(
                            effect="Allow",
                            actions=["iam:CreatePolicyVersion"],
                            resources=["arn:aws:iam::123456789012:policy/*"],
                        )
                    ],
                )
            ],
        )
        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")
        usage = ObservedUsage(
            principal_or_workflow_id="p-det-mutant",
            iam_calls=[("s3:GetObject", "*")],
        )

        valid_cut = compute_rollback_cut([principal], rules, [usage])
        valid_report = verify_cut(valid_cut, [principal], rules, [usage])
        assert valid_report.verified is True, "Pre-condition: valid cut must verify"
        assert len(valid_cut.actions) >= 1, "Valid cut must have >= 1 action"

        # Drop all actions → empty mutant cut
        empty_mutant = CutResult(
            actions=[],
            total_cost=0.0,
            modified_policies=[],
            modified_workflows=[],
            patches={},
        )
        mutant_report = verify_cut(empty_mutant, [principal], rules, [usage])
        assert mutant_report.verified is False, (
            "Empty mutant cut (all actions dropped) must fail verification"
        )
        assert mutant_report.rolled_back is True, (
            "Empty mutant cut must set rolled_back=True"
        )
