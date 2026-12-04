"""
test_cypher_vs_oracle.py – Differential suite: RelateDB vs NetworkX oracle parity.

Every test loads the same data into both engines and asserts exact agreement.
"""

from __future__ import annotations

from leastcut.graph.actor import GraphActor
from leastcut.graph.loader import load_environment
from leastcut.graph.queries import (
    query_escalation_paths,
    query_node_counts,
    query_shortest_path_length,
)
from leastcut.graph.schema import init_schema
from leastcut.models import (
    EscalationRule,
    IAMPrincipal,
    PolicyDocument,
    PolicyStatement,
    WorkflowSpec,
)
from leastcut.parsers.rules import load_pathfinding_rules
from tests.conftest import (
    RULES_DIR,
)
from tests.oracle import OracleGraph

# ---------------------------------------------------------------------------
# Shared Terraform variable
# ---------------------------------------------------------------------------

_TF_VARS = {"aws_assume_role_arn": "arn:aws:iam::123456789012:role/attacker"}
_NOW = "2026-12-03T00:00:00Z"


# ---------------------------------------------------------------------------
# Small deterministic fixture for fast differential tests
# ---------------------------------------------------------------------------

def _small_principals() -> list[IAMPrincipal]:
    """Three principals: one clean, one with iam-001, one with ec2-001."""
    clean = IAMPrincipal(
        id="p-clean",
        name="clean-user",
        kind="user",
        arn="arn:aws:iam::123456789012:user/clean-user",
        attached_policies=[
            PolicyDocument(
                id="pol-clean",
                name="S3ReadOnly",
                statements=[
                    PolicyStatement(
                        effect="Allow", actions=["s3:GetObject"], resources=["*"]
                    )
                ],
            )
        ],
    )
    iam001_principal = IAMPrincipal(
        id="p-iam001",
        name="iam001-user",
        kind="user",
        arn="arn:aws:iam::123456789012:user/iam001-user",
        attached_policies=[
            PolicyDocument(
                id="pol-iam001",
                name="CreatePolicyVersion",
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
    ec2001_principal = IAMPrincipal(
        id="p-ec2001",
        name="ec2001-user",
        kind="user",
        arn="arn:aws:iam::123456789012:user/ec2001-user",
        attached_policies=[
            PolicyDocument(
                id="pol-ec2001",
                name="EC2AndPassRole",
                statements=[
                    PolicyStatement(
                        effect="Allow",
                        actions=["iam:PassRole", "ec2:RunInstances"],
                        resources=["*"],
                    )
                ],
            )
        ],
    )
    return [clean, iam001_principal, ec2001_principal]


def _small_rules() -> list[EscalationRule]:
    return load_pathfinding_rules(RULES_DIR, cloud="aws")


# ---------------------------------------------------------------------------
# OIDC bridge role fixture
# ---------------------------------------------------------------------------

def _oidc_bridge_role() -> IAMPrincipal:
    """A role with an OIDC trust policy from GitHub Actions."""
    trust = PolicyDocument(
        id="trust-oidc-bridge",
        name="TrustOIDCBridge",
        statements=[
            PolicyStatement(
                effect="Allow",
                actions=["sts:AssumeRoleWithWebIdentity"],
                resources=["*"],
                principals={
                    "Federated": [
                        ("arn:aws:iam::123456789012:oidc-provider/"
                         "token.actions.githubusercontent.com")
                    ]
                },
                conditions={
                    "StringEquals": {
                        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                        "token.actions.githubusercontent.com:sub": (
                            "repo:acme/service:environment:production"
                        ),
                    }
                },
            )
        ],
    )
    escalation_policy = PolicyDocument(
        id="pol-oidc-escalation",
        name="OIDCEscalation",
        statements=[
            PolicyStatement(
                effect="Allow",
                actions=["iam:CreatePolicyVersion"],
                resources=["arn:aws:iam::123456789012:policy/*"],
            )
        ],
    )
    return IAMPrincipal(
        id="role-oidc-bridge",
        name="oidc-bridge-role",
        kind="role",
        arn="arn:aws:iam::123456789012:role/oidc-bridge",
        attached_policies=[escalation_policy],
        assume_role_policy=trust,
    )


def _oidc_workflow() -> WorkflowSpec:
    return WorkflowSpec(
        id="wf-oidc-test",
        name="OIDC Test Workflow",
        source_path="test.md",
        id_token_write=True,
        permissions={"id-token": "write", "contents": "read"},
    )


# ===========================================================================
# Node count parity tests
# ===========================================================================


class TestNodeCountParity:
    """query_node_counts must match OracleGraph.node_counts."""

    def test_small_fixture_node_counts_match(self) -> None:
        principals = _small_principals()
        rules = _small_rules()

        oracle = OracleGraph()
        oracle.build(principals, rules)
        expected_counts = oracle.node_counts()

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, principals, rules)
            actual_counts = query_node_counts(actor)

        # Principal and Rule counts must match exactly
        assert actual_counts.get("Principal", 0) == expected_counts.get("Principal", 0), (
            f"Principal count mismatch: DB={actual_counts.get('Principal')} "
            f"Oracle={expected_counts.get('Principal')}"
        )
        assert actual_counts.get("Rule", 0) == expected_counts.get("Rule", 0), (
            f"Rule count mismatch: DB={actual_counts.get('Rule')} "
            f"Oracle={expected_counts.get('Rule')}"
        )

    def test_with_workflows_node_counts_match(self) -> None:
        principals = _small_principals() + [_oidc_bridge_role()]
        rules = _small_rules()
        workflows = [_oidc_workflow()]

        oracle = OracleGraph()
        oracle.build(principals, rules, workflows)
        expected_counts = oracle.node_counts()

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, principals, rules, workflows)
            actual_counts = query_node_counts(actor)

        assert actual_counts.get("Workflow", 0) == expected_counts.get("Workflow", 0), (
            f"Workflow count mismatch: DB={actual_counts.get('Workflow')} "
            f"Oracle={expected_counts.get('Workflow')}"
        )
        assert actual_counts.get("Principal", 0) == expected_counts.get("Principal", 0)


# ===========================================================================
# Escalation pair parity tests
# ===========================================================================


class TestEscalationPairParity:
    """Active (source, rule_id) escalation pairs must match between DB and oracle."""

    def test_small_fixture_escalation_pairs_match(self) -> None:
        principals = _small_principals()
        rules = _small_rules()

        oracle = OracleGraph()
        oracle.build(principals, rules, now_iso=_NOW)
        oracle_pairs = oracle.active_escalation_pairs()

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, principals, rules)
            paths = query_escalation_paths(actor)

        db_pairs = {(p.source, p.rule_ids[0]) for p in paths if p.rule_ids}

        # Every oracle escalation pair must be in DB
        for pair in oracle_pairs:
            assert pair in db_pairs, (
                f"Oracle escalation pair {pair} missing from DB results"
            )

        # DB must not have pairs the oracle doesn't have
        for pair in db_pairs:
            assert pair in oracle_pairs, (
                f"DB escalation pair {pair} not expected by oracle"
            )

    def test_clean_principal_has_no_escalation_in_db(self) -> None:
        """Clean s3:GetObject-only principal must not appear in DB escalations."""
        principals = _small_principals()
        rules = _small_rules()

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, principals, rules)
            paths = query_escalation_paths(actor)

        clean_sources = [p.source for p in paths if p.source == "p-clean"]
        assert clean_sources == [], (
            f"Clean principal must not have escalation paths; got {clean_sources}"
        )


# ===========================================================================
# Shortest path parity tests
# ===========================================================================


class TestShortestPathParity:
    """query_shortest_path_length must match nx.shortest_path_length."""

    def test_direct_escalation_path_length_one(self) -> None:
        """p-iam001 → iam-001: direct CAN_ESCALATE edge, length 1."""
        principals = _small_principals()
        rules = _small_rules()

        oracle = OracleGraph()
        oracle.build(principals, rules, now_iso=_NOW)
        oracle_len = oracle.shortest_path_length("p-iam001", "iam-001")

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, principals, rules)
            db_len = query_shortest_path_length(actor, "p-iam001", "iam-001")

        # Oracle must find this path
        assert oracle_len is not None, "Oracle: p-iam001 → iam-001 path must exist"
        assert db_len is not None, "DB: p-iam001 → iam-001 path must exist"
        assert oracle_len == db_len, (
            f"Shortest path mismatch: oracle={oracle_len}, DB={db_len}"
        )

    def test_no_path_between_clean_and_rule(self) -> None:
        """Clean principal has no path to any escalation rule."""
        principals = _small_principals()
        rules = _small_rules()
        # pick any rule that p-clean can't reach
        next(r for r in rules if r.id == "iam-001")

        oracle = OracleGraph()
        oracle.build(principals, rules, now_iso=_NOW)
        oracle_len = oracle.shortest_path_length("p-clean", "iam-001")

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, principals, rules)
            db_len = query_shortest_path_length(actor, "p-clean", "iam-001")

        assert oracle_len is None, "Oracle: clean principal must have no path to iam-001"
        assert db_len is None, "DB: clean principal must have no path to iam-001"

    def test_oidc_to_rule_cross_plane_path(self) -> None:
        """
        Workflow -[OIDC_TRUSTS]-> Role -[CAN_ESCALATE]-> Rule:
        wf-oidc-test → role-oidc-bridge → iam-001.
        """
        principals = _small_principals() + [_oidc_bridge_role()]
        rules = _small_rules()
        workflows = [_oidc_workflow()]

        oracle = OracleGraph()
        oracle.build(principals, rules, workflows, now_iso=_NOW)
        # Cross-plane path: workflow → role (hop 1) → rule (hop 2)
        oracle_len = oracle.shortest_path_length("wf-oidc-test", "iam-001")

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, principals, rules, workflows)
            db_len = query_shortest_path_length(actor, "wf-oidc-test", "iam-001")

        assert oracle_len is not None, "Oracle: cross-plane OIDC path must exist"
        assert db_len is not None, "DB: cross-plane OIDC path must exist"
        assert oracle_len == db_len, (
            f"Cross-plane path length mismatch: oracle={oracle_len}, DB={db_len}"
        )
        # Path must be at least 2 hops (workflow → role → rule)
        assert oracle_len >= 2, (
            f"Cross-plane OIDC path must be >= 2 hops; got {oracle_len}"
        )

    def test_aws_assume_role_trust_does_not_create_oidc_edge(self) -> None:
        """An AWS Principal trust for AssumeRole is not GitHub OIDC trust."""
        role = IAMPrincipal(
            id="aws-trust-role",
            name="aws-trust-role",
            kind="role",
            arn="arn:aws:iam::123456789012:role/aws-trust-role",
            assume_role_policy=PolicyDocument(
                id="aws-trust",
                statements=[
                    PolicyStatement(
                        actions=["sts:AssumeRole"],
                        resources=["*"],
                        principals={"AWS": ["*"]},
                    )
                ],
            ),
        )
        workflow = _oidc_workflow()
        oracle = OracleGraph()
        oracle.build([role], [], [workflow])
        assert oracle.attack_edge_count().get("OIDC_TRUSTS", 0) == 0

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, [role], [], [workflow])
            rows = actor.execute("MATCH ()-[r:OIDC_TRUSTS]->() RETURN count(r) AS cnt")
        assert (rows[0]["cnt"] if rows else 0) == 0


# ===========================================================================
# Cypher 25-selector trap test (DENYblocked edge predicate placement)
# ===========================================================================


class TestCypherDenyBlockedEdge:
    """
    True 3-hop diamond: two paths from StartRole to AdminTarget.

      Path A (2 hops, DENY-blocked):
        StartRole --ASSUMES--> BlockedMid --CAN_ESCALATE--> AdminTarget
        BlockedMid has an explicit Deny sts:AssumeRole on AdminTarget's ARN,
        so it can reach AdminTarget's escalation rule only via its own permissions
        but NOT via AssumeRole chain through the blocked hop.

      Path B (3 hops, clean):
        StartRole --ASSUMES--> CleanMid1 --ASSUMES--> CleanMid2 --CAN_ESCALATE--> AdminTarget

    Assertions:
      - query_shortest_path_length(StartRole, AdminTarget_rule) == 3  (clean path wins)
      - oracle shortest path == 3  (both engines agree)
    """

    def _build_diamond_principals(self) -> tuple[list[IAMPrincipal], list[EscalationRule]]:
        """
        StartRole   – can assume BlockedMid and CleanMid1; has no iam-001 itself.
        BlockedMid  – has iam:CreatePolicyVersion on customer ARN (iam-001)
                      BUT also has Deny sts:AssumeRole on CleanMid2 (irrelevant here;
                      BlockedMid itself is blocked from being assumed through the denied hop).
                      We model the "deny-blocked" property by giving StartRole a Deny on
                      sts:AssumeRole to BlockedMid so the 2-hop path is not usable.
        CleanMid1   – can assume CleanMid2; no escalation permissions.
        CleanMid2   – has iam:CreatePolicyVersion on customer ARN (iam-001) → iam-001 fires.
        """
        rules = _small_rules()
        # iam-001 rule id used as the AdminTarget node
        iam_rule_id = "iam-001"

        def _trust_policy(policy_id: str, caller_arn: str) -> PolicyDocument:
            """Model a valid two-sided trust transition for this fixture."""
            return PolicyDocument(
                id=policy_id,
                statements=[
                    PolicyStatement(
                        actions=["sts:AssumeRole"],
                        resources=["*"],
                        principals={"AWS": [caller_arn]},
                    )
                ],
            )

        # StartRole: can assume CleanMid1, but Deny on assuming BlockedMid
        start_role = IAMPrincipal(
            id="role-start",
            name="start-role",
            kind="role",
            arn="arn:aws:iam::123456789012:role/start-role",
            attached_policies=[
                PolicyDocument(
                    id="pol-start-allow",
                    name="StartAllow",
                    statements=[
                        PolicyStatement(
                            effect="Allow",
                            actions=["sts:AssumeRole"],
                            resources=[
                                "arn:aws:iam::123456789012:role/blocked-mid",
                                "arn:aws:iam::123456789012:role/clean-mid1",
                            ],
                        )
                    ],
                ),
                PolicyDocument(
                    id="pol-start-deny",
                    name="StartDenyBlockedMid",
                    statements=[
                        PolicyStatement(
                            effect="Deny",
                            actions=["sts:AssumeRole"],
                            resources=["arn:aws:iam::123456789012:role/blocked-mid"],
                        )
                    ],
                ),
            ],
        )

        # BlockedMid: has iam-001 permissions, but StartRole is denied from assuming it
        blocked_mid = IAMPrincipal(
            id="role-blocked-mid",
            name="blocked-mid",
            kind="role",
            arn="arn:aws:iam::123456789012:role/blocked-mid",
            attached_policies=[
                PolicyDocument(
                    id="pol-blocked-iam001",
                    name="BlockedIAM001",
                    statements=[
                        PolicyStatement(
                            effect="Allow",
                            actions=["iam:CreatePolicyVersion"],
                            resources=["arn:aws:iam::123456789012:policy/*"],
                        )
                    ],
                )
            ],
            assume_role_policy=_trust_policy(
                "trust-blocked-mid", "arn:aws:iam::123456789012:role/start-role"
            ),
        )

        # CleanMid1: can assume CleanMid2; no escalation permissions itself
        clean_mid1 = IAMPrincipal(
            id="role-clean-mid1",
            name="clean-mid1",
            kind="role",
            arn="arn:aws:iam::123456789012:role/clean-mid1",
            attached_policies=[
                PolicyDocument(
                    id="pol-clean1-assume",
                    name="CleanMid1Assume",
                    statements=[
                        PolicyStatement(
                            effect="Allow",
                            actions=["sts:AssumeRole"],
                            resources=["arn:aws:iam::123456789012:role/clean-mid2"],
                        )
                    ],
                )
            ],
            assume_role_policy=_trust_policy(
                "trust-clean-mid1", "arn:aws:iam::123456789012:role/start-role"
            ),
        )

        # CleanMid2: has iam-001 permissions → triggers iam-001 (the AdminTarget rule)
        clean_mid2 = IAMPrincipal(
            id="role-clean-mid2",
            name="clean-mid2",
            kind="role",
            arn="arn:aws:iam::123456789012:role/clean-mid2",
            attached_policies=[
                PolicyDocument(
                    id="pol-clean2-iam001",
                    name="CleanMid2IAM001",
                    statements=[
                        PolicyStatement(
                            effect="Allow",
                            actions=["iam:CreatePolicyVersion"],
                            resources=["arn:aws:iam::123456789012:policy/*"],
                        )
                    ],
                )
            ],
            assume_role_policy=_trust_policy(
                "trust-clean-mid2", "arn:aws:iam::123456789012:role/clean-mid1"
            ),
        )

        return [start_role, blocked_mid, clean_mid1, clean_mid2], rules, iam_rule_id

    def test_deny_blocked_hop_forces_3hop_clean_path(self) -> None:
        """
        StartRole is Deny-blocked from assuming BlockedMid.
        The 2-hop path StartRole → BlockedMid → iam-001 is therefore unreachable.
        The 3-hop clean path StartRole → CleanMid1 → CleanMid2 → iam-001 is reachable.
        Both DB and oracle must agree: shortest path == 3.
        """
        principals, rules, iam_rule_id = self._build_diamond_principals()

        # Oracle: build the graph and check path length
        oracle = OracleGraph()
        oracle.build(principals, rules, now_iso=_NOW)

        # StartRole itself has no CAN_ESCALATE edge (no escalation permissions)
        # BlockedMid has CAN_ESCALATE to iam-001, but StartRole cannot reach it
        # (Deny on AssumeRole to BlockedMid)
        # CleanMid2 has CAN_ESCALATE to iam-001, reachable via CleanMid1 from StartRole

        # Oracle shortest path: role-start → iam-001 via clean path
        oracle_len = oracle.shortest_path_length("role-start", iam_rule_id)

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, principals, rules)
            db_len = query_shortest_path_length(actor, "role-start", iam_rule_id)

        # Both must find the path
        assert oracle_len is not None, (
            "Oracle: 3-hop clean path role-start → iam-001 must exist"
        )
        assert db_len is not None, (
            "DB: 3-hop clean path role-start → iam-001 must exist"
        )

        # Both must agree
        assert oracle_len == db_len, (
            f"Path length mismatch: oracle={oracle_len}, DB={db_len}"
        )

        # The clean path is 3 hops: start → clean_mid1 → clean_mid2 → iam-001
        assert oracle_len == 3, (
            f"Oracle: 3-hop path expected; got {oracle_len}"
        )
        assert db_len == 3, (
            f"DB: 3-hop path expected; got {db_len}"
        )

    def test_deny_blocked_direct_path_absent(self) -> None:
        """
        StartRole must have NO direct CAN_ESCALATE edge to iam-001
        (it has no iam:CreatePolicyVersion permission of its own).
        """
        principals, rules, iam_rule_id = self._build_diamond_principals()

        oracle = OracleGraph()
        oracle.build(principals, rules, now_iso=_NOW)
        # Direct edge means path length == 1
        escalation_pairs = oracle.active_escalation_pairs()
        assert ("role-start", iam_rule_id) not in escalation_pairs, (
            "Oracle: start-role must NOT have a direct CAN_ESCALATE edge to iam-001"
        )

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, principals, rules)
            direct_len = query_shortest_path_length(actor, "role-start", iam_rule_id)

        # direct_len of 1 would mean a direct CAN_ESCALATE edge exists — must not happen
        assert direct_len != 1, (
            f"DB: start-role must not have a direct (length-1) path to iam-001; "
            f"got {direct_len}"
        )

    def test_blocked_mid_has_direct_iam001_edge(self) -> None:
        """BlockedMid itself has iam-001 permissions → direct CAN_ESCALATE length 1."""
        principals, rules, iam_rule_id = self._build_diamond_principals()

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, principals, rules)
            blocked_len = query_shortest_path_length(actor, "role-blocked-mid", iam_rule_id)

        assert blocked_len == 1, (
            f"BlockedMid has iam:CreatePolicyVersion → direct iam-001 path must be 1; "
            f"got {blocked_len}"
        )


# ===========================================================================
# Batching scale test
# ===========================================================================


class TestBatchingScale:
    """Load >= 1,500 attack edges in one call, verify no budget errors and oracle parity."""

    def _build_attack_edge_fixture(self) -> tuple[list[IAMPrincipal], list[EscalationRule]]:
        """
        Build a fixture that produces >= 1,500 actual attack edges (CAN_ESCALATE +
        ASSUMES), not just HAS_POLICY edges.

        Strategy: 500 principals each with iam:CreatePolicyVersion on a customer ARN
        → 500 CAN_ESCALATE edges to iam-001 (1 rule).
        Additionally, every principal can assume 3 target roles → 500 × 3 = 1,500
        ASSUMES edges, for a total of >= 2,000 attack edges.

        The 3 target roles have valid assume_role_policy documents that trust the
        whole account (aws:PrincipalArn matches arn:aws:iam::123456789012:*) so the
        ASSUMES edges represent genuine two-sided AWS AssumeRole trust transitions.
        """
        # Trust policy that permits any principal in account 123456789012.
        # Uses StringLike on aws:PrincipalArn to match all users/roles in the account.
        def _make_trust_policy(role_id: str) -> PolicyDocument:
            return PolicyDocument(
                id=f"trust-{role_id}",
                name=f"Trust-{role_id}",
                statements=[
                    PolicyStatement(
                        effect="Allow",
                        actions=["sts:AssumeRole"],
                        resources=["*"],
                        principals={"AWS": ["arn:aws:iam::123456789012:root"]},
                        conditions={
                            "StringLike": {
                                "aws:PrincipalArn": "arn:aws:iam::123456789012:*"
                            }
                        },
                    )
                ],
            )

        # 3 target roles that everyone in account 123456789012 can assume
        target_roles = []
        for t in range(3):
            role_id = f"target-role-{t}"
            target_roles.append(
                IAMPrincipal(
                    id=f"role-target-{t}",
                    name=role_id,
                    kind="role",
                    arn=f"arn:aws:iam::123456789012:role/{role_id}",
                    attached_policies=[
                        PolicyDocument(
                            id=f"pol-target-{t}",
                            name=f"TargetPol{t}",
                            statements=[
                                PolicyStatement(
                                    effect="Allow",
                                    actions=["s3:GetObject"],
                                    resources=["*"],
                                )
                            ],
                        )
                    ],
                    assume_role_policy=_make_trust_policy(role_id),
                )
            )

        target_arns = [r.arn for r in target_roles]

        principals: list[IAMPrincipal] = list(target_roles)
        for i in range(500):
            principals.append(
                IAMPrincipal(
                    id=f"p-attack-{i}",
                    name=f"attack-user-{i}",
                    kind="user",
                    arn=f"arn:aws:iam::123456789012:user/attack-{i}",
                    attached_policies=[
                        PolicyDocument(
                            id=f"pol-attack-iam-{i}",
                            name=f"AttackIAM{i}",
                            statements=[
                                # Triggers CAN_ESCALATE to iam-001
                                PolicyStatement(
                                    effect="Allow",
                                    actions=["iam:CreatePolicyVersion"],
                                    resources=["arn:aws:iam::123456789012:policy/*"],
                                ),
                                # ASSUMES edges to 3 target roles
                                PolicyStatement(
                                    effect="Allow",
                                    actions=["sts:AssumeRole"],
                                    resources=target_arns,
                                ),
                            ],
                        )
                    ],
                )
            )

        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")
        return principals, rules

    def test_load_1500_edges_zero_errors(self) -> None:
        """
        Load >= 1,500 actual attack edges (CAN_ESCALATE + ASSUMES).
        load_environment must succeed without raising, and the graph must
        contain >= 1,500 edges total.
        """
        principals, rules = self._build_attack_edge_fixture()

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            stats = load_environment(actor, principals, rules, batch_size=500)

            rows = actor.execute("MATCH ()-[r]->() RETURN count(r) AS cnt")
            edge_count = rows[0]["cnt"] if rows else 0

        # 500 user principals loaded (plus 3 target roles)
        assert stats.get("principals", 0) == 503, (
            f"Expected 503 principals loaded (500 users + 3 target roles); "
            f"got {stats.get('principals')}"
        )
        assert edge_count >= 1500, (
            f"Expected >= 1500 edges after bulk load; got {edge_count}"
        )

    def test_1500_edge_oracle_parity(self) -> None:
        """
        Attack edge counts (CAN_ESCALATE, ASSUMES, OIDC_TRUSTS) in DB must match
        oracle per edge type after bulk load.
        """
        principals, rules = self._build_attack_edge_fixture()

        oracle = OracleGraph()
        oracle.build(principals, rules, now_iso=_NOW)
        oracle_attack = oracle.attack_edge_count()

        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, principals, rules, batch_size=500)
            # Query per-type attack edge counts from DB
            ce_rows = actor.execute(
                "MATCH ()-[r:CAN_ESCALATE]->() RETURN count(r) AS cnt"
            )
            assumes_rows = actor.execute(
                "MATCH ()-[r:ASSUMES]->() RETURN count(r) AS cnt"
            )
            oidc_rows = actor.execute(
                "MATCH ()-[r:OIDC_TRUSTS]->() RETURN count(r) AS cnt"
            )
            db_can_escalate = ce_rows[0]["cnt"] if ce_rows else 0
            db_assumes = assumes_rows[0]["cnt"] if assumes_rows else 0
            db_oidc = oidc_rows[0]["cnt"] if oidc_rows else 0

        assert db_can_escalate == oracle_attack.get("CAN_ESCALATE", 0), (
            f"CAN_ESCALATE count mismatch: DB={db_can_escalate}, "
            f"oracle={oracle_attack.get('CAN_ESCALATE', 0)}"
        )
        assert db_assumes == oracle_attack.get("ASSUMES", 0), (
            f"ASSUMES count mismatch: DB={db_assumes}, "
            f"oracle={oracle_attack.get('ASSUMES', 0)}"
        )
        assert db_oidc == oracle_attack.get("OIDC_TRUSTS", 0), (
            f"OIDC_TRUSTS count mismatch: DB={db_oidc}, "
            f"oracle={oracle_attack.get('OIDC_TRUSTS', 0)}"
        )

        # Total attack edges must be >= 1500
        total_attack_edges = db_can_escalate + db_assumes + db_oidc
        assert total_attack_edges >= 1500, (
            f"Expected >= 1500 total attack edges; got {total_attack_edges}"
        )

    def test_role_without_trust_policy_produces_no_assumes_edges(self) -> None:
        """
        A role with no assume_role_policy cannot be assumed by anyone.
        Even when a principal has sts:AssumeRole permission on its ARN,
        the oracle must produce 0 ASSUMES edges to that role, and the DB must agree.
        """
        # Caller has blanket sts:AssumeRole on '*'
        caller = IAMPrincipal(
            id="p-no-trust-caller",
            name="no-trust-caller",
            kind="user",
            arn="arn:aws:iam::123456789012:user/no-trust-caller",
            attached_policies=[
                PolicyDocument(
                    id="pol-no-trust-caller",
                    name="AssumeAll",
                    statements=[
                        PolicyStatement(
                            effect="Allow",
                            actions=["sts:AssumeRole"],
                            resources=["*"],
                        )
                    ],
                )
            ],
        )
        # Role with no trust policy at all
        untrusted_role = IAMPrincipal(
            id="role-no-trust",
            name="no-trust-role",
            kind="role",
            arn="arn:aws:iam::123456789012:role/no-trust-role",
            attached_policies=[
                PolicyDocument(
                    id="pol-no-trust-role",
                    name="S3ReadOnly",
                    statements=[
                        PolicyStatement(
                            effect="Allow",
                            actions=["s3:GetObject"],
                            resources=["*"],
                        )
                    ],
                )
            ],
            assume_role_policy=None,  # No trust policy
        )

        principals = [caller, untrusted_role]
        rules = _small_rules()[:1]

        # Oracle must produce 0 ASSUMES edges (no trust policy on the target)
        oracle = OracleGraph()
        oracle.build(principals, rules, now_iso=_NOW)
        oracle_assumes = oracle.attack_edge_count().get("ASSUMES", 0)
        assert oracle_assumes == 0, (
            f"Oracle: role without trust policy must yield 0 ASSUMES edges; "
            f"got {oracle_assumes}"
        )

        # DB must also produce 0 ASSUMES edges
        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, principals, rules)
            rows = actor.execute("MATCH ()-[r:ASSUMES]->() RETURN count(r) AS cnt")
            db_assumes_count = rows[0]["cnt"] if rows else 0

        assert db_assumes_count == 0, (
            f"DB: role without trust policy must yield 0 ASSUMES edges; "
            f"got {db_assumes_count}"
        )
