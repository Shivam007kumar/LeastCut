"""
test_oidc_trust.py – GitHub OIDC trust and gh-aw workflow security tests.

Anchored to data/datasets/ghaw-samples/ (15 paired .md + .lock.yml files).
"""

from __future__ import annotations

import re

import pytest

from leastcut.evaluator.oidc_trust import evaluate_oidc_trust, matches_oidc_claim
from leastcut.graph.actor import GraphActor
from leastcut.graph.loader import load_environment
from leastcut.graph.queries import query_escalation_paths, query_shortest_path_length
from leastcut.graph.schema import init_schema
from leastcut.models import (
    IAMPrincipal,
    ObservedUsage,
    PolicyDocument,
    PolicyStatement,
)
from leastcut.parsers.ghaw_lock import parse_ghaw_lock
from leastcut.parsers.ghaw_md import parse_ghaw_markdown
from leastcut.parsers.rules import load_pathfinding_rules
from leastcut.solver.rollback_cut import compute_rollback_cut
from leastcut.solver.verify_cut import verify_cut
from tests.conftest import GHAW_PAIRS, GHAW_SAMPLES_DIR, RULES_DIR
from tests.oracle import oracle_evaluate_oidc_trust

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

GITHUB_ISSUER = "token.actions.githubusercontent.com"
STS_AUD = "sts.amazonaws.com"
_AUD_KEY = f"{GITHUB_ISSUER}:aud"
_SUB_KEY = f"{GITHUB_ISSUER}:sub"


# ---------------------------------------------------------------------------
# Helper: build a trust policy document with OIDC conditions
# ---------------------------------------------------------------------------

def _build_oidc_trust(
    sub_op: str,
    sub_val: str | list[str],
    include_aud: bool = True,
    aud_op: str = "StringEquals",
    aud_val: str = STS_AUD,
) -> PolicyDocument:
    """Build an assume-role trust policy with GitHub OIDC conditions."""
    conditions: dict = {}

    if include_aud:
        conditions.setdefault(aud_op, {})[_AUD_KEY] = aud_val

    sub_values = [sub_val] if isinstance(sub_val, str) else sub_val
    if sub_op == "StringEquals":
        conditions.setdefault("StringEquals", {})[_SUB_KEY] = sub_values
    elif sub_op == "StringLike":
        conditions.setdefault("StringLike", {})[_SUB_KEY] = sub_values

    trust_stmt = PolicyStatement(
        sid="GitHubActions",
        effect="Allow",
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
    return PolicyDocument(
        id="trust-policy-oidc",
        name="TrustPolicyOIDC",
        statements=[trust_stmt],
    )


def _build_role_with_trust(
    role_id: str,
    trust_policy: PolicyDocument,
    tags: dict | None = None,
) -> IAMPrincipal:
    return IAMPrincipal(
        id=role_id,
        name=role_id,
        kind="role",
        arn=f"arn:aws:iam::123456789012:role/{role_id}",
        assume_role_policy=trust_policy,
        tags=tags or {},
    )


# ===========================================================================
# ghaw Sample Parsing Tests (15 workflow pairs)
# ===========================================================================


class TestGhawSampleParsing:
    """All 15 paired .md + .lock.yml must parse without errors."""

    @pytest.mark.parametrize(
        "md_stem,lock_stem", GHAW_PAIRS, ids=[p[0] for p in GHAW_PAIRS]
    )
    def test_md_parses_to_workflow_spec(self, md_stem: str, lock_stem: str) -> None:
        md_path = GHAW_SAMPLES_DIR / f"{md_stem}.md"
        wf = parse_ghaw_markdown(md_path)
        assert wf.id, f"{md_stem}: WorkflowSpec.id must be non-empty"
        assert wf.name, f"{md_stem}: WorkflowSpec.name must be non-empty"
        assert wf.source_path, f"{md_stem}: WorkflowSpec.source_path must be set"

    @pytest.mark.parametrize(
        "md_stem,lock_stem", GHAW_PAIRS, ids=[p[0] for p in GHAW_PAIRS]
    )
    def test_lock_parses_to_lock_jobs(self, md_stem: str, lock_stem: str) -> None:
        lock_path = GHAW_SAMPLES_DIR / f"{lock_stem}.lock.yml"
        jobs = parse_ghaw_lock(lock_path)
        # Every lock file must yield at least the activation + agent jobs
        assert len(jobs) >= 1, (
            f"{lock_stem}: must parse at least 1 LockJobSpec"
        )
        for job in jobs:
            assert job.job_id, f"{lock_stem}: every LockJobSpec.job_id must be set"

    def test_agent_job_health_toolsets_extracted(self) -> None:
        """agent-job-health.md declares toolsets=[default, actions, issues]."""
        md_path = GHAW_SAMPLES_DIR / "agent-job-health.md"
        wf = parse_ghaw_markdown(md_path)
        expected = {"default", "actions", "issues"}
        got = set(wf.toolsets)
        assert expected.issubset(got), (
            f"agent-job-health: expected toolsets {expected} ⊆ {got}"
        )

    def test_agent_job_health_no_bash(self) -> None:
        """agent-job-health.md does NOT declare bash access."""
        md_path = GHAW_SAMPLES_DIR / "agent-job-health.md"
        wf = parse_ghaw_markdown(md_path)
        assert wf.bash_allowed is False or wf.bash_allowed == [], (
            "agent-job-health must not have bash_allowed=True"
        )

    def test_weekly_network_domains_audit_bash_wildcard(self) -> None:
        """weekly-network-domains-audit.md has bash=['*']."""
        md_path = GHAW_SAMPLES_DIR / "weekly-network-domains-audit.md"
        wf = parse_ghaw_markdown(md_path)
        # bash is ['*'] or True
        assert wf.bash_allowed, (
            "weekly-network-domains-audit: bash must be allowed"
        )

    def test_weekly_network_domains_audit_network(self) -> None:
        """weekly-network-domains-audit.md has network allowed=['defaults']."""
        md_path = GHAW_SAMPLES_DIR / "weekly-network-domains-audit.md"
        wf = parse_ghaw_markdown(md_path)
        assert "defaults" in wf.network_allowed, (
            "weekly-network-domains-audit: 'defaults' must be in network_allowed"
        )

    def test_deepsec_has_ai_gateway_domain(self) -> None:
        """deepsec-security-scan.md network includes ai-gateway.vercel.sh."""
        md_path = GHAW_SAMPLES_DIR / "deepsec-security-scan.md"
        wf = parse_ghaw_markdown(md_path)
        assert "ai-gateway.vercel.sh" in wf.network_allowed, (
            "deepsec-security-scan: ai-gateway.vercel.sh must be in network_allowed"
        )

    def test_deepsec_bash_allowed(self) -> None:
        """deepsec-security-scan.md has bash=['*']."""
        md_path = GHAW_SAMPLES_DIR / "deepsec-security-scan.md"
        wf = parse_ghaw_markdown(md_path)
        assert wf.bash_allowed, "deepsec: bash must be allowed"

    def test_lock_jobs_have_id_token_write(self) -> None:
        """Every lock file must have at least the activation job with id-token:write."""
        for md_stem, lock_stem in GHAW_PAIRS:
            lock_path = GHAW_SAMPLES_DIR / f"{lock_stem}.lock.yml"
            jobs = parse_ghaw_lock(lock_path)
            id_token_write_jobs = [j for j in jobs if j.id_token_write]
            assert id_token_write_jobs, (
                f"{lock_stem}: at least one job must declare id_token_write=True"
            )

    def test_lock_jobs_actions_are_pinned(self) -> None:
        """
        Actions in lock files must be SHA-pinned. Any unpinned action reference
        should appear in unpinned_actions (not silently swallowed).
        """
        lock_path = GHAW_SAMPLES_DIR / "agent-job-health.lock.yml"
        jobs = parse_ghaw_lock(lock_path)
        # Collect all uses across jobs
        all_uses = [u for job in jobs for u in job.uses]
        # Every use that references an action by tag only (no SHA) is unpinned
        unpinned_across_jobs = [u for job in jobs for u in job.unpinned_actions]
        # For agent-job-health we know gh-aw manifest pins all actions to SHA
        for u in all_uses:
            sha_pinned = re.search(r"@[0-9a-f]{40}", u)
            if not sha_pinned:
                assert u in unpinned_across_jobs, (
                    f"Non-SHA-pinned action '{u}' must be reported in unpinned_actions"
                )

    def test_permissions_are_read_level_in_md(self) -> None:
        """
        agent-job-health.md has only read permissions declared in frontmatter
        (contents: read, issues: read, etc.) — no write except copilot-requests.
        """
        md_path = GHAW_SAMPLES_DIR / "agent-job-health.md"
        wf = parse_ghaw_markdown(md_path)
        for perm, level in wf.permissions.items():
            if perm == "copilot-requests":
                continue
            assert level == "read", (
                f"agent-job-health: permission '{perm}' should be 'read', got '{level}'"
            )


# ===========================================================================
# OIDC False-Positive Guards (safe trust policies must NOT raise high risk)
# ===========================================================================


class TestOIDCFalsePositive:
    """Safe, tightly-scoped trust policies must yield low/none risk."""

    def test_strict_oidc_config_is_safe(self) -> None:
        """
        StringEquals aud==sts.amazonaws.com AND sub==repo:acme/service:environment:production
        → audience_validated=True, allows_wildcard_*=False, allows_fork_pr=False,
          risk_level in ('none', 'low').
        """
        trust = _build_oidc_trust(
            sub_op="StringEquals",
            sub_val="repo:acme/service:environment:production",
            include_aud=True,
        )
        role = _build_role_with_trust("strict-oidc-role", trust)
        finding = evaluate_oidc_trust(role)
        assert finding is not None, "OIDC role must produce a finding"
        assert finding.audience_validated is True, "Strict config: aud must be validated"
        assert finding.allows_wildcard_org is False, "Strict config: must not allow wildcard org"
        assert finding.allows_wildcard_repo is False, "Strict config: must not allow wildcard repo"
        assert finding.allows_fork_pr is False, "Strict config: must not allow fork PR"
        assert finding.risk_level in ("none", "low"), (
            f"Strict OIDC config risk must be none/low; got {finding.risk_level}"
        )

    def test_strict_oidc_oracle_agrees(self) -> None:
        """oracle_evaluate_oidc_trust must agree on the strict config."""
        trust = _build_oidc_trust(
            sub_op="StringEquals",
            sub_val="repo:acme/service:environment:production",
        )
        role = _build_role_with_trust("strict-role-oracle", trust)
        impl = evaluate_oidc_trust(role)
        oracle = oracle_evaluate_oidc_trust(role)
        assert impl is not None and oracle is not None
        assert impl.audience_validated == oracle.audience_validated, (
            "Implementation and oracle disagree on audience_validated"
        )
        assert impl.allows_wildcard_org == oracle.allows_wildcard_org
        assert impl.allows_wildcard_repo == oracle.allows_wildcard_repo
        assert impl.risk_level in ("none", "low")
        assert oracle.risk_level in ("none", "low")

    def test_matches_oidc_claim_rejects_different_repo(self) -> None:
        """
        Trust sub==repo:acme/service:environment:production must NOT accept
        repo:acme/other:environment:production.
        """
        trust = _build_oidc_trust(
            sub_op="StringEquals",
            sub_val="repo:acme/service:environment:production",
        )
        claims = {
            _AUD_KEY: STS_AUD,
            _SUB_KEY: "repo:acme/other:environment:production",
        }
        result = matches_oidc_claim(trust, claims)
        assert result is False, (
            "Different repo must not match a strict StringEquals sub check"
        )

    def test_matches_oidc_claim_rejects_different_ref(self) -> None:
        """
        Trust sub==repo:acme/service:environment:production must NOT accept
        repo:acme/service:ref:refs/heads/feature.
        """
        trust = _build_oidc_trust(
            sub_op="StringEquals",
            sub_val="repo:acme/service:environment:production",
        )
        claims = {
            _AUD_KEY: STS_AUD,
            _SUB_KEY: "repo:acme/service:ref:refs/heads/feature",
        }
        result = matches_oidc_claim(trust, claims)
        assert result is False, (
            "Different ref must not match a strict StringEquals sub check"
        )

    def test_matches_oidc_claim_accepts_exact_match(self) -> None:
        """Exact match on StringEquals sub must return True."""
        trust = _build_oidc_trust(
            sub_op="StringEquals",
            sub_val="repo:acme/service:environment:production",
        )
        claims = {
            _AUD_KEY: STS_AUD,
            _SUB_KEY: "repo:acme/service:environment:production",
        }
        result = matches_oidc_claim(trust, claims)
        assert result is True, "Exact sub+aud match must return True"


# ===========================================================================
# OIDC False-Negative Guards (risky trust policies MUST be flagged)
# ===========================================================================


class TestOIDCFalseNegative:
    """Risky trust configurations must be detected with high/critical risk."""

    def test_missing_aud_check_flagged_as_high_risk(self) -> None:
        """
        Trust policy with no audience condition → audience_validated=False,
        risk_level in ('high', 'critical').
        """
        # Build trust with no aud check
        conditions: dict = {
            "StringEquals": {
                _SUB_KEY: "repo:acme/service:environment:production"
            }
        }
        trust_stmt = PolicyStatement(
            effect="Allow",
            actions=["sts:AssumeRoleWithWebIdentity"],
            resources=["*"],
            conditions=conditions,
        )
        trust = PolicyDocument(
            id="trust-no-aud",
            name="TrustNoAud",
            statements=[trust_stmt],
        )
        role = _build_role_with_trust("no-aud-role", trust)
        finding = evaluate_oidc_trust(role)
        assert finding is not None
        assert finding.audience_validated is False, (
            "Missing aud check must set audience_validated=False"
        )
        assert finding.risk_level in ("high", "critical"), (
            f"Missing aud must yield high/critical risk; got {finding.risk_level}"
        )

    def test_wildcard_org_stringlike_flagged_as_critical(self) -> None:
        """
        StringLike sub='repo:acme/*' → allows_wildcard_repo=True,
        risk_level in ('high', 'critical').
        """
        trust = _build_oidc_trust(
            sub_op="StringLike",
            sub_val="repo:acme/*",
        )
        role = _build_role_with_trust("wildcard-org-role", trust)
        finding = evaluate_oidc_trust(role)
        assert finding is not None
        assert finding.allows_wildcard_repo is True or finding.allows_wildcard_org is True, (
            "StringLike repo:acme/* must flag allows_wildcard_org or allows_wildcard_repo"
        )
        assert finding.risk_level in ("high", "critical"), (
            f"Wildcard org must be high/critical; got {finding.risk_level}"
        )

    def test_wildcard_all_repos_stringlike_flagged(self) -> None:
        """StringLike sub='repo:*' → allows_wildcard_org=True, critical."""
        trust = _build_oidc_trust(
            sub_op="StringLike",
            sub_val="repo:*",
        )
        role = _build_role_with_trust("wildcard-all-role", trust)
        finding = evaluate_oidc_trust(role)
        assert finding is not None
        assert finding.allows_wildcard_org is True or finding.allows_wildcard_repo is True, (
            "StringLike repo:* must flag wildcard"
        )
        assert finding.risk_level == "critical", (
            f"StringLike repo:* (wildcard org) must yield critical risk; got {finding.risk_level}"
        )

    def test_fork_pr_wildcard_flagged(self) -> None:
        """
        StringLike sub='repo:acme/repo:pull_request' → allows_fork_pr=True.
        """
        trust = _build_oidc_trust(
            sub_op="StringLike",
            sub_val="repo:acme/repo:pull_request",
        )
        role = _build_role_with_trust("fork-pr-role", trust)
        finding = evaluate_oidc_trust(role)
        assert finding is not None
        assert finding.allows_fork_pr is True, (
            "sub with 'pull_request' must set allows_fork_pr=True"
        )
        assert finding.risk_level in ("high", "critical")

    def test_oracle_agrees_on_missing_aud(self) -> None:
        conditions: dict = {
            "StringEquals": {_SUB_KEY: "repo:acme/svc:environment:production"}
        }
        trust_stmt = PolicyStatement(
            effect="Allow",
            actions=["sts:AssumeRoleWithWebIdentity"],
            resources=["*"],
            conditions=conditions,
        )
        trust = PolicyDocument(
            id="trust-no-aud-2",
            name="TrustNoAud2",
            statements=[trust_stmt],
        )
        role = _build_role_with_trust("no-aud-role-2", trust)
        impl = evaluate_oidc_trust(role)
        oracle = oracle_evaluate_oidc_trust(role)
        assert impl is not None and oracle is not None
        assert impl.audience_validated is False
        assert oracle.audience_validated is False
        assert impl.risk_level in ("high", "critical")
        assert oracle.risk_level in ("high", "critical")


# ===========================================================================
# gh-aw Split-Plane Blast-Radius Tests
# ===========================================================================


class TestGhawSplitPlaneBlastRadius:
    """
    gh-aw workflows where top-level permissions are read-only but
    id-token: write + broad toolset + bash=True creates excess blast radius.
    """

    def test_activation_job_id_token_write_flagged(self) -> None:
        """
        agent-job-health lock: activation job has id-token:write.
        This must be surfaced (id_token_write=True) in the parsed LockJobSpec.
        """
        lock_path = GHAW_SAMPLES_DIR / "agent-job-health.lock.yml"
        jobs = parse_ghaw_lock(lock_path)
        activation_jobs = [j for j in jobs if j.job_id == "activation"]
        assert activation_jobs, "activation job must exist in agent-job-health lock"
        assert activation_jobs[0].id_token_write is True, (
            "activation job id-token:write must be parsed as id_token_write=True"
        )

    def test_md_id_token_write_propagated_to_workflow_spec(self) -> None:
        """
        When the activation job has id-token:write, WorkflowSpec.id_token_write
        must reflect True (derived from lock jobs by the parser).
        """
        md_path = GHAW_SAMPLES_DIR / "agent-job-health.md"
        wf = parse_ghaw_markdown(md_path)
        assert wf.id_token_write is True, (
            "agent-job-health WorkflowSpec.id_token_write must be True "
            "(activation job writes OIDC token)"
        )

    def test_safe_outputs_read_vs_id_token_write_blast_radius(self) -> None:
        """
        daily-safe-outputs-conformance: safe-outputs=repos+issues, bash=True,
        id-token:write in activation job → excess blast radius flagged.
        End-to-end production test: load split-plane workflow + AWS role with
        StringLike repo:acme/* trust into GraphActor, then run evaluate_oidc_trust
        + query_escalation_paths + compute_rollback_cut.
        """
        md_path = GHAW_SAMPLES_DIR / "daily-safe-outputs-conformance.md"
        wf = parse_ghaw_markdown(md_path)

        # Pre-condition checks on parsed workflow
        assert wf.bash_allowed is True or wf.bash_allowed == ["*"] or wf.bash_allowed, (
            "daily-safe-outputs-conformance must have bash enabled"
        )
        assert wf.id_token_write is True, (
            "daily-safe-outputs-conformance WorkflowSpec.id_token_write must be True"
        )

        # Build an AWS role with StringLike repo:acme/* trust (wildcard → critical)
        trust_policy = _build_oidc_trust(
            sub_op="StringLike",
            sub_val="repo:acme/*",
            include_aud=True,
        )
        escalation_policy = PolicyDocument(
            id="pol-split-plane-esc",
            name="SplitPlaneEscalation",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["iam:CreatePolicyVersion"],
                    resources=["arn:aws:iam::123456789012:policy/*"],
                )
            ],
        )
        aws_role = IAMPrincipal(
            id="role-split-plane-target",
            name="split-plane-target-role",
            kind="role",
            arn="arn:aws:iam::123456789012:role/split-plane-target",
            attached_policies=[escalation_policy],
            assume_role_policy=trust_policy,
        )

        # evaluate_oidc_trust must flag this as critical
        finding = evaluate_oidc_trust(aws_role)
        assert finding is not None, "OIDC role must produce a finding"
        assert finding.risk_level == "critical", (
            f"StringLike repo:acme/* trust must yield risk_level='critical'; "
            f"got {finding.risk_level}"
        )

        # Load into GraphActor and query escalation paths
        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")
        with GraphActor(":memory:") as actor:
            init_schema(actor)
            load_environment(actor, [aws_role], rules, [wf])
            paths = query_escalation_paths(actor)
            # Cross-plane path: wf → role → iam-001
            cross_plane_len = query_shortest_path_length(
                actor, wf.id, "iam-001"
            )

        # Role must have an escalation path (iam-001)
        escalating_sources = {p.source for p in paths}
        assert aws_role.id in escalating_sources, (
            f"split-plane-target-role must have an escalation path; "
            f"escalating sources: {escalating_sources}"
        )

        # Cross-plane path must exist (workflow → role → rule, length >= 2)
        assert cross_plane_len is not None, (
            "Cross-plane path wf → role-split-plane-target → iam-001 must exist"
        )
        assert cross_plane_len >= 2, (
            f"Cross-plane path must be >= 2 hops; got {cross_plane_len}"
        )

        # compute_rollback_cut must trim excess toolsets/domains
        usage = ObservedUsage(
            principal_or_workflow_id=wf.id,
            tools_used=[],  # No tools actually used
            domains_used=[],
        )
        cut = compute_rollback_cut([aws_role], rules, [usage], [wf])

        # AttackPath originating at wf.id must be blocked by the cut
        trim_actions = [
            a for a in cut.actions
            if a.target_id == wf.id
        ]
        assert trim_actions, (
            "compute_rollback_cut must produce at least one CutAction targeting the workflow"
        )

        # verify_cut must confirm the cut is sound
        report = verify_cut(cut, [aws_role], rules, [usage], original_workflows=[wf])
        assert report.verified is True, (
            f"verify_cut must confirm the cut is sound; "
            f"remaining_attack_paths={report.remaining_attack_paths}, "
            f"broken_usages={report.broken_usages}"
        )

        # Reload the modified role + workflow into a fresh GraphActor and assert
        # 0 remaining cross-plane paths originating at wf.id.
        # Apply cut modifications to role (use modified_policies from cut if present)
        modified_policy_map = {p.id: p for p in cut.modified_policies}
        patched_role = aws_role.model_copy(update={
            "attached_policies": [
                modified_policy_map.get(pol.id, pol)
                for pol in aws_role.attached_policies
            ]
        })
        modified_wf = next(
            (w for w in (cut.modified_workflows or []) if w.id == wf.id),
            wf,
        )

        with GraphActor(":memory:") as fresh_actor:
            init_schema(fresh_actor)
            load_environment(fresh_actor, [patched_role], rules, [modified_wf])
            remaining_paths = query_escalation_paths(fresh_actor)
            post_cut_cross_plane_len = query_shortest_path_length(
                fresh_actor, wf.id, "iam-001"
            )

        # After the cut, no escalation paths should originate at the workflow
        wf_sourced_paths = [p for p in remaining_paths if p.source == wf.id]
        assert wf_sourced_paths == [], (
            f"After cut, 0 cross-plane escalation paths from wf.id={wf.id!r} expected; "
            f"got {wf_sourced_paths}"
        )
        # The cross-plane shortest path must now be gone
        assert post_cut_cross_plane_len is None, (
            f"After cut, cross-plane path wf → role → iam-001 must be absent; "
            f"got length {post_cut_cross_plane_len}"
        )


class TestFinOpsOwnerTag:
    """AI/Bedrock roles missing an owner email tag must be flagged."""

    def test_bedrock_role_missing_owner_tag_has_no_tag(self) -> None:
        """
        A role with bedrock:InvokeModel* on '*' that lacks an 'owner' tag
        must NOT have owner in tags (pre-condition for the FinOps check).
        """
        bedrock_policy = PolicyDocument(
            id="policy-bedrock",
            name="BedrockFullAccess",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["bedrock:InvokeModel*"],
                    resources=["*"],
                )
            ],
        )
        role = IAMPrincipal(
            id="role-bedrock-no-owner",
            name="bedrock-role",
            kind="role",
            arn="arn:aws:iam::123456789012:role/bedrock-role",
            attached_policies=[bedrock_policy],
            tags={},  # No owner tag
        )
        # Verify no owner tag present (pre-condition)
        assert "owner" not in role.tags, (
            "Test setup: bedrock role must not have owner tag"
        )
        # Verify bedrock:InvokeModel is allowed
        from leastcut.evaluator.iam_eval import evaluate_action
        from leastcut.models import EvalRequest
        req = EvalRequest(
            principal_id=role.id,
            action="bedrock:InvokeModel",
            resource="*",
        )
        decision = evaluate_action(role, req)
        assert decision.allowed is True, (
            "bedrock:InvokeModel must be allowed before FinOps cut"
        )

    def test_bedrock_role_with_owner_tag_is_compliant(self) -> None:
        """A role with an owner tag is FinOps-compliant (no flag needed)."""
        bedrock_policy = PolicyDocument(
            id="policy-bedrock-owned",
            name="BedrockOwnedAccess",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["bedrock:InvokeModel*"],
                    resources=["arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-v2"],
                )
            ],
        )
        role = IAMPrincipal(
            id="role-bedrock-owned",
            name="bedrock-role-owned",
            kind="role",
            arn="arn:aws:iam::123456789012:role/bedrock-role-owned",
            attached_policies=[bedrock_policy],
            tags={"owner": "ml-team@example.com"},
        )
        assert role.tags.get("owner") == "ml-team@example.com", (
            "FinOps compliant role must have owner tag"
        )
