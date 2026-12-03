"""
test_verify_cut.py – Min-cut soundness, usage survival, rollback, and patching.

Tests compute_rollback_cut, verify_cut, and generate_patches against real fixtures.
"""

from __future__ import annotations

from pathlib import Path

from leastcut.models import (
    CutAction,
    CutResult,
    IAMPrincipal,
    ObservedUsage,
    PolicyDocument,
    PolicyStatement,
    WorkflowSpec,
)
from leastcut.parsers.ghaw_md import parse_ghaw_markdown
from leastcut.parsers.rules import load_pathfinding_rules
from leastcut.parsers.terraform_hcl import parse_terraform_dir, parse_terraform_file
from leastcut.solver.patchgen import generate_patches
from leastcut.solver.rollback_cut import compute_rollback_cut
from leastcut.solver.verify_cut import verify_cut
from tests.conftest import FN1_TF, FN2_TF, FN3_TF, FN4_TF, GHAW_SAMPLES_DIR, RULES_DIR
from tests.oracle import oracle_verify_cut

# ---------------------------------------------------------------------------
# Shared Terraform variable
# ---------------------------------------------------------------------------

_TF_VARS = {"aws_assume_role_arn": "arn:aws:iam::123456789012:role/attacker"}
_NOW = "2026-12-03T00:00:00Z"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _rules() -> list:
    return load_pathfinding_rules(RULES_DIR, cloud="aws")


def _get_principal(principals: list, name_fragment: str) -> IAMPrincipal:
    matches = [p for p in principals if name_fragment in p.name]
    assert matches, f"No principal with '{name_fragment}': {[p.name for p in principals]}"
    return matches[0]


def _load_tf(path: Path) -> tuple:
    return parse_terraform_file(path, variables=_TF_VARS)


# ===========================================================================
# Test 1: IAM + fn1..fn4 cut verification
# ===========================================================================


class TestIAMCutVerification:
    """compute_rollback_cut + verify_cut on fn1..fn4 vulnerable principals."""

    def _build_vulnerable_set(self):
        """Return principals from all 4 fn* fixtures and all rules."""
        all_principals = []
        for tf in (FN1_TF, FN2_TF, FN3_TF, FN4_TF):
            principals, _ = _load_tf(tf)
            all_principals.extend(principals)
        return all_principals, _rules()

    def _safe_usages(self, principals: list) -> list:
        """
        Legitimate observed usage: s3:GetObject, ec2:DescribeInstances,
        bedrock:InvokeModel on a specific model ARN — none of these are
        escalation actions.
        """
        usages = []
        for p in principals:
            usages.append(
                ObservedUsage(
                    principal_or_workflow_id=p.id,
                    iam_calls=[
                        ("s3:GetObject", "arn:aws:s3:::legitimate-bucket/*"),
                        ("ec2:DescribeInstances", "*"),
                        (
                            "bedrock:InvokeModel",
                            "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-v2",
                        ),
                    ],
                )
            )
        return usages

    def test_cut_produces_verified_true(self) -> None:
        """After cut, verify_cut must return verified=True."""
        principals, rules = self._build_vulnerable_set()
        usages = self._safe_usages(principals)

        cut = compute_rollback_cut(principals, rules, usages)
        report = verify_cut(cut, principals, rules, usages)

        assert report.verified is True, (
            f"verify_cut must return verified=True; "
            f"remaining_attack_paths={report.remaining_attack_paths}, "
            f"broken_usages={report.broken_usages}"
        )

    def test_cut_produces_zero_remaining_paths(self) -> None:
        principals, rules = self._build_vulnerable_set()
        usages = self._safe_usages(principals)

        cut = compute_rollback_cut(principals, rules, usages)
        report = verify_cut(cut, principals, rules, usages)

        assert report.remaining_attack_paths == [], (
            f"Zero remaining attack paths expected; got {report.remaining_attack_paths}"
        )

    def test_cut_preserves_all_observed_usages(self) -> None:
        principals, rules = self._build_vulnerable_set()
        usages = self._safe_usages(principals)

        cut = compute_rollback_cut(principals, rules, usages)
        report = verify_cut(cut, principals, rules, usages)

        assert report.broken_usages == [], (
            f"All observed usages must survive cut; broken: {report.broken_usages}"
        )

    def test_oracle_independently_agrees(self) -> None:
        """oracle_verify_cut must independently agree with verify_cut."""
        principals, rules = self._build_vulnerable_set()
        usages = self._safe_usages(principals)

        cut = compute_rollback_cut(principals, rules, usages)
        report = verify_cut(cut, principals, rules, usages)
        oracle_ok, oracle_reasons = oracle_verify_cut(cut, principals, rules, usages)

        assert report.verified == oracle_ok, (
            f"verify_cut ({report.verified}) disagrees with oracle ({oracle_ok}). "
            f"Oracle reasons: {oracle_reasons[:3]}"
        )


# ===========================================================================
# Test 2: Minimal scoping over over-cutting (iam:PassRole legitimacy)
# ===========================================================================


class TestMinimalScopingPreference:
    """Cut must scope PassRole minimally, not remove it entirely."""

    def _build_passproblem_scenario(self):
        """
        Principal has iam:PassRole on '*' (escalatable) + lambda:CreateFunction.
        Legitimate usage: PassRole to exactly one worker role.
        The cut must scope PassRole to that specific role, not remove it entirely.
        """
        policy = PolicyDocument(
            id="pol-passrole-broad",
            name="PassRoleBroad",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["iam:PassRole"],
                    resources=["*"],
                ),
                PolicyStatement(
                    effect="Allow",
                    actions=["lambda:CreateFunction", "lambda:InvokeFunction"],
                    resources=["*"],
                ),
            ],
        )
        principal = IAMPrincipal(
            id="p-passrole-broad",
            name="passrole-broad-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/passrole-broad-user",
            attached_policies=[policy],
        )
        return principal

    def test_legitimate_passrole_survives_cut(self) -> None:
        """
        PassRole to 'arn:aws:iam::123456789012:role/worker' must remain
        allowed after the cut (even though PassRole on '*' is escalatable).
        """
        principal = self._build_passproblem_scenario()
        rules = _rules()
        worker_arn = "arn:aws:iam::123456789012:role/worker"
        usages = [
            ObservedUsage(
                principal_or_workflow_id=principal.id,
                iam_calls=[(
                    "iam:PassRole",
                    worker_arn,
                )],
            )
        ]
        cut = compute_rollback_cut([principal], rules, usages)
        report = verify_cut(cut, [principal], rules, usages)

        assert report.broken_usages == [], (
            f"PassRole to worker role must survive cut; broken: {report.broken_usages}"
        )

    def test_passrole_to_star_is_cut(self) -> None:
        """
        After cut, PassRole to '*' (or any escalation target) must be blocked.
        verify_cut must confirm remaining_attack_paths == [].
        """
        principal = self._build_passproblem_scenario()
        rules = _rules()
        usages = [
            ObservedUsage(
                principal_or_workflow_id=principal.id,
                iam_calls=[
                    ("iam:PassRole", "arn:aws:iam::123456789012:role/worker"),
                ],
            )
        ]
        cut = compute_rollback_cut([principal], rules, usages)
        report = verify_cut(cut, [principal], rules, usages)

        assert report.remaining_attack_paths == [], (
            f"PassRole-to-* escalation must be eliminated by cut; "
            f"remaining: {report.remaining_attack_paths}"
        )
        assert report.verified is True


# ===========================================================================
# Test 3: gh-aw workflow trimming + FinOps tag
# ===========================================================================


class TestWorkflowTrimming:
    """
    Workflow with excess toolsets/domains whose ObservedUsage uses only a subset.
    Cut must trim unused items while preserving used ones.
    """

    def _build_bloated_workflow(self) -> WorkflowSpec:
        return WorkflowSpec(
            id="wf-bloated",
            name="Bloated Workflow",
            source_path="bloated.md",
            permissions={"contents": "read", "issues": "read"},
            toolsets=["default", "pull_requests"],
            network_allowed=["api.github.com", "evil.example.com"],
            id_token_write=False,
        )

    def _bloated_usage(self) -> ObservedUsage:
        return ObservedUsage(
            principal_or_workflow_id="wf-bloated",
            tools_used=["pull_requests"],
            domains_used=["api.github.com"],
        )

    def test_unused_toolset_trimmed(self) -> None:
        """
        'default' toolset is not in ObservedUsage.tools_used.
        CutResult must include an action to trim 'default' from toolsets.
        """
        workflow = self._build_bloated_workflow()
        usage = self._bloated_usage()

        cut = compute_rollback_cut([], _rules(), [usage], [workflow])
        trim_actions = [
            a for a in cut.actions
            if a.action_type == "trim_toolset"
            and a.target_id == "wf-bloated"
        ]
        trimmed_toolsets = [a.details.get("toolset") for a in trim_actions]
        assert "default" in trimmed_toolsets, (
            f"Unused toolset 'default' must be trimmed; got trim_actions={trim_actions}"
        )

    def test_used_toolset_preserved(self) -> None:
        """'pull_requests' toolset is used → must NOT be trimmed."""
        workflow = self._build_bloated_workflow()
        usage = self._bloated_usage()

        cut = compute_rollback_cut([], _rules(), [usage], [workflow])
        trim_actions = [
            a for a in cut.actions
            if a.action_type == "trim_toolset"
            and a.target_id == "wf-bloated"
        ]
        trimmed_toolsets = {a.details.get("toolset") for a in trim_actions}
        assert "pull_requests" not in trimmed_toolsets, (
            "Used toolset 'pull_requests' must not be trimmed"
        )

    def test_unused_domain_trimmed(self) -> None:
        """evil.example.com is not observed → must be trimmed."""
        workflow = self._build_bloated_workflow()
        usage = self._bloated_usage()

        cut = compute_rollback_cut([], _rules(), [usage], [workflow])
        trim_domain_actions = [
            a for a in cut.actions
            if a.action_type == "trim_domain" and a.target_id == "wf-bloated"
        ]
        trimmed_domains = {a.details.get("domain") for a in trim_domain_actions}
        assert "evil.example.com" in trimmed_domains, (
            f"Unused domain 'evil.example.com' must be trimmed; got {trimmed_domains}"
        )

    def test_used_domain_preserved(self) -> None:
        """api.github.com is observed → must NOT be trimmed."""
        workflow = self._build_bloated_workflow()
        usage = self._bloated_usage()

        cut = compute_rollback_cut([], _rules(), [usage], [workflow])
        trim_domain_actions = [
            a for a in cut.actions
            if a.action_type == "trim_domain" and a.target_id == "wf-bloated"
        ]
        trimmed_domains = {a.details.get("domain") for a in trim_domain_actions}
        assert "api.github.com" not in trimmed_domains, (
            "Used domain 'api.github.com' must not be trimmed"
        )

    def test_missing_owner_tag_add_action_present(self) -> None:
        """
        A principal with bedrock:InvokeModel* on '*' and no owner tag must
        produce an add_owner_tag CutAction.
        """
        bedrock_policy = PolicyDocument(
            id="pol-bedrock-no-owner",
            name="BedrockNoOwner",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["bedrock:InvokeModel*"],
                    resources=["*"],
                )
            ],
        )
        bedrock_role = IAMPrincipal(
            id="role-bedrock-untagged",
            name="bedrock-untagged",
            kind="role",
            arn="arn:aws:iam::123456789012:role/bedrock-untagged",
            attached_policies=[bedrock_policy],
            tags={},
        )
        usage = ObservedUsage(
            principal_or_workflow_id="role-bedrock-untagged",
            iam_calls=[("bedrock:InvokeModel", "arn:aws:bedrock:::*")],
        )
        cut = compute_rollback_cut([bedrock_role], _rules(), [usage])
        tag_actions = [
            a for a in cut.actions
            if a.action_type == "add_owner_tag"
            and a.target_id == "role-bedrock-untagged"
        ]
        assert tag_actions, (
            "Missing 'owner' tag on bedrock role must trigger add_owner_tag CutAction"
        )

    def test_oracle_agrees_on_workflow_cut(self) -> None:
        """
        oracle_verify_cut must agree with verify_cut when workflows are present.
        Passes original_workflows= so the oracle's workflow-usage checks execute.
        Both verify_cut and oracle_verify_cut must return verified=True, confirming
        the cut preserves observed toolset/domain usage while blocking excess.
        """
        workflow = self._build_bloated_workflow()
        usage = self._bloated_usage()
        rules = _rules()

        cut = compute_rollback_cut([], rules, [usage], [workflow])
        report = verify_cut(cut, [], rules, [usage], original_workflows=[workflow])
        oracle_ok, oracle_reasons = oracle_verify_cut(
            cut, [], rules, [usage], original_workflows=[workflow]
        )

        # Both must pass — the cut preserves observed toolset/domain usage.
        assert report.verified is True, (
            f"verify_cut must return verified=True for the workflow trimming cut; "
            f"remaining_attack_paths={report.remaining_attack_paths}, "
            f"broken_usages={report.broken_usages}"
        )
        assert oracle_ok is True, (
            f"oracle_verify_cut must return verified=True for the workflow trimming cut; "
            f"reasons={oracle_reasons[:3]}"
        )
        assert report.verified == oracle_ok, (
            f"verify_cut ({report.verified}) disagrees with oracle ({oracle_ok}) "
            f"on workflow trimming cut. Oracle reasons: {oracle_reasons[:3]}"
        )


# ===========================================================================
# Test 4: Mandatory Rollback & Tamper Rejection
# ===========================================================================


class TestMandatoryRollback:
    """Incomplete or tampered CutResult must return verified=False, rolled_back=True."""

    def _build_simple_scenario(self):
        policy = PolicyDocument(
            id="pol-tamper-test",
            name="TamperTest",
            statements=[
                PolicyStatement(
                    effect="Allow",
                    actions=["iam:CreatePolicyVersion"],
                    resources=["arn:aws:iam::123456789012:policy/*"],
                )
            ],
        )
        principal = IAMPrincipal(
            id="p-tamper",
            name="tamper-user",
            kind="user",
            arn="arn:aws:iam::123456789012:user/tamper-user",
            attached_policies=[policy],
        )
        usage = ObservedUsage(
            principal_or_workflow_id="p-tamper",
            iam_calls=[("s3:GetObject", "arn:aws:s3:::safe-bucket/*")],
        )
        return principal, usage

    def test_empty_cut_result_fails_verification(self) -> None:
        """An empty CutResult with no actions must fail verification."""
        principal, usage = self._build_simple_scenario()
        rules = _rules()

        # Empty cut — leaves escalation unaddressed
        empty_cut = CutResult(actions=[], total_cost=0.0)
        report = verify_cut(empty_cut, [principal], rules, [usage])

        assert report.verified is False, (
            "Empty CutResult must fail verification (escalation path remains)"
        )
        assert report.remaining_attack_paths != [], (
            "Empty CutResult must list remaining attack paths"
        )

    def test_tampered_cut_missing_one_action_fails(self) -> None:
        """
        A valid CutResult with one action removed (the sole blocker) must
        fail verification and report rolled_back=True.
        """
        principal, usage = self._build_simple_scenario()
        rules = _rules()

        # Compute a valid cut first
        valid_cut = compute_rollback_cut([principal], rules, [usage])
        valid_report = verify_cut(valid_cut, [principal], rules, [usage])
        assert valid_report.verified is True, (
            "Pre-condition: valid cut must be verified before tampering"
        )

        # Drop the first action (sole blocker)
        assert valid_cut.actions, "Valid cut must have at least one action"
        tampered_cut = CutResult(
            actions=valid_cut.actions[1:],  # Drop first action
            total_cost=valid_cut.total_cost,
            modified_policies=valid_cut.modified_policies,
            modified_workflows=valid_cut.modified_workflows,
            patches=valid_cut.patches,
        )
        tampered_report = verify_cut(tampered_cut, [principal], rules, [usage])

        assert tampered_report.verified is False, (
            "Tampered cut (missing blocker) must fail verification"
        )
        assert tampered_report.rolled_back is True, (
            "Tampered cut must set rolled_back=True"
        )
        assert tampered_report.remaining_attack_paths != [], (
            "Tampered cut must report remaining attack paths"
        )

    def test_cut_that_breaks_usage_fails_verification(self) -> None:
        """
        A CutResult whose modified_policies remove an observed usage action
        must fail verification and report broken_usages.
        """
        principal, usage = self._build_simple_scenario()
        rules = _rules()

        # Build a deliberately over-aggressive cut: deny all s3 access
        overly_aggressive_deny = PolicyDocument(
            id="pol-tamper-test",  # Same ID, replaces original
            name="TamperTest",
            statements=[
                PolicyStatement(
                    effect="Deny",
                    actions=["*"],
                    resources=["*"],
                )
            ],
        )
        over_cut = CutResult(
            actions=[
                CutAction(
                    target_id="p-tamper",
                    action_type="add_deny",
                    details={"action": "*", "resource": "*"},
                    cost=1.0,
                )
            ],
            total_cost=1.0,
            modified_policies=[overly_aggressive_deny],
        )
        report = verify_cut(over_cut, [principal], rules, [usage])

        assert report.verified is False, (
            "Over-aggressive cut that breaks observed usage must fail verification"
        )
        assert report.broken_usages != [], (
            "Over-aggressive cut must report broken usages"
        )


# ===========================================================================
# Test 5: Round-trip patch integrity
# ===========================================================================


class TestRoundTripPatching:
    """generate_patches + re-parsing must yield 0 escalations and 100% usage survival."""

    def _sample_tf_text(self, fn_tf: Path) -> str:
        return fn_tf.read_text()

    def test_patches_applied_to_fn2_reduce_escalations(self, tmp_path: Path) -> None:
        """
        Apply generate_patches to fn2 TF text. Write patched file to tmp_path.
        Re-parse the patched directory via parse_terraform_dir.
        The resulting principals must have 0 escalations from ALL 58 rules,
        and 100% ObservedUsage must still be allowed=True.
        """
        from leastcut.evaluator.iam_eval import (
            evaluate_action,
            find_principal_escalations,
        )
        from leastcut.models import EvalRequest

        principals, _ = _load_tf(FN2_TF)
        rules = _rules()
        assert len(rules) >= 58, (
            f"Expected >= 58 rules loaded; got {len(rules)}"
        )
        # Legitimate usage: s3:GetObject only
        usage = ObservedUsage(
            principal_or_workflow_id=principals[0].id,
            iam_calls=[("s3:GetObject", "*")],
        )
        cut = compute_rollback_cut(principals, rules, [usage])

        original_files = {FN2_TF: self._sample_tf_text(FN2_TF)}
        patches = generate_patches(cut, original_files)

        assert isinstance(patches, dict), "generate_patches must return a dict"

        # Unconditional: at least one patch must be produced (check the dict returned
        # by generate_patches, not cut.patches).
        assert len(patches) >= 1, (
            "generate_patches must produce at least 1 patch for fn2 (exploitable fixture)"
        )

        # Write all patched files into tmp_path and re-parse the whole directory
        for src_path, patched_text in patches.items():
            dest = tmp_path / src_path.name
            dest.write_text(patched_text)

        # Also copy non-patched files so parse_terraform_dir has a complete picture
        for src_path in [FN2_TF]:
            dest = tmp_path / src_path.name
            if not dest.exists():
                dest.write_text(src_path.read_text())

        patched_principals, _ = parse_terraform_dir(tmp_path, variables=_TF_VARS)

        # 1. Zero escalations across ALL 58 rules
        for p in patched_principals:
            escalations = find_principal_escalations(p, rules)
            assert escalations == [], (
                f"After patching fn2, {p.name} must have 0 escalations across all rules; "
                f"got {[r.id for r in escalations]}"
            )

        # 2. 100% ObservedUsage still allowed
        p_map = {p.id: p for p in patched_principals}
        for u in [usage]:
            p = p_map.get(u.principal_or_workflow_id)
            if p is None:
                continue
            for action, resource in u.iam_calls:
                req = EvalRequest(principal_id=p.id, action=action, resource=resource)
                decision = evaluate_action(p, req)
                assert decision.allowed is True, (
                    f"After patching fn2, usage {action} on {resource} "
                    f"must remain allowed for {p.name}"
                )

    def test_patches_dict_maps_paths_to_strings(self) -> None:
        """generate_patches must return dict[Path, str]."""
        principals, _ = _load_tf(FN1_TF)
        rules = _rules()
        usage = ObservedUsage(
            principal_or_workflow_id=principals[0].id,
            iam_calls=[("s3:GetObject", "*")],
        )
        cut = compute_rollback_cut(principals, rules, [usage])
        patches = generate_patches(cut, {FN1_TF: FN1_TF.read_text()})

        for key, val in patches.items():
            assert isinstance(key, Path), f"patches key must be Path; got {type(key)}"
            assert isinstance(val, str), f"patches value must be str; got {type(val)}"


# ===========================================================================
# Test 6: GHAW .md workflow patch round-trip
# ===========================================================================


class TestGhawWorkflowPatchRoundTrip:
    """
    compute_rollback_cut + generate_patches on a GHAW workflow must produce a
    non-empty .md patch that, when re-parsed, has unused toolsets/domains removed
    while used ones survive.
    """

    def test_ghaw_md_patch_round_trip(self, tmp_path: Path) -> None:
        """
        Inject a known YAML comment marker + an extra unused toolset 'default' and
        an unused domain 'unused.example.com' into a copy of agent-job-health.md.
        ObservedUsage uses only ['actions'] toolset and ['api.github.com'] domain.
        Patch must remove 'default' toolset and 'unused.example.com' domain.
        Re-parse the patched .md → unused items gone, observed items survive.
        The injected comment '# leastcut-preserve-comment' must survive patching.
        """
        md_path = GHAW_SAMPLES_DIR / "agent-job-health.md"
        original_md_text = md_path.read_text()

        # Inject the known comment + extra domain into a temp copy of the .md
        # so we control exactly what is present.
        KNOWN_COMMENT = "# leastcut-preserve-comment"
        # Insert the comment into the YAML frontmatter (after the first '---' line)
        lines = original_md_text.splitlines(keepends=True)
        injected_lines = []
        inserted_comment = False
        inserted_domain = False
        for line in lines:
            injected_lines.append(line)
            # After the opening '---', inject comment on next line
            if line.strip() == "---" and not inserted_comment:
                injected_lines.append(f"{KNOWN_COMMENT}\n")
                inserted_comment = True
            # After 'network_allowed:' line, append unused.example.com
            if "network_allowed:" in line and not inserted_domain:
                injected_lines.append("  - unused.example.com\n")
                inserted_domain = True
        injected_md_text = "".join(injected_lines)

        # Also ensure network_allowed has api.github.com (may already be there or not)
        if "api.github.com" not in injected_md_text:
            injected_md_text = injected_md_text.replace(
                "network_allowed:", "network_allowed:\n  - api.github.com"
            )

        # Write the injected .md to tmp_path and parse it
        source_md = tmp_path / "source-agent-job-health.md"
        source_md.write_text(injected_md_text)
        wf = parse_ghaw_markdown(source_md)

        # Verify pre-conditions
        assert "default" in wf.toolsets, (
            "Pre-condition: injected .md must have 'default' toolset"
        )
        assert "actions" in wf.toolsets, (
            "Pre-condition: injected .md must have 'actions' toolset"
        )
        assert "unused.example.com" in wf.network_allowed, (
            "Pre-condition: injected .md must have 'unused.example.com' in network_allowed"
        )

        rules = _rules()
        # Only 'actions' toolset used; only api.github.com domain used
        usage = ObservedUsage(
            principal_or_workflow_id=wf.id,
            tools_used=["actions"],
            domains_used=["api.github.com"],
        )

        cut = compute_rollback_cut([], rules, [usage], [wf])

        original_files: dict[Path, str] = {source_md: injected_md_text}
        patches = generate_patches(cut, original_files)

        assert isinstance(patches, dict), "generate_patches must return dict"

        # Non-empty .md patch must be produced
        md_patches = {k: v for k, v in patches.items() if k.suffix == ".md"}
        assert len(md_patches) >= 1, (
            "generate_patches must produce at least one .md patch for a GHAW workflow "
            "with unused toolsets/domains"
        )

        patched_md_text = next(iter(md_patches.values()))

        # The injected YAML comment must survive patching
        assert KNOWN_COMMENT in patched_md_text, (
            f"YAML comment '{KNOWN_COMMENT}' must survive patching"
        )

        # Write patched .md to tmp_path and re-parse
        patched_md_path = tmp_path / "agent-job-health.md"
        patched_md_path.write_text(patched_md_text)
        reparsed_wf = parse_ghaw_markdown(patched_md_path)

        # Unused toolset removed
        assert "default" not in reparsed_wf.toolsets, (
            "After patch: unused 'default' toolset must be removed"
        )
        # Used toolset survives
        assert "actions" in reparsed_wf.toolsets, (
            "After patch: used 'actions' toolset must survive"
        )
        # Unused domain removed
        assert "unused.example.com" not in reparsed_wf.network_allowed, (
            "After patch: unused 'unused.example.com' domain must be removed"
        )
        # Used domain survives (if network_allowed has api.github.com in fixture)
        if "api.github.com" in wf.network_allowed:
            assert "api.github.com" in reparsed_wf.network_allowed, (
                "After patch: observed 'api.github.com' domain must survive"
            )
