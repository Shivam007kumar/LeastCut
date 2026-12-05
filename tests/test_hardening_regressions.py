"""Regression coverage for the cold-start security hardening findings."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest
from typer.testing import CliRunner

from leastcut.cli import _load_rules, app
from leastcut.evaluator.iam_eval import _statement_allows, _statement_denies
from leastcut.graph.actor import GraphActor
from leastcut.models import (
    CutAction,
    CutResult,
    EscalationPermission,
    EscalationRule,
    IAMPrincipal,
    PolicyDocument,
    PolicyStatement,
    WorkflowSpec,
)
from leastcut.parsers.ghaw_lock import parse_ghaw_lock
from leastcut.parsers.usage import normalize_usage_targets, parse_usage_jsonl
from leastcut.solver.patchgen import generate_patches
from leastcut.solver.verify_cut import verify_cut
from tests.oracle import _statement_denies as oracle_statement_denies

runner = CliRunner(env={"COLUMNS": "250"})
REPO = Path(__file__).resolve().parents[1]
REAL_SCAN = REPO / "data" / "real_scan"


def test_real_scan_cut_output_reparses_and_verifies(tmp_path: Path) -> None:
    usage = REAL_SCAN / "usage" / "telemetry.jsonl"
    output = tmp_path / "emitted"

    cut = runner.invoke(app, [
        "cut", str(REAL_SCAN), "--usage", str(usage), "--out-dir", str(output),
    ])
    assert cut.exit_code == 0, cut.output
    assert "Strict mode" in cut.output and "enabled" in cut.output
    assert "verified" in cut.output

    verified = runner.invoke(app, ["verify", str(output), "--usage", str(usage)])
    assert verified.exit_code == 0, verified.output
    assert "Escalations" in verified.output and "0" in verified.output
    assert "Broken usages" in verified.output and "0" in verified.output
    assert "Missing owner tags" in verified.output and "0" in verified.output


def test_verify_cut_rejects_stale_modified_policy_state() -> None:
    policy = PolicyDocument(
        id="admin-policy",
        statements=[PolicyStatement(
            effect="Allow", actions=["iam:CreatePolicyVersion"], resources=["*"],
        )],
    )
    principal = IAMPrincipal(
        id="runner", name="runner", kind="user", attached_policies=[policy],
    )
    rule = EscalationRule(
        id="create-policy-version",
        required_permissions=[EscalationPermission(permission="iam:CreatePolicyVersion")],
    )
    stale = CutResult(modified_policies=[policy.model_copy(update={
        "statements": [PolicyStatement(effect="Deny", actions=["*"], resources=["*"])],
    })])

    report = verify_cut(stale, [principal], [rule], [])
    assert report.verified is False
    assert report.rolled_back is True
    assert any("conflicts with action-derived state" in reason for reason in report.reasons)


def test_verifier_counts_cross_plane_paths_from_action_derived_state() -> None:
    issuer = "token.actions.githubusercontent.com"
    role = IAMPrincipal(
        id="target-role",
        name="target-role",
        kind="role",
        arn="arn:aws:iam::123456789012:role/target-role",
        attached_policies=[PolicyDocument(
            id="role-admin",
            statements=[PolicyStatement(
                effect="Allow",
                actions=["iam:CreatePolicyVersion"],
                resources=["*"],
            )],
        )],
        assume_role_policy=PolicyDocument(
            id="role-trust",
            statements=[PolicyStatement(
                effect="Allow",
                actions=["sts:AssumeRoleWithWebIdentity"],
                principals={"Federated": [
                    f"arn:aws:iam::123456789012:oidc-provider/{issuer}"
                ]},
                conditions={
                    "StringEquals": {f"{issuer}:aud": "sts.amazonaws.com"},
                    "StringLike": {f"{issuer}:sub": "repo:acme/*"},
                },
            )],
        ),
    )
    workflow = WorkflowSpec(
        id="ci-workflow",
        name="CI",
        id_token_write=True,
    )
    rule = EscalationRule(
        id="create-policy-version",
        required_permissions=[EscalationPermission(permission="iam:CreatePolicyVersion")],
    )

    uncut = verify_cut(CutResult(), [role], [rule], [], [workflow])
    assert uncut.verified is False
    assert any(path.path_type == "cross-plane" for path in uncut.remaining_attack_paths)

    blocked = CutResult(actions=[CutAction(
        action_type="add_deny",
        target_id=role.id,
        details={"action": "iam:CreatePolicyVersion", "resource": "*"},
    )])
    verified = verify_cut(blocked, [role], [rule], [], [workflow])
    assert verified.verified is True
    assert verified.remaining_attack_paths == []


def test_deny_condition_operators_and_unknown_operator_are_fail_closed() -> None:
    cases = [
        (
            {"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/runner"}},
            {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/runner"},
        ),
        (
            {"ForAnyValue:StringEquals": {"aws:PrincipalTag/team": ["security", "platform"]}},
            {"aws:PrincipalTag/team": ["engineering", "platform"]},
        ),
    ]
    for condition, context in cases:
        statement = PolicyStatement(
            effect="Deny", actions=["s3:GetObject"], resources=["*"], conditions=condition,
        )
        assert _statement_denies(statement, "s3:GetObject", "arn:aws:s3:::bucket/key", context, None)
        assert oracle_statement_denies(statement, "s3:GetObject", "arn:aws:s3:::bucket/key", context, None)

    unknown_deny = PolicyStatement(
        effect="Deny",
        actions=["s3:GetObject"],
        resources=["*"],
        conditions={"UnrecognizedOperator": {"key": "value"}},
    )
    assert _statement_denies(unknown_deny, "s3:GetObject", "*", {}, None)
    assert oracle_statement_denies(unknown_deny, "s3:GetObject", "*", {}, None)
    unknown_allow = unknown_deny.model_copy(update={"effect": "Allow"})
    assert not _statement_allows(unknown_allow, "s3:GetObject", "*", {}, None)


def test_usage_validation_assumed_role_normalization_and_all_resources(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        parse_usage_jsonl(tmp_path / "missing.jsonl")

    malformed = tmp_path / "malformed.jsonl"
    malformed.write_text('{"principal_id":"worker","action":"s3:GetObject"}\n{bad json\n')
    with pytest.raises(ValueError, match="line 2"):
        parse_usage_jsonl(malformed)

    arn = "arn:aws:iam::123456789012:role/path/worker"
    assumed = "arn:aws:sts::123456789012:assumed-role/path/worker/session-1"
    records = [
        {
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {
                "arn": assumed,
                "sessionContext": {"sessionIssuer": {"arn": arn}},
            },
            "resources": [
                {"ARN": "arn:aws:s3:::bucket-a/one"},
                {"ARN": "arn:aws:s3:::bucket-b/two"},
            ],
        },
        {
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {"arn": assumed},
            "resources": [{"ARN": "arn:aws:s3:::bucket-c/three"}],
        },
    ]
    cloudtrail = tmp_path / "cloudtrail.json"
    cloudtrail.write_text(json.dumps({"Records": records}))
    parsed = parse_usage_jsonl(cloudtrail)
    assert len(parsed) == 1
    assert parsed[0].principal_or_workflow_id == arn
    assert {resource for _, resource in parsed[0].iam_calls} == {
        "arn:aws:s3:::bucket-a/one",
        "arn:aws:s3:::bucket-b/two",
        "arn:aws:s3:::bucket-c/three",
    }

    principal = IAMPrincipal(id="terraform-worker", name="worker", kind="role", arn=arn)
    normalized, unresolved = normalize_usage_targets(parsed, [principal], [], strict=True)
    assert unresolved == []
    assert normalized[0].principal_or_workflow_id == principal.id


def test_cli_rejects_missing_and_malformed_usage_paths(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.tf").write_text('resource "aws_iam_user" "runner" { name = "runner" }\n')

    missing = runner.invoke(app, ["scan", str(project), "--usage", str(project / "missing.jsonl")])
    assert missing.exit_code == 2
    assert "Could not load observed usage" in missing.output

    malformed_path = project / "bad.jsonl"
    malformed_path.write_text("not-json\n")
    malformed = runner.invoke(app, ["scan", str(project), "--usage", str(malformed_path)])
    assert malformed.exit_code == 2
    assert "line 1" in malformed.output

    unresolved_path = project / "unknown.jsonl"
    unresolved_path.write_text(json.dumps({
        "principal_id": "not-loaded", "action": "s3:GetObject",
    }) + "\n")
    unresolved = runner.invoke(app, [
        "verify", str(project), "--usage", str(unresolved_path),
    ])
    assert unresolved.exit_code == 2
    assert "Strict usage matching failed" in unresolved.output


def test_graph_actor_submit_close_race_never_strands_callers() -> None:
    actor = GraphActor(":memory:")
    gate = Barrier(9)

    def submit_queries() -> int:
        gate.wait(timeout=5)
        completed = 0
        for _ in range(25):
            try:
                rows = actor.execute("RETURN 1 AS value")
            except RuntimeError as exc:
                assert "closed" in str(exc)
                break
            assert rows == [{"value": 1}]
            completed += 1
        return completed

    def close_actor() -> None:
        gate.wait(timeout=5)
        actor.close()

    with ThreadPoolExecutor(max_workers=9) as executor:
        queries = [executor.submit(submit_queries) for _ in range(8)]
        closer = executor.submit(close_actor)
        closer.result(timeout=10)
        assert all(future.result(timeout=10) >= 0 for future in queries)


def test_lock_sha_ref_is_anchored_and_local_actions_are_classified(tmp_path: Path) -> None:
    sha = "a" * 40
    lock = tmp_path / "workflow.lock.yml"
    lock.write_text(
        "jobs:\n  test:\n    steps:\n"
        f"      - uses: acme/good@{sha}\n"
        f"      - uses: acme/bad@{sha}-branch\n"
        "      - uses: ./actions/local\n"
    )
    jobs = parse_ghaw_lock(lock)
    assert len(jobs) == 1
    assert f"acme/good@{sha}" not in jobs[0].unpinned_actions
    assert f"acme/bad@{sha}-branch" in jobs[0].unpinned_actions
    assert "./actions/local" in jobs[0].local_actions


def test_scan_auto_discovers_terraform_from_positional_project(tmp_path: Path) -> None:
    project = tmp_path / "project"
    infra = project / "infra"
    infra.mkdir(parents=True)
    (infra / "main.tf").write_text(
        'resource "aws_iam_user" "scan_me" { name = "scan-me" }\n'
    )

    result = runner.invoke(app, ["scan", str(project)])
    assert result.exit_code == 0, result.output
    assert "Active IAM Escalations" in result.output
    assert "No principals or workflows found" not in result.output


def test_default_rules_fall_back_to_packaged_data_from_another_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    rules = _load_rules(Path("data/rules/pathfinding"))
    assert len(rules) == 58


def test_patchgen_serializes_restrictive_and_oidc_actions_to_tf_and_json(tmp_path: Path) -> None:
    tf_path = tmp_path / "main.tf"
    tf_path.write_text('''resource "aws_iam_role" "worker" {
  name = "worker"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
    }]
  })
}
''')
    snapshot_path = tmp_path / "iam.json"
    snapshot_path.write_text(json.dumps({
        "RoleDetailList": [{
            "RoleName": "worker",
            "Arn": "arn:aws:iam::123456789012:role/worker",
            "AssumeRolePolicyDocument": {
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "sts:AssumeRoleWithWebIdentity",
                    "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
                }],
            },
            "RolePolicyList": [],
        }],
    }))
    actions = [
        CutAction(action_type="add_deny", target_id="worker", details={
            "action": "iam:CreatePolicyVersion", "resource": "*",
        }),
        CutAction(action_type="scope_resource", target_id="worker", details={
            "action": "s3:GetObject", "resources": ["arn:aws:s3:::allowed/*"],
        }),
        CutAction(action_type="add_condition", target_id="worker", details={
            "action": "s3:PutObject",
            "condition": {
                "StringEquals": {"aws:PrincipalTag/team": "platform"},
                "ForAnyValue:StringEqualsIfExists": {"aws:TagKeys": ["owner"]},
            },
        }),
        CutAction(action_type="pin_oidc_sub", target_id="worker", details={
            "sub": "repo:acme/project:ref:refs/heads/main",
        }),
    ]
    patches = generate_patches(
        CutResult(actions=actions),
        {tf_path: tf_path.read_text(), snapshot_path: snapshot_path.read_text()},
    )

    tf = patches[tf_path]
    assert 'resource "aws_iam_role_policy"' in tf
    assert 'Effect = "Deny"' in tf
    assert "NotResource = [\"arn:aws:s3:::allowed/*\"]" in tf
    assert "StringNotEquals" in tf
    assert "ForAllValues:StringNotEquals" in tf
    assert "Null" in tf
    assert "repo:acme/project:ref:refs/heads/main" in tf

    snapshot = json.loads(patches[snapshot_path])
    role = snapshot["RoleDetailList"][0]
    deny = role["RolePolicyList"][0]["PolicyDocument"]["Statement"]
    assert any(statement.get("Effect") == "Deny" for statement in deny)
    assert any(
        statement.get("NotResource") == ["arn:aws:s3:::allowed/*"]
        for statement in deny
    )
    assert any(
        "ForAllValues:StringNotEquals" in statement.get("Condition", {})
        for statement in deny
    )
    trust = role["AssumeRolePolicyDocument"]["Statement"][0]
    assert trust["Condition"]["StringEquals"]["token.actions.githubusercontent.com:sub"] == (
        "repo:acme/project:ref:refs/heads/main"
    )
