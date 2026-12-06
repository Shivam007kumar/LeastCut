"""Regression coverage for the cold-start security hardening findings."""

from __future__ import annotations

import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from shutil import copyfile
from threading import Barrier

import pytest
from typer.testing import CliRunner

from benchmarks.run_benchmarks import bench_iam_vulnerable
from leastcut.cli import _load_rules, app
from leastcut.evaluator.iam_eval import (
    _statement_allows,
    _statement_denies,
    evaluate_action,
)
from leastcut.evaluator.oidc_trust import matches_oidc_claim
from leastcut.evaluator.states import can_assume_role
from leastcut.graph.actor import GraphActor
from leastcut.graph.loader import load_environment
from leastcut.models import (
    CutAction,
    CutResult,
    EscalationPermission,
    EscalationRule,
    EvalRequest,
    IAMPrincipal,
    PolicyDocument,
    PolicyStatement,
    WorkflowSpec,
)
from leastcut.parsers.ghaw_lock import parse_ghaw_lock
from leastcut.parsers.terraform_hcl import parse_terraform_file
from leastcut.parsers.usage import normalize_usage_targets, parse_usage_jsonl
from leastcut.solver.patchgen import generate_patches
from leastcut.solver.pathfinder import find_attack_paths
from leastcut.solver.verify_cut import verify_cut
from tests.oracle import OracleGraph, oracle_evaluate_action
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


def test_scan_runs_relate_queries_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    statements = []
    execute = GraphActor.execute

    def record(actor, cypher, params=None):
        statements.append(cypher)
        return execute(actor, cypher, params)

    monkeypatch.setattr(GraphActor, "execute", record)
    result = runner.invoke(app, ["scan", str(REAL_SCAN)])

    assert result.exit_code == 0, result.output
    assert any("labels(n) AS labels, count(*)" in statement for statement in statements)
    assert any("ANY SHORTEST" in statement for statement in statements)
    assert any("Attack paths" in line and "3" in line for line in result.output.splitlines())


def test_query_reads_demo_graph_without_modifying_it(tmp_path: Path) -> None:
    db = tmp_path / "demo.rl"
    copyfile(REPO / "data" / "leastcut.rl", db)
    original = db.read_bytes()
    cypher = (
        "MATCH (w:Workflow)-[:OIDC_TRUSTS]->(p:Principal)-[:CAN_ESCALATE]->(r:Rule) "
        "RETURN w.id AS workflow, p.id AS role, r.id AS rule"
    )
    result = runner.invoke(app, ["query", str(db), cypher])

    assert result.exit_code == 0, result.output
    assert json.loads(result.output) == [
        {"workflow": "ci-triage", "role": "github-deploy", "rule": "iam-001"},
    ]
    write = runner.invoke(app, ["query", str(db), "CREATE (:Rule {id: 'unexpected'})"])
    assert write.exit_code == 2, write.output
    assert "read-only" in write.output
    assert db.read_bytes() == original
    assert list(tmp_path.iterdir()) == [db]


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


def test_spaced_hcl_headers_preserve_deny_and_owner_tag(tmp_path: Path) -> None:
    infra = tmp_path / "infra"
    infra.mkdir()
    original = (REAL_SCAN / "infra" / "main.tf").read_text()
    (infra / "main.tf").write_text(
        original.replace('resource "aws_iam_role" "github-deploy"', 'resource "aws_iam_role"  "github-deploy"')
        .replace('resource "aws_iam_role" "ai-agent"', 'resource\t"aws_iam_role"\t"ai-agent"')
    )
    output = tmp_path / "patched"
    usage = REAL_SCAN / "usage" / "telemetry.jsonl"
    result = runner.invoke(app, [
        "cut", "--tf-dir", str(infra), "--ghaw-dir", str(REAL_SCAN / "workflows"),
        "--usage", str(usage), "--out-dir", str(output),
    ])
    assert result.exit_code == 0, result.output
    patched = next(output.rglob("main.tf"))
    principals, _ = parse_terraform_file(patched)
    by_name = {principal.name: principal for principal in principals}
    assert any(
        stmt.effect == "Deny"
        for policy in by_name["github-deploy"].inline_policies
        for stmt in policy.statements
    )
    assert by_name["ai-agent"].tags["owner"] == "ai-platform@acme.example"

    verified = runner.invoke(app, ["verify", str(output), "--usage", str(usage)])
    assert verified.exit_code == 0, verified.output


def test_spaced_hcl_policy_and_user_headers(tmp_path: Path) -> None:
    tf = tmp_path / "main.tf"
    text = """resource  "aws_iam_policy"  "worker_policy" {
  name = "worker-policy"
  policy = jsonencode({ Statement = [] })
}
resource "aws_iam_user"  "worker" {
  name = "worker"
}
"""
    deny = PolicyStatement(effect="Deny", actions=["s3:PutObject"], resources=["*"])
    cut = CutResult(
        modified_policies=[PolicyDocument(id="worker_policy", statements=[deny])],
        actions=[CutAction(action_type="add_owner_tag", target_id="worker",
                           details={"owner": "worker@example.com"})],
    )
    tf.write_text(generate_patches(cut, {tf: text})[tf])
    principals, policies = parse_terraform_file(tf)
    assert principals[0].tags["owner"] == "worker@example.com"
    assert policies[0].statements == [deny]


@pytest.mark.parametrize(("operator", "pattern", "value", "expected"), [
    ("ArnEquals", "arn:aws:iam::123456789012:role/run*", "arn:aws:iam::123456789012:role/runner", True),
    ("ArnNotEquals", "arn:aws:iam::123456789012:role/run*", "arn:aws:iam::123456789012:role/runner", False),
    ("ArnLike", "arn:aws:iam::123456789012:role/[rs]*", "arn:aws:iam::123456789012:role/runner", False),
    ("ArnLike", "arn:aws:iam::123456789012:role/[rs]*", "arn:aws:iam::123456789012:role/[rs]unner", True),
    ("ArnLike", "arn:*:iam::123456789012:role/*", "arn:aws:iam:wrong::123456789012:role/runner", False),
    ("StringLike", "[rs]*", "runner", False),
])
def test_aws_condition_globs(operator, pattern, value, expected) -> None:
    allow = PolicyStatement(
        actions=["s3:GetObject"], resources=["*"], conditions={operator: {"key": pattern}},
    )
    principal = IAMPrincipal(
        id="runner", name="runner", kind="role",
        inline_policies=[PolicyDocument(id="policy", statements=[allow])],
    )
    request = EvalRequest(principal_id=principal.id, action="S3:getobject", context={"key": value})
    assert evaluate_action(principal, request).allowed is expected
    assert oracle_evaluate_action(principal, request.action, context=request.context).allowed is expected


def test_aws_action_and_resource_globs_treat_brackets_as_literals() -> None:
    stmt = PolicyStatement(actions=["s3:Get[Or]*"], resources=["arn:aws:s3:::bucket/[rs]f*"])
    assert not _statement_allows(stmt, "s3:GetObject", "arn:aws:s3:::bucket/[rs]file", {}, None)
    assert not _statement_allows(stmt, "s3:Get[Or]Object", "arn:aws:s3:::bucket/rfile", {}, None)
    assert not _statement_allows(stmt, "s3:Get[Or]Object", "arn:aws:s3:::bucket/[rs]FILE", {}, None)
    assert _statement_allows(stmt, "S3:get[or]Object", "arn:aws:s3:::bucket/[rs]file", {}, None)


@pytest.mark.parametrize("context", [{}, {"key": []}, {"key": ""}])
@pytest.mark.parametrize(("qualifier", "denied"), [("ForAllValues", True), ("ForAnyValue", False)])
def test_set_conditions_on_empty_request_values(context, qualifier, denied) -> None:
    stmt = PolicyStatement(
        effect="Deny", actions=["s3:GetObject"], resources=["*"],
        conditions={f"{qualifier}:StringEquals": {"key": "expected"}},
    )
    assert _statement_denies(stmt, "s3:GetObject", "*", context, None) is denied
    assert oracle_statement_denies(stmt, "s3:GetObject", "*", context, None) is denied


@pytest.mark.parametrize("conditions", [{}, {"UnknownOperator": {"key": "value"}}])
def test_permissions_boundary_explicit_deny_overrides_allow(conditions) -> None:
    allow = PolicyStatement(actions=["s3:*"], resources=["*"])
    deny = PolicyStatement(
        sid="BoundaryDeny", effect="Deny", actions=["s3:PutObject"],
        resources=["*"], conditions=conditions,
    )
    principal = IAMPrincipal(
        id="runner", name="runner", kind="role",
        inline_policies=[PolicyDocument(id="source", statements=[allow])],
        permissions_boundary=PolicyDocument(id="boundary", statements=[allow, deny]),
    )
    request = EvalRequest(principal_id=principal.id, action="s3:PutObject")
    for decision in (evaluate_action(principal, request), oracle_evaluate_action(principal, request.action)):
        assert decision.allowed is False
        assert decision.explicit_deny is True
        assert decision.matching_deny_sids == ["BoundaryDeny"]
    assert evaluate_action(principal, request.model_copy(update={"action": "s3:GetObject"})).allowed


def test_assume_role_passes_principal_arn_to_caller_policy() -> None:
    caller_arn = "arn:aws:iam::123456789012:user/build-runner"
    target_arn = "arn:aws:iam::123456789012:role/deploy"
    caller = IAMPrincipal(
        id="runner", name="runner", kind="user", arn=caller_arn,
        inline_policies=[PolicyDocument(id="caller", statements=[PolicyStatement(
            actions=["sts:AssumeRole"], resources=[target_arn],
            conditions={"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::123456789012:user/build-*"}},
        )])],
    )
    target = IAMPrincipal(
        id="deploy", name="deploy", kind="role", arn=target_arn,
        assume_role_policy=PolicyDocument(id="trust", statements=[PolicyStatement(
            actions=["sts:AssumeRole"], principals={"AWS": ["arn:aws:iam::123456789012:root"]},
        )]),
    )
    assert can_assume_role(caller, target)
    assert not can_assume_role(caller.model_copy(update={"arn": caller_arn.replace("build", "other")}), target)
    oracle = OracleGraph()
    oracle.build([caller, target], [])
    assert oracle.attack_edge_count().get("ASSUMES") == 1


def test_oidc_trust_deny_without_resource_blocks_cross_plane_path() -> None:
    issuer = "token.actions.githubusercontent.com"
    principals = {"Federated": [f"arn:aws:iam::123456789012:oidc-provider/{issuer}"]}
    action = "sts:AssumeRoleWithWebIdentity"
    claims = {f"{issuer}:aud": "sts.amazonaws.com"}
    allow = PolicyStatement(actions=[action], principals=principals, conditions={"StringEquals": claims})
    deny = PolicyStatement(effect="Deny", actions=[action], principals=principals)
    trust = PolicyDocument(id="trust", statements=[allow])
    role = IAMPrincipal(
        id="deploy", name="deploy", kind="role", arn="arn:aws:iam::123456789012:role/deploy",
        inline_policies=[PolicyDocument(id="policy", statements=[PolicyStatement(
            actions=["iam:CreatePolicyVersion"], resources=["*"],
        )])],
        assume_role_policy=trust,
    )
    rule = EscalationRule(
        id="versioning", required_permissions=[EscalationPermission(permission="iam:CreatePolicyVersion")],
    )
    workflow = WorkflowSpec(id="workflow", name="workflow", id_token_write=True)
    assert any(path.path_type == "cross-plane" for path in find_attack_paths([role], [rule], [workflow]))
    assert matches_oidc_claim(trust, claims)

    trust.statements.append(deny)
    assert not matches_oidc_claim(trust, claims)
    paths = find_attack_paths([role], [rule], [workflow])
    assert [(path.source, path.path_type) for path in paths] == [(role.id, "direct")]
    oracle = OracleGraph()
    oracle.build([role], [rule], [workflow])
    assert oracle.attack_edge_count().get("OIDC_TRUSTS", 0) == 0
    with GraphActor(":memory:") as actor:
        assert load_environment(actor, [role], [rule], [workflow])["oidc_trusts_edges"] == 0


@pytest.mark.parametrize("tail", ["", "}junk", ', "x": [}'])
def test_truncated_or_malformed_json_document_is_rejected(tmp_path: Path, tail: str) -> None:
    source = tmp_path / "cloudtrail.json"
    record = {"eventName": "GetObject", "userIdentity": {"userName": "worker"}}
    source.write_text('{"Records": [' + json.dumps(record) + "]" + tail)
    with pytest.raises(ValueError, match="Invalid telemetry JSON"):
        parse_usage_jsonl(source)


@pytest.mark.parametrize("record", [{}, {"unknown": "value"}])
def test_unrecognized_jsonl_telemetry_is_rejected(tmp_path: Path, record: dict) -> None:
    source = tmp_path / "usage.jsonl"
    source.write_text(json.dumps(record) + "\n")
    with pytest.raises(ValueError, match="line 1: Unrecognized telemetry object"):
        parse_usage_jsonl(source)


def test_usage_fifo_reads_stream_once(tmp_path: Path) -> None:
    fifo = tmp_path / "usage-pipe"
    os.mkfifo(fifo)
    payload = '{"principal_id":"worker","iam_calls":[["s3:GetObject","*"]]}\n'
    with ThreadPoolExecutor(max_workers=1) as pool:
        written = pool.submit(fifo.write_text, payload)
        usages = parse_usage_jsonl(fifo)
        assert written.result(timeout=5) == len(payload)
    assert [usage.iam_calls for usage in usages] == [[("s3:GetObject", "*")]]


def test_assumed_role_usage_does_not_cross_account_boundaries(tmp_path: Path) -> None:
    source = tmp_path / "cloudtrail.json"
    source.write_text(json.dumps({"Records": [{
        "eventSource": "s3.amazonaws.com", "eventName": "GetObject",
        "userIdentity": {"arn": "arn:aws:sts::999999999999:assumed-role/worker/session"},
    }]}))
    usages = parse_usage_jsonl(source)
    foreign_arn = "arn:aws:iam::999999999999:role/worker"
    assert usages[0].principal_or_workflow_id == foreign_arn
    local = IAMPrincipal(id="local", name="worker", kind="role",
                         arn="arn:aws:iam::123456789012:role/worker")
    with pytest.raises(ValueError, match=foreign_arn):
        normalize_usage_targets(usages, [local], [], strict=True)
    report = verify_cut(CutResult(), [local], [], usages, strict_usage_matching=True)
    assert report.verified is False
    assert report.broken_usages == [f"Usage could not be matched to a principal or workflow: {foreign_arn}"]

    remote = IAMPrincipal(id="remote", name="worker", kind="role",
                          arn="arn:aws:iam::999999999999:role/service/worker")
    normalized, _ = normalize_usage_targets(usages, [local, remote], [], strict=True)
    assert normalized[0].principal_or_workflow_id == remote.id


def test_verify_persisted_graph_enforces_observed_usage(tmp_path: Path) -> None:
    principal = IAMPrincipal(
        id="worker", name="worker", kind="user",
        inline_policies=[PolicyDocument(id="worker-policy", statements=[
            PolicyStatement(actions=["s3:GetObject", "s3:PutObject"], resources=["*"]),
            PolicyStatement(effect="Deny", actions=["s3:PutObject"], resources=["*"]),
        ])],
    )
    graph = tmp_path / "clean.rl"
    with GraphActor(str(graph)) as actor:
        load_environment(actor, [principal], [])

    usage = tmp_path / "usage.jsonl"
    usage.write_text('{"principal_id":"worker","action":"s3:PutObject"}\n')
    failed = runner.invoke(app, ["verify", str(graph), "--usage", str(usage)])
    assert failed.exit_code == 1, failed.output
    assert any("Broken usages" in line and "1 ❌" in line for line in failed.output.splitlines())
    assert "action=s3:PutObject" in failed.output

    usage.write_text('{"principal_id":"worker","action":"s3:GetObject"}\n')
    passed = runner.invoke(app, ["verify", str(graph), "--usage", str(usage)])
    assert passed.exit_code == 0, passed.output
    assert any("Broken usages" in line and "0 ✅" in line for line in passed.output.splitlines())

    old_graph = tmp_path / "legacy.rl"
    with GraphActor(str(old_graph)) as actor:
        actor.execute("CREATE (:Principal {id: 'worker'})")
        actor.commit()
    legacy = runner.invoke(app, ["verify", str(old_graph), "--usage", str(usage)])
    assert legacy.exit_code == 2, legacy.output
    assert "Graph lacks verification details" in legacy.output


def test_benchmark_counts_parsed_files_and_verifies_strict_baseline() -> None:
    result = bench_iam_vulnerable()
    assert result["tf_files"] == 45
    assert result["baseline_calls"] > 0
    assert result["baseline_rejected"] > 0
    assert result["unsatisfied_usages"] == result["broken_usages"] == 0
    assert result["post_cut_paths"] == 0
    assert result["verified"] is True


def test_incomplete_telemetry_fails_cut_and_verify(tmp_path: Path) -> None:
    target = tmp_path / "infra"
    target.mkdir()
    (target / "main.tf").write_text('resource "aws_iam_user" "runner" { name = "runner" }\n')
    usage = tmp_path / "usage.jsonl"
    for record, reason in [
        ({"eventName": "GetObject"}, "missing identity"),
        ({"eventName": "GetObject", "userIdentity": {"arn": " "}}, "missing identity"),
        ({"principal_id": "runner", "iam_calls": []}, "missing usage payload"),
    ]:
        usage.write_text("\n" + json.dumps(record) + "\n")
        message = f"Incomplete telemetry record at line 2: {reason}"
        with pytest.raises(ValueError, match=message):
            parse_usage_jsonl(usage)
        for command in ("cut", "verify"):
            result = runner.invoke(app, [command, str(target), "--usage", str(usage)])
            assert result.exit_code == 2, result.output
            assert message in result.output
            assert "usages preserved" not in result.output

    cloudtrail = tmp_path / "cloudtrail.json"
    cloudtrail.write_text('{"Records": [\n  {"eventName": "GetObject"}\n]}')
    with pytest.raises(ValueError, match="Incomplete telemetry record at line 2: missing identity"):
        parse_usage_jsonl(cloudtrail)


def test_static_role_account_inference_and_explicit_account_matching(tmp_path: Path) -> None:
    def event(account: str) -> dict:
        return {
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {"arn": f"arn:aws:sts::{account}:assumed-role/app-worker/session-1"},
            "resources": [{"ARN": "arn:aws:s3:::acme-data/*"}],
        }

    def app_worker(parsed):
        principals, _ = parsed
        return next(p for p in principals if p.name == "app-worker")

    source = REAL_SCAN / "infra" / "main.tf"
    assert app_worker(parse_terraform_file(source)).account_id_inferred
    configured = app_worker(parse_terraform_file(source, variables={"aws_account_id": "210987654321"}))
    assert configured.arn == "arn:aws:iam::210987654321:role/app-worker"
    assert not configured.account_id_inferred

    usage = tmp_path / "usage.jsonl"
    observation = json.dumps(event("210987654321")) + "\n"
    usage.write_text((REAL_SCAN / "usage" / "telemetry.jsonl").read_text() + observation)
    output = tmp_path / "patched"
    cut = runner.invoke(app, ["cut", str(REAL_SCAN), "--usage", str(usage), "--out-dir", str(output)])
    assert cut.exit_code == 0, cut.output
    usage.write_text(observation)

    verify_args = ["verify", str(output), "--usage", str(usage)]
    inferred = runner.invoke(app, verify_args)
    assert inferred.exit_code == 0, inferred.output
    assert "usages preserved" in inferred.output
    matching = runner.invoke(app, [*verify_args, "--account-id", "210987654321"])
    assert matching.exit_code == 0, matching.output
    mismatch = runner.invoke(app, [*verify_args, "--account-id", "123456789012"])
    assert mismatch.exit_code == 2, mismatch.output
    assert "Strict usage matching failed" in mismatch.output

    conflicting = json.dumps(event("999999999999")) + "\n"
    usage.write_text(observation + conflicting)
    ambiguous = runner.invoke(app, verify_args)
    assert ambiguous.exit_code == 2, ambiguous.output
    assert "Strict usage matching failed" in ambiguous.output

    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps({"planned_values": {"root_module": {"resources": [
        {
            "address": "aws_iam_role.app-worker", "type": "aws_iam_role",
            "values": {"name": "app-worker", "arn": "arn:aws:iam::123456789012:role/app-worker"},
        },
        {
            "address": "aws_iam_role_policy.read", "type": "aws_iam_role_policy",
            "values": {"role": "app-worker", "policy": {"Statement": [{
                "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::acme-data/*",
            }]}},
        },
    ]}}}))
    plan_args = ["verify", "--plan-json", str(plan_file), "--usage", str(usage)]
    usage.write_text(json.dumps(event("123456789012")) + "\n")
    same_account = runner.invoke(app, plan_args)
    assert same_account.exit_code == 0, same_account.output
    usage.write_text(conflicting)
    foreign_account = runner.invoke(app, [*plan_args, "--account-id", "999999999999"])
    assert foreign_account.exit_code == 2, foreign_account.output
    assert "Strict usage matching failed" in foreign_account.output
