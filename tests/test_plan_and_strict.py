from __future__ import annotations

import gzip
import json
from pathlib import Path

from typer.testing import CliRunner

from leastcut.cli import app
from leastcut.evaluator.iam_eval import evaluate_action
from leastcut.models import (
    EscalationPermission,
    EscalationRule,
    EvalRequest,
    IAMPrincipal,
    ObservedUsage,
    PolicyDocument,
    PolicyStatement,
)
from leastcut.parsers.terraform_plan_json import parse_terraform_plan_json
from leastcut.parsers.usage import parse_usage_jsonl
from leastcut.solver.diff import apply_all_cut_actions
from leastcut.solver.rollback_cut import compute_rollback_cut
from leastcut.solver.verify_cut import verify_cut
from tests.conftest import RULES_DIR

runner = CliRunner(env={"COLUMNS": "250"})


def _role_resource(address: str, name: str, arn: str) -> dict:
    return {
        "address": address,
        "mode": "managed",
        "type": "aws_iam_role",
        "name": "worker",
        "values": {
            "name": name,
            "arn": arn,
            "tags": {"team": "platform"},
            "permissions_boundary": "arn:aws:iam::123456789012:policy/boundary",
            "assume_role_policy": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                }],
            }),
        },
    }


def test_strict_cut_does_not_grant_previously_denied_usage() -> None:
    principal = IAMPrincipal(
        id="arn:aws:iam::123456789012:user/escalator",
        name="escalator",
        kind="user",
        attached_policies=[PolicyDocument(
            id="policy-escalation",
            statements=[PolicyStatement(
                effect="Allow",
                actions=["iam:CreatePolicyVersion"],
                resources=["*"],
            )],
        )],
    )
    rules = [EscalationRule(
        id="test-escalation",
        required_permissions=[EscalationPermission(permission="iam:CreatePolicyVersion")],
    )]
    usage = [ObservedUsage(
        principal_or_workflow_id=principal.id,
        iam_calls=[("s3:GetObject", "arn:aws:s3:::private-bucket/*")],
    )]

    cut = compute_rollback_cut([principal], rules, usage, strict=True)
    assert cut.unsatisfied_usages == [
        f"{principal.id}: s3:GetObject on arn:aws:s3:::private-bucket/* was denied before the cut"
    ]
    assert all(action.action_type == "add_deny" for action in cut.actions)
    assert not cut.modified_policies

    after, _ = apply_all_cut_actions([principal], [], cut.actions)
    decision = evaluate_action(
        after[0],
        EvalRequest(
            principal_id=principal.id,
            action="s3:GetObject",
            resource="arn:aws:s3:::private-bucket/object",
        ),
    )
    assert decision.allowed is False
    report = verify_cut(cut, [principal], rules, usage)
    assert report.verified is False
    assert report.broken_usages


def test_cut_cli_defaults_to_strict_and_refuses_ungranted_usage(tmp_path: Path) -> None:
    iam_snapshot = tmp_path / "iam.json"
    iam_snapshot.write_text(json.dumps({
        "UserDetailList": [{
            "UserName": "escalator",
            "Arn": "arn:aws:iam::123456789012:user/escalator",
            "UserPolicyList": [{
                "PolicyName": "escalation",
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": ["iam:CreatePolicyVersion"],
                        "Resource": "*",
                    }],
                },
            }],
        }],
    }), encoding="utf-8")
    usage = tmp_path / "usage.jsonl"
    usage.write_text(json.dumps({
        "principal_id": "escalator",
        "action": "s3:GetObject",
        "resource": "arn:aws:s3:::private/*",
    }) + "\n", encoding="utf-8")
    output = tmp_path / "out"

    result = runner.invoke(app, [
        "cut", "--iam-json", str(iam_snapshot), "--usage", str(usage),
        "--rules-dir", str(RULES_DIR), "--out-dir", str(output),
    ])

    assert result.exit_code == 1, result.output
    assert "Strict mode" in result.output and "enabled" in result.output
    assert "was denied before the cut" in result.output
    assert "refusing to write patched files" in result.output
    assert not output.exists()


def test_plan_parser_walks_nested_resolved_resources(tmp_path: Path) -> None:
    role_arn = "arn:aws:iam::123456789012:role/worker-alice"
    policy_arn = "arn:aws:iam::123456789012:policy/read-artifacts"
    plan = {
        "planned_values": {
            "root_module": {
                "resources": [{
                    "address": "aws_iam_policy.read",
                    "mode": "managed",
                    "type": "aws_iam_policy",
                    "name": "read",
                    "values": {
                        "name": "read-artifacts",
                        "arn": policy_arn,
                        "policy": json.dumps({
                            "Version": "2012-10-17",
                            "Statement": [{
                                "Effect": "Allow",
                                "Action": ["s3:GetObject"],
                                "Resource": "arn:aws:s3:::artifacts/*",
                            }],
                        }),
                    },
                }],
                "child_modules": [{
                    "address": "module.workers",
                    "resources": [
                        _role_resource(
                            'module.workers.aws_iam_role.worker["alice"]',
                            "worker-alice",
                            role_arn,
                        ),
                        {
                            "address": 'module.workers.aws_iam_role_policy_attachment.read["alice"]',
                            "mode": "managed",
                            "type": "aws_iam_role_policy_attachment",
                            "values": {"role": "worker-alice", "policy_arn": policy_arn},
                        },
                        {
                            "address": 'module.workers.module.inline.aws_iam_role_policy.extra["alice"]',
                            "mode": "managed",
                            "type": "aws_iam_role_policy",
                            "values": {
                                "role": "worker-alice",
                                "name": "extra",
                                "policy": json.dumps({
                                    "Statement": [{"Effect": "Allow", "Action": "logs:PutLogEvents", "Resource": "*"}],
                                }),
                            },
                        },
                    ],
                    "child_modules": [{
                        "address": "module.workers.module.nested",
                        "resources": [
                            _role_resource(
                                'module.workers.module.nested.aws_iam_user.reader[0]',
                                "reader-0",
                                "arn:aws:iam::123456789012:user/reader-0",
                            ) | {"type": "aws_iam_user"},
                        ],
                    }],
                }],
            },
        },
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")

    principals, policies = parse_terraform_plan_json(path)

    role = next(p for p in principals if p.name == "worker-alice")
    assert role.arn == role_arn
    assert role.tags == {"team": "platform"}
    assert role.assume_role_policy is not None
    assert role.assume_role_policy.statements[0].principals["AWS"] == [
        "arn:aws:iam::123456789012:root"
    ]
    assert role.permissions_boundary is not None
    assert role.permissions_boundary.arn.endswith(":policy/boundary")
    assert [policy.name for policy in role.attached_policies] == ["read-artifacts"]
    assert role.inline_policies[0].statements[0].actions == ["logs:PutLogEvents"]
    assert any(policy.arn == policy_arn for policy in policies)
    assert any(principal.kind == "user" and principal.name == "reader-0" for principal in principals)

    scan = runner.invoke(app, ["scan", "--plan-json", str(path), "--rules-dir", str(RULES_DIR)])
    cut = runner.invoke(app, ["cut", "--plan-json", str(path), "--rules-dir", str(RULES_DIR)])
    verify = runner.invoke(app, ["verify", "--plan-json", str(path), "--rules-dir", str(RULES_DIR)])
    assert scan.exit_code == 0, scan.output
    assert "Principal" in scan.output
    assert cut.exit_code == 0, cut.output
    assert "Strict mode" in cut.output and "enabled" in cut.output
    assert verify.exit_code == 0, verify.output


def test_bulk_scan_reports_multiple_projects_and_json(tmp_path: Path) -> None:
    root = tmp_path / "projects"
    first = root / "repo-plan"
    second = root / "repo-hcl"
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    (first / "plan.json").write_text(json.dumps({
        "planned_values": {"root_module": {"resources": [
            _role_resource("aws_iam_role.worker", "worker", "arn:aws:iam::123456789012:role/worker")
        ]}},
    }), encoding="utf-8")
    (second / "main.tf").write_text(
        'resource "aws_iam_role" "worker" { name = "worker-hcl" }\n',
        encoding="utf-8",
    )
    json_out = tmp_path / "reports" / "bulk.json"

    result = runner.invoke(app, [
        "bulk-scan", str(root), "--rules-dir", str(RULES_DIR), "--json-out", str(json_out),
    ])

    assert result.exit_code == 0, result.output
    assert "repo-plan" in result.output and "repo-hcl" in result.output
    rows = json.loads(json_out.read_text(encoding="utf-8"))
    assert {row["repo"] for row in rows} == {"repo-plan", "repo-hcl"}
    assert {row["principals"] for row in rows} == {1}


def test_bulk_scan_does_not_treat_container_with_gh_aw_repo_as_one_project(
    tmp_path: Path,
) -> None:
    root = tmp_path / "public-repos"
    gh_aw = root / "gh-aw"
    cloudgoat = root / "cloudgoat"
    workflow_dir = gh_aw / ".github" / "workflows"
    workflow_dir.mkdir(parents=True)
    (gh_aw / ".git").mkdir()
    (workflow_dir / "triage.md").write_text(
        "---\nname: triage\non: push\ntools:\n  github:\n    toolsets: [issues]\n---\n",
        encoding="utf-8",
    )
    cloudgoat.mkdir(parents=True)
    (cloudgoat / ".git").mkdir()
    (cloudgoat / "main.tf").write_text(
        'resource "aws_iam_role" "worker" { name = "worker" }\n',
        encoding="utf-8",
    )
    json_out = tmp_path / "bulk.json"

    result = runner.invoke(app, [
        "bulk-scan", str(root), "--rules-dir", str(RULES_DIR),
        "--json-out", str(json_out),
    ])

    assert result.exit_code == 0, result.output
    rows = {row["repo"]: row for row in json.loads(json_out.read_text(encoding="utf-8"))}
    assert set(rows) == {"gh-aw", "cloudgoat"}
    assert rows["gh-aw"]["workflows"] == 1
    assert rows["cloudgoat"]["principals"] == 1


def test_usage_parser_streams_compressed_jsonl_and_cloudtrail_json(tmp_path: Path) -> None:
    jsonl_gz = tmp_path / "usage.jsonl.gz"
    with gzip.open(jsonl_gz, "wt", encoding="utf-8") as stream:
        stream.write(json.dumps({"principal_id": "p1", "action": "s3:GetObject", "resource": "arn:aws:s3:::b/*"}) + "\n")
        stream.write(json.dumps({"workflow_id": "wf1", "tool_name": "issues", "domain": "api.github.com"}) + "\n")
        stream.write(json.dumps({"actor": "p1", "action": "s3:ListBucket", "resource": "arn:aws:s3:::b"}) + "\n")
    parsed_lines = parse_usage_jsonl(jsonl_gz)
    by_id = {usage.principal_or_workflow_id: usage for usage in parsed_lines}
    assert set(by_id["p1"].iam_calls) == {
        ("s3:GetObject", "arn:aws:s3:::b/*"),
        ("s3:ListBucket", "arn:aws:s3:::b"),
    }
    assert by_id["wf1"].tools_used == ["issues"]

    cloudtrail_gz = tmp_path / "cloudtrail.json.gz"
    with gzip.open(cloudtrail_gz, "wt", encoding="utf-8") as stream:
        stream.write(json.dumps({"Records": [
            {"eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"arn": "arn:aws:iam::123456789012:user/p2"}, "resources": [{"ARN": "arn:aws:s3:::b/object"}]},
            {"eventSource": "s3.amazonaws.com", "eventName": "ListBucket", "userIdentity": {"arn": "arn:aws:iam::123456789012:user/p2"}, "resources": [{"ARN": "arn:aws:s3:::b"}]},
        ]}),
        )
    parsed_cloudtrail = parse_usage_jsonl(cloudtrail_gz)
    assert len(parsed_cloudtrail) == 1
    assert set(parsed_cloudtrail[0].iam_calls) == {
        ("s3:GetObject", "arn:aws:s3:::b/object"),
        ("s3:ListBucket", "arn:aws:s3:::b"),
    }
