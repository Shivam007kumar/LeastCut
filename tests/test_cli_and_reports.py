"""
test_cli_and_reports.py — Milestone 5: CLI + reporting tests.

Covers:
  - render_pr_markdown on real scan/cut data
  - render_html_report incl. XSS escaping verification
  - all 4 CLI commands (scan / cut / verify / audit) via typer.testing.CliRunner
    against real data/ fixtures and tmp_path (incl. --db persistence and
    --out-dir patch verification)
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from leastcut.cli import app
from leastcut.graph.actor import GraphActor
from leastcut.graph.loader import load_environment
from leastcut.graph.schema import init_schema
from leastcut.models import (
    IAMPrincipal,
    ObservedUsage,
    PolicyDocument,
    PolicyStatement,
    WorkflowSpec,
)
from leastcut.parsers.rules import load_pathfinding_rules
from leastcut.parsers.terraform_hcl import parse_terraform_dir
from leastcut.report.html_report import render_html_report
from leastcut.report.pr_markdown import render_pr_markdown
from leastcut.solver.pathfinder import find_attack_paths
from leastcut.solver.rollback_cut import compute_rollback_cut
from leastcut.solver.verify_cut import verify_cut
from tests.conftest import (
    GHAW_SAMPLES_DIR,
    RULES_DIR,
    TOOL_TESTING_DIR,
)

runner = CliRunner(env={"COLUMNS": "250"})
EVIL = "<script>alert(1)</script>"


def _usage_file(tmp_path: Path, principal_id: str) -> Path:
    path = tmp_path / "usage.jsonl"
    path.write_text(
        json.dumps(
            {"principal_id": principal_id, "action": "s3:GetObject", "resource": "*"}
        )
        + "\n"
    )
    return path


def _load_tool_testing() -> tuple:
    return parse_terraform_dir(
        TOOL_TESTING_DIR,
        variables={"aws_assume_role_arn": "arn:aws:iam::123456789012:role/attacker"},
    )


# ===========================================================================
# render_pr_markdown
# ===========================================================================


class TestPRMarkdown:
    def _pipeline(self, usage_action: str = "s3:GetObject"):
        principals, _ = _load_tool_testing()
        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")
        usage = [
            ObservedUsage(
                principal_or_workflow_id=p.id,
                iam_calls=[(usage_action, "arn:aws:s3:::legitimate-bucket/*")],
            )
            for p in principals
        ]
        paths = find_attack_paths(principals, rules, now_iso="2026-12-03T00:00:00Z")
        cut = compute_rollback_cut(principals, rules, usage)
        report = verify_cut(cut, principals, rules, usage)
        return principals, rules, usage, paths, cut, report

    def test_markdown_sections_present(self) -> None:
        principals, rules, usage, paths, cut, report = self._pipeline()
        md = render_pr_markdown(
            principals, rules, None, usage,
            cut=cut, report=report, attack_paths=paths,
        )
        assert "Blast-Radius Summary" in md
        assert "Cloud IAM Escalations Severed" in md
        assert "FinOps & AI Governance" in md
        assert "Safety Warnings" in md
        # The tool-testing fixtures trigger iam-001 (fn2/fn3)
        assert "iam-001" in md
        # Blast-radius numbers
        assert str(len(principals)) in md
        assert str(len(paths)) in md

    def test_markdown_flags_synthesized_grants(self) -> None:
        principals, rules, usage, paths, cut, report = self._pipeline()
        md = render_pr_markdown(
            principals, rules, None, usage,
            cut=cut, report=report, attack_paths=paths,
        )
        # The fixtures' originals do not allow s3:GetObject — the rollback
        # grants it, so the synthesized-grants warning must appear.
        assert "Synthesized grants" in md

    def test_markdown_warns_on_unverified_cut(self) -> None:
        principals, rules, usage, paths, _cut, _report = self._pipeline()
        # Tamper: drop all actions
        from leastcut.models import CutResult

        empty = CutResult(
            actions=[], total_cost=0.0,
            modified_policies=[], modified_workflows=[], patches={},
        )
        bad_report = verify_cut(empty, principals, rules, usage)
        assert bad_report.verified is False
        md = render_pr_markdown(
            principals, rules, None, usage,
            cut=empty, report=bad_report, attack_paths=paths,
        )
        assert "NOT verified" in md

    def test_markdown_escapes_untrusted_names(self) -> None:
        principal = IAMPrincipal(
            id=f"p-evil{EVIL}`\n## injected heading\n| cell |", name=f"evil{EVIL}", kind="user",
            arn="arn:aws:iam::123456789012:user/evil",
            attached_policies=[PolicyDocument(
                id="pol-e", name="E",
                statements=[PolicyStatement(
                    effect="Allow", actions=["iam:CreatePolicyVersion"],
                    resources=["arn:aws:iam::123456789012:policy/*"],
                )],
            )],
        )
        usage = [ObservedUsage(
            principal_or_workflow_id=principal.id,
            iam_calls=[("s3:GetObject", "arn:aws:s3:::b/*")],
        )]
        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")
        paths = find_attack_paths([principal], rules, now_iso="2026-12-03T00:00:00Z")
        cut = compute_rollback_cut([principal], rules, usage)
        report = verify_cut(cut, [principal], rules, usage)
        wf = WorkflowSpec(
            id=f"wf-evil{EVIL}", name="Evil",
            toolsets=["default", "actions"],
            network_allowed=["api.github.com", f"evil{EVIL}.com"],
        )
        md = render_pr_markdown(
            [principal], rules, [wf], usage,
            cut=cut, report=report, attack_paths=paths,
        )
        assert EVIL not in md, "raw <script> leaked into PR markdown"
        assert "&lt;script&gt;" in md
        assert "\n## injected heading\n" not in md


# ===========================================================================
# render_html_report (incl. XSS)
# ===========================================================================


class TestHTMLReport:
    def _data(self):
        principal = IAMPrincipal(
            id=f"p-evil{EVIL}", name=f"evil{EVIL}", kind="user",
            arn="arn:aws:iam::123456789012:user/evil",
            attached_policies=[PolicyDocument(
                id="pol-e", name="E",
                statements=[PolicyStatement(
                    effect="Allow", actions=["iam:CreatePolicyVersion"],
                    resources=["arn:aws:iam::123456789012:policy/*"],
                )],
            )],
        )
        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")
        usage = [ObservedUsage(
            principal_or_workflow_id=principal.id,
            iam_calls=[("s3:GetObject", "arn:aws:s3:::b/*")],
        )]
        wf = WorkflowSpec(
            id=f"wf-evil{EVIL}", name="Evil",
            toolsets=["default", "actions"],
            network_allowed=["api.github.com", "evil.example.com"],
            id_token_write=True,
        )
        paths = find_attack_paths(
            [principal], rules, [wf], now_iso="2026-12-03T00:00:00Z"
        )
        cut = compute_rollback_cut([principal], rules, usage, [wf])
        report = verify_cut(cut, [principal], rules, usage, original_workflows=[wf])
        return [principal], rules, [wf], usage, paths, cut, report

    def test_html_structure_and_payload(self) -> None:
        principals, rules, wfs, usage, paths, cut, report = self._data()
        html = render_html_report(
            principals, rules, wfs, usage,
            cut=cut, report=report, attack_paths=paths,
        )
        assert html.startswith("<!DOCTYPE html>")
        assert "Blast" in html or "Principals" in html
        assert "leastcut-graph-payload" in html
        # Embedded JSON payload parses
        import re as _re

        m = _re.search(
            r'<script id="leastcut-graph-payload" type="application/json">(.*?)</script>',
            html,
            _re.DOTALL,
        )
        assert m is not None
        payload = json.loads(m.group(1))
        assert payload["summary"]["principals"] == 1
        assert payload["summary"]["attack_paths"] == len(paths)
        assert payload["edges"]

    def test_html_escapes_xss(self) -> None:
        principals, rules, wfs, usage, paths, cut, report = self._data()
        assert report.verified is True
        html = render_html_report(
            principals, rules, wfs, usage,
            cut=cut, report=report, attack_paths=paths,
        )
        assert EVIL not in html, "raw <script>alert(1)</script> leaked into HTML"
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html

    def test_html_unverified_banner(self) -> None:
        principals, rules, wfs, usage, paths, _cut, _report = self._data()
        from leastcut.models import CutResult

        empty = CutResult(actions=[], total_cost=0.0, patches={})
        bad = verify_cut(empty, principals, rules, usage)
        html = render_html_report(
            principals, rules, wfs, usage,
            cut=empty, report=bad, attack_paths=paths,
        )
        assert "NOT verified" in html


# ===========================================================================
# CLI: leastcut scan
# ===========================================================================


class TestCLIScan:
    def test_scan_reports_findings(self) -> None:
        result = runner.invoke(
            app,
            [
                "scan",
                "--tf-dir", str(TOOL_TESTING_DIR),
                "--rules-dir", str(RULES_DIR),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "Findings detected" in result.output
        assert "Active IAM Escalations" in result.output
        assert "iam-001" in result.output

    def test_scan_fail_on_findings(self) -> None:
        result = runner.invoke(
            app,
            [
                "scan",
                "--tf-dir", str(TOOL_TESTING_DIR),
                "--rules-dir", str(RULES_DIR),
                "--fail-on-findings",
            ],
        )
        assert result.exit_code == 1

    def test_scan_db_persists(self, tmp_path: Path) -> None:
        rl = tmp_path / "test.rl"
        result = runner.invoke(
            app,
            [
                "scan",
                "--tf-dir", str(TOOL_TESTING_DIR),
                "--rules-dir", str(RULES_DIR),
                "--db", str(rl),
            ],
        )
        assert result.exit_code == 0, result.output
        assert rl.exists(), "--db must persist the .rl graph file"
        # The persisted graph is queryable and non-empty
        with GraphActor(str(rl)) as actor:
            from leastcut.graph.queries import query_node_counts

            counts = query_node_counts(actor)
        assert counts.get("Principal", 0) > 0
        assert counts.get("Rule", 0) >= 58


# ===========================================================================
# CLI: leastcut cut
# ===========================================================================


class TestCLICut:
    def test_cut_writes_outputs_and_verify_passes(self, tmp_path: Path) -> None:
        principals, _ = _load_tool_testing()
        fn2_user = next(
            p for p in principals if "fn2-exploitableResourceConstraint-user" in p.id
        )
        usage_path = _usage_file(tmp_path, fn2_user.id)
        out_dir = tmp_path / "out"
        pr_md = tmp_path / "pr.md"
        html_path = tmp_path / "report.html"

        result = runner.invoke(
            app,
            [
                "cut",
                "--no-strict",  # legacy synthetic fixture observes an ungranted S3 call
                "--tf-dir", str(TOOL_TESTING_DIR),
                "--rules-dir", str(RULES_DIR),
                "--usage", str(usage_path),
                "--out-dir", str(out_dir),
                "--pr-md", str(pr_md),
                "--html", str(html_path),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "verified" in result.output
        assert pr_md.exists() and pr_md.stat().st_size > 0
        assert html_path.exists() and html_path.stat().st_size > 0
        patched = list(out_dir.glob("*.tf"))
        assert patched, "at least one patched .tf must be written"
        assert all(p.read_text().strip() for p in patched)

        # Re-parse the patched directory: 0 escalations
        reparsed, _ = parse_terraform_dir(
            out_dir,
            variables={"aws_assume_role_arn": "arn:aws:iam::123456789012:role/attacker"},
        )
        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")
        from leastcut.evaluator.iam_eval import find_principal_escalations

        for p in reparsed:
            escs = find_principal_escalations(
                p, rules, now_iso="2026-12-03T00:00:00Z"
            )
            assert escs == [], (
                f"Patched principal {p.id} still escalates: {[r.id for r in escs]}"
            )

    def test_verify_out_dir(self, tmp_path: Path) -> None:
        principals, _ = _load_tool_testing()
        fn2_user = next(
            p for p in principals if "fn2-exploitableResourceConstraint-user" in p.id
        )
        usage_path = _usage_file(tmp_path, fn2_user.id)
        out_dir = tmp_path / "out"
        result = runner.invoke(
            app,
            [
                "cut",
                "--no-strict",  # legacy synthetic fixture observes an ungranted S3 call
                "--tf-dir", str(TOOL_TESTING_DIR),
                "--rules-dir", str(RULES_DIR),
                "--usage", str(usage_path),
                "--out-dir", str(out_dir),
            ],
        )
        assert result.exit_code == 0, result.output

        result = runner.invoke(
            app,
            [
                "verify", str(out_dir),
                "--rules-dir", str(RULES_DIR),
                "--usage", str(usage_path),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "0 escalations" in result.output

    def test_verify_rl_graph(self, tmp_path: Path) -> None:
        # Build a clean .rl graph (no escalations)
        clean = IAMPrincipal(
            id="p-clean", name="clean", kind="user",
            arn="arn:aws:iam::123456789012:user/clean",
            attached_policies=[PolicyDocument(
                id="pol-clean", name="C",
                statements=[PolicyStatement(
                    effect="Allow", actions=["s3:GetObject"],
                    resources=["arn:aws:s3:::my-bucket/*"],
                )],
            )],
        )
        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")
        rl = tmp_path / "clean.rl"
        with GraphActor(str(rl)) as actor:
            init_schema(actor)
            load_environment(actor, [clean], rules)

        result = runner.invoke(app, ["verify", str(rl), "--rules-dir", str(RULES_DIR)])
        assert result.exit_code == 0, result.output
        assert "0 escalation paths" in result.output

    def test_verify_fails_on_escalating_dir(self) -> None:
        # The unpatched tool-testing dir still escalates
        result = runner.invoke(
            app,
            ["verify", str(TOOL_TESTING_DIR), "--rules-dir", str(RULES_DIR)],
        )
        assert result.exit_code == 1


# ===========================================================================
# CLI: leastcut audit
# ===========================================================================


class TestCLIAudit:
    def test_audit_reports_ghaw_findings(self) -> None:
        result = runner.invoke(
            app,
            [
                "audit",
                "--ghaw-dir", str(GHAW_SAMPLES_DIR),
                "--rules-dir", str(RULES_DIR),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "gh-aw Workflow Audit" in result.output
        # 15 workflows parsed
        assert "agent-job-health" in result.output
        # Unpinned actions table renders
        assert "Unpinned Actions" in result.output

    def test_audit_fail_on_findings(self) -> None:
        result = runner.invoke(
            app,
            [
                "audit",
                "--ghaw-dir", str(GHAW_SAMPLES_DIR),
                "--rules-dir", str(RULES_DIR),
                "--fail-on-findings",
            ],
        )
        assert result.exit_code == 1

    def test_audit_with_tf(self) -> None:
        result = runner.invoke(
            app,
            [
                "audit",
                "--ghaw-dir", str(GHAW_SAMPLES_DIR),
                "--tf-dir", str(TOOL_TESTING_DIR),
                "--rules-dir", str(RULES_DIR),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "gh-aw Workflow Audit" in result.output
        # TF principals feed the FinOps owner-tag audit (fp2 wildcard policy)
        assert "fp2-allow-and-deny-multiple-policies-user" in result.output
        assert "Audit findings detected" in result.output
