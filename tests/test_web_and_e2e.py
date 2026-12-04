"""
test_web_and_e2e.py — Milestone 6: web explorer + multi-plane E2E tests.

Covers:
  - FastAPI endpoints (/, /api/health, /api/graph before/after, /api/patches)
    backed by the real data/real_scan/ bundle.
  - End-to-end `leastcut cut` → patched files → `leastcut verify` cycle.
  - DOM XSS safety of the served static UI sources.
"""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from leastcut.cli import app
from leastcut.models import CutAction, CutResult
from leastcut.solver.patchgen import generate_patches
from leastcut.web.server import create_app
from tests.conftest import RULES_DIR

REAL_SCAN = RULES_DIR.parent.parent.parent / "data" / "real_scan"
INFRA = REAL_SCAN / "infra"
WORKFLOWS = REAL_SCAN / "workflows"
USAGE = REAL_SCAN / "usage" / "telemetry.jsonl"

runner = CliRunner(env={"COLUMNS": "250"})


def _client(tmp_db: str = ":memory:") -> TestClient:
    web_app = create_app(
        tf_dir=str(INFRA),
        ghaw_dir=str(WORKFLOWS),
        rules_dir=str(RULES_DIR),
        usage=str(USAGE),
        db=tmp_db,
    )
    return TestClient(web_app)


# ===========================================================================
# Web API
# ===========================================================================


class TestWebAPI:
    def test_index_served(self) -> None:
        with _client() as client:
            r = client.get("/")
            assert r.status_code == 200
            assert "LeastCut" in r.text
            assert "graph" in r.text

    def test_local_assets_served(self) -> None:
        with _client() as client:
            css = client.get("/styles.css")
            js = client.get("/app.js")
            assert css.status_code == 200
            assert "text/css" in css.headers["content-type"]
            assert "--paper" in css.text
            assert js.status_code == 200
            assert "javascript" in js.headers["content-type"]
            assert "textContent" in js.text

    def test_invalid_graph_mode_is_rejected(self) -> None:
        with _client() as client:
            assert client.get("/api/graph?mode=sideways").status_code == 422

    def test_empty_source_state_is_explicit(self) -> None:
        with TestClient(create_app(rules_dir=str(RULES_DIR))) as client:
            data = client.get("/api/graph").json()
            assert data["summary"]["principals"] == 0
            assert data["summary"]["workflows"] == 0

    def test_health(self) -> None:
        with _client() as client:
            r = client.get("/api/health")
            assert r.status_code == 200
            assert r.json() == {"status": "ok"}

    def test_graph_before(self) -> None:
        with _client() as client:
            r = client.get("/api/graph?mode=before")
            assert r.status_code == 200
            data = r.json()
            assert data["mode"] == "before"
            # Multi-plane findings pre-cut
            assert data["summary"]["pre_cut_paths"] > 0
            assert data["summary"]["finops_findings"] >= 1
            assert data["verification"]["verified"] is True
            # Nodes across all four labels
            labels = {n["label"] for n in data["nodes"]}
            assert {"Workflow", "Principal", "Policy", "Rule"} <= labels
            # Attack edges present pre-cut
            types = {e["edge_type"] for e in data["edges"]}
            assert "CAN_ESCALATE" in types
            assert "OIDC_TRUSTS" in types
            assert "OBSERVED_USAGE" in types
            # The cross-plane chain workflow → role → rule exists
            cross = [p for p in data["attack_paths"] if p["path_type"] == "cross-plane"]
            assert cross, "pre-cut OIDC cross-plane path must exist"

    def test_graph_after(self) -> None:
        with _client() as client:
            before = client.get("/api/graph?mode=before").json()
            after = client.get("/api/graph?mode=after").json()
            assert after["mode"] == "after"
            # The cut severs everything
            assert after["summary"]["post_cut_paths"] == 0
            assert after["attack_paths"] == []
            # CUT_REMOVED edges record what the cut severed
            types = {e["edge_type"] for e in after["edges"]}
            assert "CUT_REMOVED" in types
            assert "CAN_ESCALATE" not in types
            # Preserved usage edges survive the cut
            assert "OBSERVED_USAGE" in types
            # Verification + summary numbers consistent
            assert before["summary"]["pre_cut_paths"] > 0
            assert after["verification"]["verified"] is True
            assert after["summary"]["broken_usages"] == 0

    def test_graph_after_cut_actions_and_summary(self) -> None:
        with _client() as client:
            data = client.get("/api/graph?mode=after").json()
            action_types = {a["type"] for a in data["cut_actions"]}
            # The real_scan scenario yields policy replacements, workflow
            # trims, and the FinOps owner tag.
            assert "replace_policy" in action_types
            assert "trim_toolset" in action_types
            assert "trim_domain" in action_types
            assert "add_owner_tag" in action_types

    def test_patches_endpoint(self) -> None:
        with _client() as client:
            r = client.get("/api/patches")
            assert r.status_code == 200
            data = r.json()
            names = {p["name"] for p in data["patches"]}
            assert "main.tf" in names
            assert "ci-triage.md" in names
            pr = data["pr_markdown"]
            assert "Blast-Radius Summary" in pr
            assert "FinOps" in pr
            # Patch contents: owner tag present in the .tf patch
            tf_patch = next(p for p in data["patches"] if p["name"] == "main.tf")
            assert "ai-platform@acme.example" in tf_patch["text"]
            # Workflow trim in the .md patch
            md_patch = next(p for p in data["patches"] if p["name"] == "ci-triage.md")
            assert "analytics.example.com" not in md_patch["text"] or (
                "toolsets" in md_patch["text"]
            )

    def test_api_is_xss_safe_json(self) -> None:
        # All string payloads must round-trip as JSON without raw markup
        with _client() as client:
            data = client.get("/api/graph?mode=before").json()
            for n in data["nodes"]:
                assert isinstance(n["id"], str)
                assert "<script" not in n["id"].lower()
            for p in data["attack_paths"]:
                assert "<script" not in json.dumps(p).lower()


# ===========================================================================
# Static UI XSS safety
# ===========================================================================


class TestUISafety:
    def test_owner_tag_patch_escapes_hcl_interpolation(self) -> None:
        source = Path("main.tf")
        original = (
            'resource "aws_iam_role" "ai" {\n'
            '  tags = {\n'
            '    owner = "old@example.com"\n'
            '    team = "platform"\n'
            '  }\n'
            '}\n'
        )
        injected = '${file("/tmp/secret")}@example.com'
        cut = CutResult(
            actions=[CutAction(
                action_type="add_owner_tag",
                target_id="ai",
                details={"owner": injected},
            )],
            total_cost=0.0,
        )

        patched = generate_patches(cut, {source: original})[source]

        assert '$${file(\\"/tmp/secret\\")}@example.com' in patched
        assert 'owner = "${file(' not in patched
        assert 'owner = "old@example.com"' not in patched
        assert 'team = "platform"' in patched

    def test_app_js_uses_safe_dom_apis(self) -> None:
        web_dir = REAL_SCAN.parent.parent / "web"
        js = (web_dir / "app.js").read_text()
        css = (web_dir / "styles.css").read_text()
        # No raw innerHTML with untrusted data — every use must be a
        # pure clear (assigning the empty string).
        unsafe = [
            line.strip()
            for line in js.splitlines()
            if not line.strip().startswith(("*", "//", "/*"))
            and "innerHTML" in line
            and 'innerHTML = "";' not in line
        ]
        assert not unsafe, f"unsafe innerHTML uses: {unsafe}"
        assert ".textContent" in js
        assert "ArrowRight" in js and "Home" in js
        assert ".node:focus-visible .node-shape" in css
        assert "No source data loaded" in js
        assert '"n/a"' in js
        import re

        palette = re.findall(
            r"^\s+--(?:paper|ink|slate|crimson|verdigris|amber):\s+(#[0-9a-fA-F]{6});",
            css,
            re.MULTILINE,
        )
        assert len(palette) == 6
        # No eval / remote scripts (the SVG namespace is not a URL fetch)
        assert "eval(" not in js
        assert not re.search(r"https?://(?!www\.w3\.org)", js)

    def test_index_has_no_remote_assets(self) -> None:
        web_dir = REAL_SCAN.parent.parent / "web"
        html = (web_dir / "index.html").read_text()
        import re

        # No remote script/stylesheet/link references (xmlns is fine)
        assert not re.search(r'(src|href)="https?://', html)
        assert "<script src=" in html  # only the local app.js


# ===========================================================================
# End-to-end: leastcut cut → verify on data/real_scan
# ===========================================================================


class TestEndToEndScenario:
    def test_cut_verify_cycle(self, tmp_path: Path) -> None:
        out_dir = tmp_path / "out"
        pr_md = tmp_path / "pr.md"

        # 1. cut
        result = runner.invoke(
            app,
            [
                "cut",
                "--no-strict",  # preserve the legacy policy-replacement patch fixture
                "--tf-dir", str(INFRA),
                "--ghaw-dir", str(WORKFLOWS),
                "--rules-dir", str(RULES_DIR),
                "--usage", str(USAGE),
                "--out-dir", str(out_dir),
                "--pr-md", str(pr_md),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "verified" in result.output

        # 2. patched files written
        patched_tf = out_dir / "main.tf"
        patched_md = out_dir / "ci-triage.md"
        assert patched_tf.exists()
        assert patched_md.exists()

        # 3. owner tag added to the ai-agent role
        tf_text = patched_tf.read_text()
        assert "ai-platform@acme.example" in tf_text
        ai_block = tf_text.split('resource "aws_iam_role" "ai-agent"')[1].split("\n}")[0]
        assert 'owner = "ai-platform@acme.example"' in ai_block

        # 4. escalation permissions removed from the patched policy
        pol_block = tf_text.split(
            'resource "aws_iam_policy" "ai-agent-policy"'
        )[1].split("\n}")[0]
        assert "lambda:CreateFunction" not in pol_block
        assert "iam:PassRole" not in pol_block
        assert "bedrock:InvokeModel" in pol_block  # legit usage preserved

        # 5. unused toolsets/domains trimmed in the workflow
        md_text = patched_md.read_text()
        assert "analytics.example.com" not in md_text
        assert "api.github.com" in md_text
        # toolsets trimmed to the observed 'issues' only
        assert "default" not in md_text.split("toolsets:")[1].split("bash:")[0]

        # 6. verify: exit 0, 0 escalations, owner tags present
        result = runner.invoke(
            app,
            [
                "verify", str(out_dir),
                "--rules-dir", str(RULES_DIR),
                "--usage", str(USAGE),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "0 escalations" in result.output
        assert "owner tags" in result.output

        # 7. PR markdown documents the whole story
        pr_text = pr_md.read_text()
        assert "Blast-Radius Summary" in pr_text
        assert "ai-platform@acme.example" in pr_text
        assert "Escalations Severed" in pr_text
        assert "lambda-001" in pr_text or "iam-001" in pr_text
        # No synthesized grants in this scenario: all observed usage was
        # already covered by the original policies.
        assert "None. No usage was synthesized" in pr_text

    def test_verify_fails_on_unpatched_real_scan(self) -> None:
        result = runner.invoke(
            app,
            ["verify", str(INFRA), "--rules-dir", str(RULES_DIR)],
        )
        assert result.exit_code == 1

    def test_serve_command_help(self) -> None:
        result = runner.invoke(app, ["serve", "--help"])
        assert result.exit_code == 0
        assert "--port" in result.output
        assert "--host" in result.output
        assert "--db" in result.output
