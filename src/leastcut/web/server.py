"""
LeastCut interactive web explorer — FastAPI backend.

create_app(...) builds a fully offline (zero-CDN) server that:
  - loads the real pipeline (parsers → evaluator → solver) at startup,
  - computes the before/after cut states once,
  - opens ONE GraphActor on startup when --db points at a .rl file and
    closes it cleanly on shutdown (respecting single-writer locking),
  - serves /api/graph?mode=before|after, /api/patches, /api/health and
    the static vanilla-JS UI from web/.

All data crossing the API is plain JSON; the UI renders everything via
textContent / safe DOM APIs (see web/app.js).
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse

from leastcut.evaluator.iam_eval import _statement_allows
from leastcut.evaluator.states import can_assume_role
from leastcut.graph.actor import GraphActor
from leastcut.graph.loader import load_environment
from leastcut.graph.schema import init_schema
from leastcut.models import (
    IAMPrincipal,
    ObservedUsage,
    PolicyDocument,
    WorkflowSpec,
)
from leastcut.parsers.ghaw_md import parse_ghaw_markdown
from leastcut.parsers.rules import load_pathfinding_rules
from leastcut.parsers.terraform_hcl import parse_terraform_dir
from leastcut.parsers.terraform_plan_json import parse_terraform_plan_json
from leastcut.parsers.usage import parse_usage_jsonl
from leastcut.report.pr_markdown import render_pr_markdown
from leastcut.solver.diff import apply_all_cut_actions
from leastcut.solver.patchgen import generate_patches
from leastcut.solver.pathfinder import find_attack_paths
from leastcut.solver.rollback_cut import DEFAULT_NOW, compute_rollback_cut
from leastcut.solver.verify_cut import verify_cut

_REPO_WEB_DIR = Path(__file__).resolve().parents[3] / "web"
_PKG_WEB_DIR = Path(__file__).resolve().parents[1] / "web_static"
WEB_DIR = _REPO_WEB_DIR if _REPO_WEB_DIR.is_dir() else _PKG_WEB_DIR
_TF_VARS = {"aws_assume_role_arn": "arn:aws:iam::123456789012:role/attacker"}


# ---------------------------------------------------------------------------
# Graph-state computation
# ---------------------------------------------------------------------------


class _GraphState:
    """Pre-computed before/after pipeline state for the API."""

    def __init__(self, tf_dir, ghaw_dir, rules_dir, usage_path, plan_json=None) -> None:
        rules_path = Path(rules_dir)
        bundled_rules = Path(__file__).resolve().parents[1] / "data" / "rules" / "pathfinding"
        if (
            not rules_path.exists()
            and rules_path == Path("data/rules/pathfinding")
            and bundled_rules.exists()
        ):
            rules_path = bundled_rules
        self.rules = load_pathfinding_rules(rules_path, cloud="aws")
        self.principals: list[IAMPrincipal] = []
        self.patches_input: dict[Path, str] = {}
        if plan_json:
            self.principals, _ = parse_terraform_plan_json(Path(plan_json))
        elif tf_dir:
            tf_dir = Path(tf_dir)
            ps, _ = parse_terraform_dir(tf_dir, variables=_TF_VARS, recursive=True)
            self.principals.extend(ps)
            for tf_path in sorted(tf_dir.rglob("*.tf")):
                self.patches_input[tf_path] = tf_path.read_text()
        self.workflows: list[WorkflowSpec] = []
        if ghaw_dir:
            workflow_root = Path(ghaw_dir)
            for md in sorted(workflow_root.rglob("*.md")):
                if not (
                    md.parent == workflow_root
                    or md.with_suffix(".lock.yml").is_file()
                    or ".github" in md.parts and "workflows" in md.parts
                ):
                    continue
                self.workflows.append(parse_ghaw_markdown(md))
                self.patches_input.setdefault(md, md.read_text())
        self.usage: list[ObservedUsage] = (
            parse_usage_jsonl(Path(usage_path)) if usage_path else []
        )

        # Before-cut
        self.before_paths = find_attack_paths(
            self.principals, self.rules, self.workflows, now_iso=DEFAULT_NOW
        )
        self.cut = compute_rollback_cut(
            self.principals, self.rules, self.usage, self.workflows
        )
        self.report = verify_cut(
            self.cut,
            self.principals,
            self.rules,
            self.usage,
            original_workflows=self.workflows,
            strict_usage_matching=bool(usage_path),
        )
        # After-cut
        self.after_principals, self.after_workflows = apply_all_cut_actions(
            self.principals, self.workflows, self.cut.actions
        )
        self.after_paths = find_attack_paths(
            self.after_principals, self.rules, self.after_workflows,
            now_iso=DEFAULT_NOW,
        )
        self.patches = generate_patches(self.cut, self.patches_input, self.principals)
        self.pr_markdown = render_pr_markdown(
            self.principals, self.rules, self.workflows, self.usage,
            cut=self.cut, report=self.report, patches=self.patches,
            attack_paths=self.before_paths,
        )

    # -- node/edge builders ------------------------------------------------

    def _nodes(self) -> list[dict]:
        nodes: list[dict] = []
        for w in self.workflows:
            nodes.append({
                "id": w.id, "label": "Workflow", "name": w.name,
                "toolsets": w.toolsets, "network_allowed": w.network_allowed,
                "id_token_write": w.id_token_write,
            })
        policy_ids: set[str] = set()
        for p in self.principals:
            for pol in list(p.attached_policies) + list(p.inline_policies):
                policy_ids.add(pol.id)
        for pol in self.cut.modified_policies:
            policy_ids.add(pol.id)
        pol_map: dict[str, PolicyDocument] = {}
        for p in self.principals:
            for pol in list(p.attached_policies) + list(p.inline_policies):
                pol_map.setdefault(pol.id, pol)
        for pol in self.cut.modified_policies:
            pol_map[pol.id] = pol
        for pid in sorted(policy_ids):
            pol = pol_map.get(pid)
            nodes.append({
                "id": pid, "label": "Policy",
                "name": pol.name if pol else pid,
                "managed_by_aws": bool(pol.managed_by_aws) if pol else False,
            })
        for p in self.principals:
            nodes.append({
                "id": p.id, "label": "Principal", "name": p.name, "kind": p.kind,
                "tags": p.tags,
                "finops_flagged": any(
                    a.action_type == "add_owner_tag" and a.target_id == p.id
                    for a in self.cut.actions
                ),
            })
        for r in self.rules:
            nodes.append({
                "id": r.id, "label": "Rule", "name": r.name,
                "category": r.category,
            })
        return nodes

    def _attack_edges(self, paths, principals) -> list[dict]:
        """CAN_ESCALATE edges from (source, rule) pairs."""
        edges = []
        seen = set()
        for p in paths:
            for rid in p.rule_ids:
                key = (p.source, rid)
                if key in seen:
                    continue
                seen.add(key)
                edges.append({
                    "source": p.source, "target": rid,
                    "edge_type": "CAN_ESCALATE",
                })
        return edges

    def _assumes_edges(self, principals) -> list[dict]:
        roles = [p for p in principals if p.kind == "role"]
        edges = []
        for caller in principals:
            for target in roles:
                if target.id == caller.id:
                    continue
                if can_assume_role(caller, target, now_iso=DEFAULT_NOW):
                    edges.append({
                        "source": caller.id, "target": target.id,
                        "edge_type": "ASSUMES",
                    })
        return edges

    def _oidc_edges(self, workflows, principals) -> list[dict]:
        from leastcut.evaluator.iam_eval import _statement_denies
        from leastcut.evaluator.oidc_trust import evaluate_oidc_trust

        edges = []
        for wf in workflows:
            if not wf.id_token_write:
                continue
            for role in principals:
                if role.kind != "role" or role.assume_role_policy is None:
                    continue
                if evaluate_oidc_trust(role) is None:
                    continue
                has_deny = any(
                    _statement_denies(
                        stmt, "sts:AssumeRoleWithWebIdentity", "*", {}, DEFAULT_NOW
                    )
                    for stmt in role.assume_role_policy.statements
                )
                if not has_deny:
                    edges.append({
                        "source": wf.id, "target": role.id,
                        "edge_type": "OIDC_TRUSTS",
                    })
        return edges

    def _usage_edges(self, principals) -> list[dict]:
        """OBSERVED_USAGE edges: principal → policy granting an observed action."""
        edges = []
        p_map = {p.id: p for p in principals}
        for u in self.usage:
            p = p_map.get(u.principal_or_workflow_id)
            if p is None:
                continue
            granted_by: set[str] = set()
            for action, resource in u.iam_calls:
                for pol in list(p.attached_policies) + list(p.inline_policies):
                    if any(
                        _statement_allows(s, action, resource, {}, DEFAULT_NOW)
                        for s in pol.statements
                    ):
                        granted_by.add(pol.id)
            for pid in granted_by:
                edges.append({
                    "source": p.id, "target": pid,
                    "edge_type": "OBSERVED_USAGE",
                    "actions": sorted(
                        {a for a, _ in u.iam_calls}
                    ),
                })
        return edges

    def graph(self, mode: str) -> dict:
        if mode == "after":
            principals = self.after_principals
            workflows = self.after_workflows
            paths = self.after_paths
        else:
            principals = self.principals
            workflows = self.workflows
            paths = self.before_paths

        edges = (
            self._attack_edges(paths, principals)
            + self._assumes_edges(principals)
            + self._oidc_edges(workflows, principals)
            + self._usage_edges(principals)
        )

        if mode == "after":
            # CUT_REMOVED: before-attack-edges absent after the cut
            after_pairs = {
                (e["source"], e["target"])
                for e in self._attack_edges(paths, principals)
            }
            for e in self._attack_edges(self.before_paths, self.principals):
                if (e["source"], e["target"]) not in after_pairs:
                    edges.append({
                        "source": e["source"], "target": e["target"],
                        "edge_type": "CUT_REMOVED",
                    })

        finops_findings = sum(
            1 for a in self.cut.actions if a.action_type == "add_owner_tag"
        )
        return {
            "mode": mode,
            "nodes": self._nodes(),
            "edges": edges,
            "attack_paths": [
                {
                    "source": p.source, "target": p.target, "hops": p.hops,
                    "path_type": p.path_type, "path_nodes": p.path_nodes,
                    "rule_ids": p.rule_ids,
                }
                for p in paths
            ],
            "cut_actions": [
                {
                    "type": a.action_type, "target": a.target_id,
                    "details": a.details, "cost": a.cost,
                }
                for a in self.cut.actions
            ],
            "verification": {
                "verified": self.report.verified,
                "rolled_back": self.report.rolled_back,
                "broken_usages": self.report.broken_usages,
            },
            "summary": {
                "pre_cut_paths": len(self.before_paths),
                "post_cut_paths": len(self.after_paths),
                "broken_usages": len(self.report.broken_usages),
                "finops_findings": finops_findings,
                "principals": len(self.principals),
                "workflows": len(self.workflows),
                "rules": len(self.rules),
                "cut_actions": len(self.cut.actions),
            },
        }


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------


def create_app(
    tf_dir: str | None = None,
    ghaw_dir: str | None = None,
    rules_dir: str = "data/rules/pathfinding",
    usage: str | None = None,
    db: str = ":memory:",
    plan_json: str | None = None,
) -> FastAPI:
    """
    Build the LeastCut explorer app.

    When db points at a .rl file, exactly one GraphActor is opened on
    startup (loading the pre-cut graph) and closed on shutdown.
    """
    state_holder: dict = {}
    actor_holder: dict = {}

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        state_holder["state"] = _GraphState(
            tf_dir, ghaw_dir, rules_dir, usage, plan_json=plan_json
        )
        if db and db != ":memory:":
            actor = GraphActor(db)
            init_schema(actor)
            load_environment(
                actor,
                state_holder["state"].principals,
                state_holder["state"].rules,
                state_holder["state"].workflows,
            )
            actor_holder["actor"] = actor
        yield
        if "actor" in actor_holder:
            actor_holder["actor"].close()

    app = FastAPI(title="LeastCut Explorer", lifespan=lifespan)

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html")

    @app.get("/styles.css")
    def styles() -> FileResponse:
        return FileResponse(WEB_DIR / "styles.css", media_type="text/css")

    @app.get("/app.js")
    def script() -> FileResponse:
        return FileResponse(WEB_DIR / "app.js", media_type="application/javascript")

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.get("/api/graph")
    def graph(mode: Literal["before", "after"] = "before") -> JSONResponse:
        return JSONResponse(state_holder["state"].graph(mode))

    @app.get("/api/patches")
    def patches() -> dict:
        return {
            "patches": [
                {"path": str(p), "name": Path(p).name, "text": t}
                for p, t in sorted(
                    state_holder["state"].patches.items(),
                    key=lambda kv: str(kv[0]),
                )
            ],
            "pr_markdown": state_holder["state"].pr_markdown,
        }

    return app
