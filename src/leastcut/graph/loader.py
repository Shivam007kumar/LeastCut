"""
Environment loader: principals, policies, rules, and workflows into the graph.

load_environment mirrors tests/oracle.py OracleGraph.build exactly:
  - Principal / Policy / Rule / Workflow nodes
  - HAS_POLICY edges (principal -> policy)
  - CAN_ESCALATE edges (principal -> rule) via check_escalation_rule
  - ASSUMES edges (principal -> role) via two-sided can_assume_role
  - OIDC_TRUSTS edges (workflow -> role) for workflows that can mint
    GitHub OIDC tokens, targeting roles with a trust policy that does not
    explicitly Deny the web-identity action.

All inserts use UNWIND $batch batches capped at batch_size rows per
statement so large environments stay under RelateDB's 100,000 nested
evaluation and 64 MiB WAL limits.
"""

from __future__ import annotations

from typing import Any

from leastcut.evaluator.iam_eval import check_escalation_rule
from leastcut.evaluator.oidc_trust import (
    OIDC_ACTION,
    _action_matches_statement,
    _github_oidc_principal_matches,
    oidc_trust_denies,
)
from leastcut.evaluator.states import can_assume_role
from leastcut.graph.actor import GraphActor
from leastcut.graph.schema import init_schema
from leastcut.models import (
    EscalationRule,
    IAMPrincipal,
    LockJobSpec,
    WorkflowSpec,
)

# Evaluation timestamp used for time-based conditions. Matches the oracle's
# test fixtures (2026-12-03T00:00:00Z): conditions with DateGreaterThan
# 2020-01-01 pass; DateLessThan 2020-01-01 fail.
DEFAULT_NOW = "2026-12-03T00:00:00Z"

def _chunks(items: list[Any], size: int):
    """Yield successive size-limited chunks from items."""
    for i in range(0, len(items), max(1, size)):
        yield items[i : i + max(1, size)]


def _insert_nodes(
    actor: GraphActor,
    label: str,
    rows: list[dict[str, Any]],
    batch_size: int,
) -> int:
    """MERGE nodes of *label* by id in UNWIND batches. Returns count inserted."""
    for chunk in _chunks(rows, batch_size):
        actor.execute(
            f"UNWIND $batch AS row "
            f"MERGE (n:{label} {{id: row.id}}) "
            f"SET n += row.props",
            {"batch": chunk},
        )
    return len(rows)


def _insert_edges(
    actor: GraphActor,
    edge_type: str,
    rows: list[dict[str, Any]],
    src_label: str,
    dst_label: str,
    batch_size: int,
) -> int:
    """Create typed edges in UNWIND batches (duplicates suppressed by MERGE)."""
    for chunk in _chunks(rows, batch_size):
        actor.execute(
            f"UNWIND $batch AS row "
            f"MATCH (s:{src_label} {{id: row.src}}), (t:{dst_label} {{id: row.dst}}) "
            f"MERGE (s)-[r:{edge_type}]->(t) "
            f"SET r += row.props",
            {"batch": chunk},
        )
    return len(rows)


def _policy_node_rows(principals: list[IAMPrincipal]) -> tuple[list[dict], list[dict]]:
    """
    Collect unique policy nodes and HAS_POLICY edges across principals
    (attached + inline policies).
    """
    seen: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    for p in principals:
        for doc in list(p.attached_policies) + list(p.inline_policies):
            if doc.id not in seen:
                seen[doc.id] = {
                    "id": doc.id,
                    "props": {
                        "id": doc.id,
                        "name": doc.name,
                        "arn": doc.arn,
                        "managed_by_aws": doc.managed_by_aws,
                        "content_unknown": doc.content_unknown,
                    },
                }
            edges.append({
                "src": p.id,
                "dst": doc.id,
                "props": {"kind": "inline" if doc in p.inline_policies else "attached"},
            })
    return list(seen.values()), edges


def _workflow_can_mint_oidc(
    wf: WorkflowSpec,
    lock_jobs: dict[str, list[LockJobSpec]] | None,
) -> bool:
    """Workflow may request GitHub OIDC tokens (md flag or lock activation job)."""
    if wf.id_token_write:
        return True
    if lock_jobs:
        for job in lock_jobs.get(wf.id, []):
            if job.id_token_write:
                return True
    return False


def _role_accepts_oidc(role: IAMPrincipal, now_iso: str) -> bool:
    """Role has a GitHub OIDC Allow and no blocking Deny."""
    trust = role.assume_role_policy
    if trust is None:
        return False
    has_github_allow = any(
        stmt.effect == "Allow"
        and _action_matches_statement(stmt, OIDC_ACTION)
        and _github_oidc_principal_matches(stmt)
        for stmt in trust.statements
    )
    return has_github_allow and not oidc_trust_denies(role, now_iso)


def read_verification_sources(actor: GraphActor) -> tuple[list[IAMPrincipal], list[WorkflowSpec]]:
    """Read the policy and workflow details needed to prove observed usage."""
    principals = []
    workflows = []
    for label, model, records in (
        ("Principal", IAMPrincipal, principals),
        ("Workflow", WorkflowSpec, workflows),
    ):
        rows = actor.execute(f"MATCH (n:{label}) RETURN n.verification_ir_v1 AS source")
        for row in rows:
            source = row.get("source")
            if source is None:
                raise ValueError("Graph lacks verification details. Rebuild it from the source files.")
            records.append(model.model_validate_json(source))
    if not principals and not workflows:
        raise ValueError("Graph has no policy or workflow data. Rebuild it from the source files.")
    return principals, workflows


def load_environment(
    actor: GraphActor,
    principals: list[IAMPrincipal],
    rules: list[EscalationRule],
    workflows: list[WorkflowSpec] | None = None,
    lock_jobs: dict[str, list[LockJobSpec]] | None = None,
    *,
    batch_size: int = 500,
    now_iso: str | None = DEFAULT_NOW,
) -> dict[str, int]:
    """
    Load principals, policies, rules, and workflows into the graph.

    Returns a stats dict with node/edge counts:
      principals, policies, rules, workflows,
      has_policy_edges, can_escalate_edges, assumes_edges, oidc_trusts_edges.
    """
    wfs = list(workflows or [])
    now = now_iso or DEFAULT_NOW

    init_schema(actor)

    # --- Nodes -----------------------------------------------------------
    principal_rows = [
        {"id": p.id, "props": {
            "id": p.id, "name": p.name, "kind": p.kind,
            "verification_ir_v1": p.model_dump_json(),
        }}
        for p in principals
    ]
    n_principals = _insert_nodes(actor, "Principal", principal_rows, batch_size)

    rule_rows = [
        {"id": r.id, "props": {"id": r.id, "name": r.name, "category": r.category}}
        for r in rules
    ]
    n_rules = _insert_nodes(actor, "Rule", rule_rows, batch_size)

    workflow_rows = [
        {"id": w.id, "props": {
            "id": w.id, "name": w.name,
            "verification_ir_v1": w.model_copy(
                update={"id_token_write": _workflow_can_mint_oidc(w, lock_jobs)}
            ).model_dump_json(),
        }}
        for w in wfs
    ]
    n_workflows = _insert_nodes(actor, "Workflow", workflow_rows, batch_size)

    policy_rows, has_policy_edges = _policy_node_rows(principals)
    n_policies = _insert_nodes(actor, "Policy", policy_rows, batch_size)

    # --- HAS_POLICY edges --------------------------------------------------
    n_has_policy = _insert_edges(
        actor, "HAS_POLICY", has_policy_edges, "Principal", "Policy", batch_size
    )

    # --- CAN_ESCALATE edges -------------------------------------------------
    # Oracle parity: only direct rule satisfaction per principal
    # (required_permissions only; Deny / boundary / NotAction / conditions
    # / PassedToService / AWS-managed ARN guards all live in check_escalation_rule).
    escalate_rows: list[dict[str, Any]] = []
    for p in principals:
        for r in rules:
            if check_escalation_rule(p, r, now_iso=now):
                escalate_rows.append({
                    "src": p.id,
                    "dst": r.id,
                    "props": {"rule_id": r.id, "allowed": True},
                })
    n_can_escalate = _insert_edges(
        actor, "CAN_ESCALATE", escalate_rows, "Principal", "Rule", batch_size
    )

    # --- ASSUMES edges ---------------------------------------------------
    # Two-sided sts:AssumeRole: caller permission AND target trust policy.
    roles = [p for p in principals if p.kind == "role"]
    assumes_rows: list[dict[str, Any]] = []
    for caller in principals:
        for target in roles:
            if target.id == caller.id:
                continue
            if can_assume_role(caller, target, now_iso=now):
                assumes_rows.append({
                    "src": caller.id,
                    "dst": target.id,
                    "props": {"allowed": True},
                })
    n_assumes = _insert_edges(
        actor, "ASSUMES", assumes_rows, "Principal", "Principal", batch_size
    )

    # --- OIDC_TRUSTS edges -----------------------------------------------
    oidc_roles = [r for r in roles if _role_accepts_oidc(r, now)]
    oidc_rows: list[dict[str, Any]] = []
    for wf in wfs:
        if not _workflow_can_mint_oidc(wf, lock_jobs):
            continue
        for role in oidc_roles:
            oidc_rows.append({
                "src": wf.id,
                "dst": role.id,
                "props": {"allowed": True},
            })
    n_oidc = _insert_edges(
        actor, "OIDC_TRUSTS", oidc_rows, "Workflow", "Principal", batch_size
    )

    actor.commit()

    return {
        "principals": n_principals,
        "policies": n_policies,
        "rules": n_rules,
        "workflows": n_workflows,
        "has_policy_edges": n_has_policy,
        "can_escalate_edges": n_can_escalate,
        "assumes_edges": n_assumes,
        "oidc_trusts_edges": n_oidc,
    }
