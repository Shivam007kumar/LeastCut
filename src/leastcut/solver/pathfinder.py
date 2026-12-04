"""
Attack-path finder for LeastCut.

Enumerates all active AttackPaths across:
  - Direct IAM escalations (principal → rule)
  - Multi-hop IAM escalations (via AssumeRole chains)
  - Cross-plane OIDC paths (workflow → role → rule)
"""

from __future__ import annotations

from leastcut.evaluator.iam_eval import _statement_denies, check_escalation_rule
from leastcut.evaluator.oidc_trust import evaluate_oidc_trust
from leastcut.evaluator.states import can_assume_role
from leastcut.models import (
    AttackPath,
    EscalationRule,
    IAMPrincipal,
    WorkflowSpec,
)


def find_attack_paths(
    principals: list[IAMPrincipal],
    rules: list[EscalationRule],
    workflows: list[WorkflowSpec] | None = None,
    *,
    now_iso: str | None = None,
    max_depth: int = 6,
) -> list[AttackPath]:
    """
    Return all active AttackPaths.

    Covers:
    - Direct escalations: principal -[CAN_ESCALATE]-> rule
    - AssumeRole chains: principal -[ASSUMES*]-> role -[CAN_ESCALATE]-> rule
    - Cross-plane OIDC: workflow -[OIDC_TRUSTS]-> role -[CAN_ESCALATE*]-> rule
    """
    wfs = list(workflows or [])
    paths: list[AttackPath] = []

    # Pre-compute which principals trigger which rules directly
    direct_escalations: dict[str, list[str]] = {}  # principal_id → [rule_id]
    for p in principals:
        triggered = [
            r.id for r in rules
            if check_escalation_rule(p, r, now_iso=now_iso)
        ]
        if triggered:
            direct_escalations[p.id] = triggered

    # Direct escalation paths
    for p in principals:
        rule_ids = direct_escalations.get(p.id, [])
        for rule_id in rule_ids:
            paths.append(AttackPath(
                source=p.id,
                target=rule_id,
                hops=1,
                path_nodes=[p.id],
                path_type="direct",
                rule_ids=[rule_id],
            ))

    # AssumeRole chain paths (BFS up to max_depth)
    roles = [p for p in principals if p.kind == "role"]
    for start in principals:
        visited = {start.id}
        queue: list[tuple[IAMPrincipal, list[str]]] = [(start, [start.id])]
        while queue:
            current, path_so_far = queue.pop(0)
            if len(path_so_far) > max_depth:
                continue
            for target_role in roles:
                if target_role.id in visited:
                    continue
                if not can_assume_role(current, target_role, now_iso=now_iso):
                    continue
                visited.add(target_role.id)
                new_path = path_so_far + [target_role.id]
                # Check if this role has any escalation
                rule_ids = direct_escalations.get(target_role.id, [])
                for rule_id in rule_ids:
                    paths.append(AttackPath(
                        source=start.id,
                        target=rule_id,
                        hops=len(new_path),
                        path_nodes=new_path,
                        path_type="assume-chain",
                        rule_ids=[rule_id],
                    ))
                queue.append((target_role, new_path))

    # OIDC cross-plane paths
    for wf in wfs:
        if not wf.id_token_write:
            continue
        for role in roles:
            if role.assume_role_policy is None:
                continue
            # Check OIDC finding — if not None, the role accepts GitHub OIDC
            oidc_finding = evaluate_oidc_trust(role)
            if oidc_finding is None:
                continue
            # Check there's no explicit deny on the OIDC action in the trust policy
            has_deny = any(
                _statement_denies(stmt, "sts:AssumeRoleWithWebIdentity", "*", {}, now_iso)
                for stmt in role.assume_role_policy.statements
            )
            if has_deny:
                continue
            # This workflow can assume this role
            role_path = [wf.id, role.id]
            # Direct escalation from role
            rule_ids = direct_escalations.get(role.id, [])
            for rule_id in rule_ids:
                paths.append(AttackPath(
                    source=wf.id,
                    target=rule_id,
                    hops=2,
                    path_nodes=role_path,
                    path_type="cross-plane",
                    rule_ids=[rule_id],
                ))
            # Deeper chains from the OIDC-trusted role
            visited = {wf.id, role.id}
            queue = [(role, role_path)]
            while queue:
                current, cur_path = queue.pop(0)
                if len(cur_path) > max_depth:
                    continue
                for target_role in roles:
                    if target_role.id in visited:
                        continue
                    if not can_assume_role(current, target_role, now_iso=now_iso):
                        continue
                    visited.add(target_role.id)
                    new_path = cur_path + [target_role.id]
                    for rule_id in direct_escalations.get(target_role.id, []):
                        paths.append(AttackPath(
                            source=wf.id,
                            target=rule_id,
                            hops=len(new_path),
                            path_nodes=new_path,
                            path_type="cross-plane",
                            rule_ids=[rule_id],
                        ))
                    queue.append((target_role, new_path))

    # Deduplicate paths by (source, target, path_type)
    seen: set[tuple[str, str, str]] = set()
    unique: list[AttackPath] = []
    for ap in paths:
        key = (ap.source, ap.target, "-".join(ap.path_nodes))
        if key not in seen:
            seen.add(key)
            unique.append(ap)

    return unique
