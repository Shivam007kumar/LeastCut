"""
Read-only graph queries (Cypher 25 only).

Cypher 25 rules honored:
- elementId(n) for internal ids (never id(n))
- ANY SHORTEST quantified paths with the `->+` hop quantifier
- edge-property predicates live INSIDE the relationship pattern
  (`-[r:TYPE WHERE ...]->`), never in a trailing WHERE outside the
  ANY SHORTEST pattern, so blocked 2-hop diamonds fall back to valid
  3-hop paths instead of being filtered away entirely.
- no apoc.* / gds.* procedures
"""

from __future__ import annotations

from leastcut.graph.actor import GraphActor
from leastcut.models import AttackPath

# Edge types traversable in an escalation path
_TRAVERSABLE = "ASSUMES|OIDC_TRUSTS|CAN_ESCALATE"


# ---------------------------------------------------------------------------
# Node counts
# ---------------------------------------------------------------------------


def query_node_counts(actor: GraphActor) -> dict[str, int]:
    """Return node counts keyed by label (e.g. {"Principal": 3, "Rule": 58})."""
    rows = actor.execute("MATCH (n) RETURN labels(n) AS labels, count(*) AS cnt")
    counts: dict[str, int] = {}
    for row in rows:
        labels = row.get("labels") or []
        cnt = int(row.get("cnt", 0))
        key = labels[0] if labels else "Unknown"
        counts[key] = counts.get(key, 0) + cnt
    return counts


# ---------------------------------------------------------------------------
# Escalation paths
# ---------------------------------------------------------------------------


def query_escalation_paths(actor: GraphActor) -> list[AttackPath]:
    """
    Return direct escalations and the shortest trust path per source and
    escalating role. Group the rules reachable through each route.
    """
    paths: list[AttackPath] = []
    matches = (
        "MATCH (role:Principal)-[e:CAN_ESCALATE WHERE coalesce(e.allowed, true) = true]"
        "->(rule:Rule) "
    )
    rows = actor.execute(
        matches + "RETURN role.id AS src, collect(DISTINCT rule.id) AS rules"
    )
    for row in rows:
        rules = sorted(row.get("rules") or [])
        if not rules:
            continue
        paths.append(
            AttackPath(
                source=row["src"],
                target=rules[0],
                hops=1,
                path_nodes=[row["src"]],
                path_type="direct",
                rule_ids=rules,
            )
        )

    # Trust hops lead to a principal with an active rule match.
    rows = actor.execute(
        matches
        + "WITH role, collect(DISTINCT rule.id) AS rules "
        "MATCH p = ANY SHORTEST (s)"
        "-[r:ASSUMES|OIDC_TRUSTS WHERE coalesce(r.allowed, true) = true]->+(role) "
        "WHERE s <> role "
        "RETURN labels(s) AS labels, [n IN nodes(p) | n.id] AS nodes, rules"
    )
    for row in rows:
        rules = sorted(row["rules"])
        nodes = row["nodes"]
        paths.append(
            AttackPath(
                source=nodes[0],
                target=rules[0],
                hops=len(nodes),
                path_nodes=nodes,
                path_type="cross-plane" if "Workflow" in row["labels"] else "assume-chain",
                rule_ids=rules,
            )
        )

    return paths


# ---------------------------------------------------------------------------
# Shortest path
# ---------------------------------------------------------------------------


def query_shortest_path_length(
    actor: GraphActor,
    source_id: str,
    target_id: str,
) -> int | None:
    """
    Directed shortest-path hop count from source_id to target_id, or None.

    Traverses only attack edges (ASSUMES / OIDC_TRUSTS / CAN_ESCALATE) whose
    `allowed` property (when present) is true. The predicate sits inside the
    relationship pattern per Cypher 25, so a Deny-blocked 2-hop edge cleanly
    falls back to a longer valid path.
    """
    rows = actor.execute(
        f"MATCH p = ANY SHORTEST (a {{id: $src}})"
        f"-[r:{_TRAVERSABLE} WHERE coalesce(r.allowed, true) = true]->+"
        f"(b {{id: $tgt}}) "
        "RETURN length(p) AS l",
        {"src": source_id, "tgt": target_id},
    )
    if not rows:
        return None
    lengths = [int(row["l"]) for row in rows]
    return min(lengths)


# ---------------------------------------------------------------------------
# Edge counts
# ---------------------------------------------------------------------------


def query_edge_counts(actor: GraphActor) -> dict[str, int]:
    """Return total edge count plus per-attack-type counts."""
    total_rows = actor.execute("MATCH ()-[r]->() RETURN count(r) AS cnt")
    total = int(total_rows[0]["cnt"]) if total_rows else 0

    counts: dict[str, int] = {"total": total}
    for edge_type in ("CAN_ESCALATE", "ASSUMES", "OIDC_TRUSTS", "HAS_POLICY"):
        rows = actor.execute(
            f"MATCH ()-[r:{edge_type}]->() RETURN count(r) AS cnt"
        )
        counts[edge_type] = int(rows[0]["cnt"]) if rows else 0
    return counts
