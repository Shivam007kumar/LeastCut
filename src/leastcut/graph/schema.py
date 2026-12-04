"""
Graph schema initialization (Cypher 25 DDL only).

Creates uniqueness constraints for every node label. Note: RelateDB rejects a
RANGE INDEX and an IS UNIQUE constraint over the same (label, property) pair
with AlreadyExists — so we create ONLY the uniqueness constraints and no
indexes.
"""

from __future__ import annotations

from leastcut.graph.actor import GraphActor

# label → constraint suffix
_CONSTRAINTS: list[tuple[str, str]] = [
    ("Principal", "principal_id"),
    ("Policy", "policy_id"),
    ("Rule", "rule_id"),
    ("Workflow", "workflow_id"),
]


def init_schema(actor: GraphActor) -> None:
    """
    Create uniqueness constraints for all LeastCut node labels.

    Idempotent: safe to call repeatedly (IF NOT EXISTS).
    """
    for label, name in _CONSTRAINTS:
        actor.execute(
            f"CREATE CONSTRAINT {name} IF NOT EXISTS "
            f"FOR (n:{label}) REQUIRE n.id IS UNIQUE"
        )
