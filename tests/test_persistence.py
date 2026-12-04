"""
test_persistence.py – RelateDB .rl single-file persistence and thread-actor safety.
"""

from __future__ import annotations

import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pytest
import relate

from leastcut.graph.actor import GraphActor
from leastcut.graph.loader import load_environment
from leastcut.graph.queries import query_escalation_paths, query_node_counts
from leastcut.graph.schema import init_schema
from leastcut.models import IAMPrincipal, PolicyDocument, PolicyStatement
from leastcut.parsers.rules import load_pathfinding_rules
from tests.conftest import RULES_DIR

# Path constants used in subprocess tests
REPO_ROOT = RULES_DIR.parent.parent.parent  # data/ → LeastCut/

# ---------------------------------------------------------------------------
# Minimal fixture helpers
# ---------------------------------------------------------------------------

def _make_principal(uid: str) -> IAMPrincipal:
    return IAMPrincipal(
        id=f"p-{uid}",
        name=f"user-{uid}",
        kind="user",
        arn=f"arn:aws:iam::123456789012:user/user-{uid}",
        attached_policies=[
            PolicyDocument(
                id=f"pol-{uid}",
                name=f"Policy-{uid}",
                statements=[
                    PolicyStatement(
                        effect="Allow",
                        actions=["s3:GetObject"],
                        resources=[f"arn:aws:s3:::bucket-{uid}/*"],
                    )
                ],
            )
        ],
    )


def _make_escalating_principal() -> IAMPrincipal:
    """Principal that triggers iam-001 (iam:CreatePolicyVersion on customer ARN)."""
    return IAMPrincipal(
        id="p-iam001-persist",
        name="iam001-persist-user",
        kind="user",
        arn="arn:aws:iam::123456789012:user/iam001-persist",
        attached_policies=[
            PolicyDocument(
                id="pol-iam001-persist",
                name="IAM001Persist",
                statements=[
                    PolicyStatement(
                        effect="Allow",
                        actions=["iam:CreatePolicyVersion"],
                        resources=["arn:aws:iam::123456789012:policy/*"],
                    )
                ],
            )
        ],
    )


# ===========================================================================
# Test 1: Roundtrip persistence (write → close → reopen → verify)
# ===========================================================================


class TestRoundtripPersistence:
    """Write graph, close, reopen fresh, verify identity."""

    def test_roundtrip_node_counts_match(self, tmp_path: Path) -> None:
        rl_path = tmp_path / "leastcut.rl"
        principals = [_make_principal("a"), _make_principal("b"), _make_escalating_principal()]
        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")

        # Write phase
        with GraphActor(rl_path) as actor:
            init_schema(actor)
            load_environment(actor, principals, rules)

        assert rl_path.exists(), ".rl file must exist on disk after close"

        # Read phase: fresh actor, same file
        with GraphActor(rl_path) as actor2:
            counts_after = query_node_counts(actor2)

        assert counts_after.get("Principal", 0) == len(principals), (
            f"After reopen: expected {len(principals)} principals; "
            f"got {counts_after.get('Principal')}"
        )
        assert counts_after.get("Rule", 0) == len(rules), (
            f"After reopen: expected {len(rules)} rules; "
            f"got {counts_after.get('Rule')}"
        )

    def test_roundtrip_escalation_paths_match(self, tmp_path: Path) -> None:
        rl_path = tmp_path / "leastcut_escal.rl"
        principals = [_make_escalating_principal(), _make_principal("clean")]
        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")

        # Write
        with GraphActor(rl_path) as actor:
            init_schema(actor)
            load_environment(actor, principals, rules)

        # Reopen and query
        with GraphActor(rl_path) as actor2:
            paths = query_escalation_paths(actor2)

        escalating_sources = {p.source for p in paths}
        assert "p-iam001-persist" in escalating_sources, (
            "After roundtrip: p-iam001-persist must still have escalation path"
        )
        assert "p-clean" not in escalating_sources, (
            "After roundtrip: clean principal must NOT have escalation path"
        )

    def test_rl_file_is_single_file(self, tmp_path: Path) -> None:
        """The .rl store must be a single file, not a directory."""
        rl_path = tmp_path / "single.rl"
        with GraphActor(rl_path) as actor:
            init_schema(actor)
            load_environment(actor, [_make_principal("x")], [])

        assert rl_path.is_file(), ".rl must be a regular file"
        assert not rl_path.is_dir(), ".rl must NOT be a directory"


# ===========================================================================
# Test 2: Single-writer lock check
# ===========================================================================


class TestSingleWriterLock:
    """While GraphActor holds the file open, a second connect must raise OperationalError."""

    def test_second_open_raises_operational_error(self, tmp_path: Path) -> None:
        rl_path = tmp_path / "lock_test.rl"

        with GraphActor(rl_path) as actor:
            init_schema(actor)
            load_environment(actor, [_make_principal("lock1")], [])

            # Attempt to open read-only while writer holds lock
            with pytest.raises(relate.OperationalError):
                conn2 = relate.connect(str(rl_path), read_only=True)
                conn2.close()

    def test_reopen_succeeds_after_close(self, tmp_path: Path) -> None:
        rl_path = tmp_path / "reopen_test.rl"

        with GraphActor(rl_path) as actor:
            init_schema(actor)
            load_environment(actor, [_make_principal("reopen1")], [])
        # actor is closed now — reopen must succeed

        conn2 = relate.connect(str(rl_path), read_only=True)
        try:
            # Must not raise
            assert conn2 is not None
        finally:
            conn2.close()


# ===========================================================================
# Test 3: Thread-safety (WrongThread guard)
# ===========================================================================


class TestThreadSafety:
    """
    Submit 24 concurrent operations through one GraphActor from 8 threads.
    All 24 must succeed; zero WrongThread errors.
    """

    def test_24_concurrent_reads_through_single_actor(self, tmp_path: Path) -> None:
        rl_path = tmp_path / "thread_test.rl"
        principals = [_make_principal(str(i)) for i in range(10)]
        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")

        with GraphActor(rl_path) as setup_actor:
            init_schema(setup_actor)
            load_environment(setup_actor, principals, rules)

        errors: list[Exception] = []
        results: list[dict] = []
        lock = threading.Lock()

        def read_counts(actor: GraphActor, task_id: int) -> dict:
            return query_node_counts(actor)

        with GraphActor(rl_path) as actor, ThreadPoolExecutor(max_workers=8) as executor:
                futures = [
                    executor.submit(read_counts, actor, i) for i in range(24)
                ]
                for future in as_completed(futures):
                    try:
                        result = future.result()
                        with lock:
                            results.append(result)
                    except Exception as exc:  # noqa: BLE001
                        with lock:
                            errors.append(exc)

        assert len(errors) == 0, (
            f"Zero errors expected from 24 concurrent reads; got {len(errors)}: "
            + "\n".join(str(e) for e in errors[:3])
        )
        assert len(results) == 24, (
            f"All 24 operations must complete; got {len(results)}"
        )

        # Verify consistency: all results must report the same Principal count
        expected_count = principals.__len__()
        for r in results:
            assert r.get("Principal", 0) == expected_count, (
                f"Inconsistent Principal count across threads: expected {expected_count}, "
                f"got {r.get('Principal')}"
            )

    def test_mixed_read_write_operations(self, tmp_path: Path) -> None:
        """
        Interleave 12 reads and 12 writes (via execute Cypher CREATE) on a single
        actor from 8 threads. Must produce no WrongThread error, and after all
        threads finish the graph must contain exactly 12 ConcurrencyProbe nodes.
        """
        rl_path = tmp_path / "mixed_thread.rl"

        with GraphActor(rl_path) as setup_actor:
            init_schema(setup_actor)
            # Seed with minimal data
            load_environment(setup_actor, [_make_principal("seed")], [])

        errors: list[Exception] = []
        lock = threading.Lock()

        def run_query(actor: GraphActor, task_id: int) -> None:
            if task_id % 2 == 0:
                # Read path
                query_node_counts(actor)
            else:
                # Write path: create a real node so we can verify the count later
                actor.execute(
                    "CREATE (:ConcurrencyProbe {id: $id})", {"id": task_id}
                )

        with GraphActor(rl_path) as actor, ThreadPoolExecutor(max_workers=8) as executor:
                futures = [
                    executor.submit(run_query, actor, i) for i in range(24)
                ]
                for future in as_completed(futures):
                    try:
                        future.result()
                    except Exception as exc:  # noqa: BLE001
                        with lock:
                            errors.append(exc)

        # Filter for WrongThread specifically
        wrong_thread_errors = [
            e for e in errors
            if "WrongThread" in type(e).__name__ or "WrongThread" in str(e)
        ]
        assert wrong_thread_errors == [], (
            f"Zero WrongThread errors expected; got {len(wrong_thread_errors)}: "
            + "\n".join(str(e) for e in wrong_thread_errors[:3])
        )

        # Verify that the 12 write tasks (odd task_ids 1,3,5,...,23) each created one node.
        # Odd task_ids in range(24): 1,3,5,7,9,11,13,15,17,19,21,23 → 12 writes.
        expected_probe_count = 12
        with GraphActor(rl_path) as verify_actor:
            rows = verify_actor.execute(
                "MATCH (p:ConcurrencyProbe) RETURN count(p) AS cnt"
            )
            actual_count = rows[0]["cnt"] if rows else 0

        assert actual_count == expected_probe_count, (
            f"Expected {expected_probe_count} ConcurrencyProbe nodes from write threads; "
            f"got {actual_count}"
        )


# ===========================================================================
# Test 4: Fresh-subprocess persistence round-trip
# ===========================================================================


class TestFreshSubprocessPersistence:
    """
    Write a graph in the current process, then open and verify it in a fresh
    subprocess — ensuring the .rl file is fully persisted to disk and not
    just in an in-process memory buffer.
    """

    def test_fresh_subprocess_reads_same_counts(self, tmp_path: Path) -> None:
        """
        Write principals + rules to a .rl file, then spawn a fresh Python
        subprocess that opens the file read-only via relate.connect and
        verifies the node/edge counts match what was written.
        """
        rl_path = tmp_path / "subproc.rl"
        principals = [
            _make_principal("sp-a"),
            _make_principal("sp-b"),
            _make_escalating_principal(),
        ]
        rules = load_pathfinding_rules(RULES_DIR, cloud="aws")

        # Write phase in this process
        with GraphActor(rl_path) as actor:
            init_schema(actor)
            load_environment(actor, principals, rules)

        # Capture expected counts before spawning subprocess
        with GraphActor(rl_path) as actor:
            expected_counts = query_node_counts(actor)
            expected_paths = query_escalation_paths(actor)
            expected_edge_rows = actor.execute("MATCH ()-[r]->() RETURN count(r) AS cnt")
            expected_edge_count = expected_edge_rows[0]["cnt"] if expected_edge_rows else 0

        expected_principal_count = expected_counts.get("Principal", 0)
        expected_rule_count = expected_counts.get("Rule", 0)
        expected_escalating_sources = {p.source for p in expected_paths}

        # Build the subprocess script as a self-contained string.
        # It opens the file via relate.connect(read_only=True) and prints
        # Principal count, Rule count, escalating source IDs, and total edge count.
        script = f"""
import sys
sys.path.insert(0, {str(REPO_ROOT)!r})
import relate
conn = relate.connect({str(rl_path)!r}, read_only=True)
try:
    rows = conn.execute("MATCH (p:Principal) RETURN count(p) AS cnt").fetchall()
    principal_count = rows[0]["cnt"] if rows else 0
    rows = conn.execute("MATCH (r:Rule) RETURN count(r) AS cnt").fetchall()
    rule_count = rows[0]["cnt"] if rows else 0
    rows = conn.execute(
        "MATCH (p:Principal)-[:CAN_ESCALATE]->(r:Rule) RETURN p.id AS src"
    ).fetchall()
    sources = sorted({{row["src"] for row in rows}})
    rows = conn.execute("MATCH ()-[r]->() RETURN count(r) AS cnt").fetchall()
    edge_count = rows[0]["cnt"] if rows else 0
    print(f"principals={{principal_count}}")
    print(f"rules={{rule_count}}")
    print(f"sources={{sources}}")
    print(f"edges={{edge_count}}")
finally:
    conn.close()
"""

        result = subprocess.run(
            [sys.executable, "-c", script],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0, (
            f"Subprocess failed (rc={result.returncode}):\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )

        # Parse subprocess output
        output_lines = result.stdout.strip().splitlines()
        output = {line.split("=", 1)[0]: line.split("=", 1)[1] for line in output_lines}

        subprocess_principal_count = int(output.get("principals", "-1"))
        subprocess_rule_count = int(output.get("rules", "-1"))

        assert subprocess_principal_count == expected_principal_count, (
            f"Subprocess Principal count {subprocess_principal_count} != "
            f"expected {expected_principal_count}"
        )
        assert subprocess_rule_count == expected_rule_count, (
            f"Subprocess Rule count {subprocess_rule_count} != "
            f"expected {expected_rule_count}"
        )

        # Verify total edge count matches
        subprocess_edge_count = int(output.get("edges", "-1"))
        assert subprocess_edge_count == expected_edge_count, (
            f"Subprocess edge count {subprocess_edge_count} != "
            f"expected {expected_edge_count}"
        )

        # Verify escalating sources match
        raw_sources = output.get("sources", "[]")
        subprocess_sources = set(raw_sources.strip("[]").replace("'", "").split(", ")) - {""}
        assert subprocess_sources == expected_escalating_sources, (
            f"Subprocess escalating sources {subprocess_sources} != "
            f"expected {expected_escalating_sources}"
        )
