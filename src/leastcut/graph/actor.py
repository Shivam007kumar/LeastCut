"""
Single-threaded RelateDB actor for LeastCut.

relate-db reports DB-API threadsafety level 1: Connection objects have strict
single-thread affinity. GraphActor therefore owns exactly one dedicated worker
thread; every connect / execute / commit / close happens there. Callers on any
thread enqueue requests and receive plain Python data (list[dict]) — no live
Cursors, Connections, or graph proxy objects ever cross the thread boundary.
"""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, Self

import relate


def _run_execute(conn: relate.Connection, cypher: str, params: dict | None) -> list[dict[str, Any]]:
    """Execute on the worker thread and convert rows to plain dicts."""
    result = conn.execute(cypher, params)
    # With the sitecustomize.py patch, conn.execute returns list[Record].
    # Without it (raw Cursor), we fall back to fetchall().
    if isinstance(result, list):
        rows = result
    else:
        rows = result.fetchall()
    return [{key: _plain(value) for key, value in row.items()} for row in rows]


def _plain(value: Any) -> Any:
    """Convert relate scalar/structure values into plain Python data."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if hasattr(value, "data"):
        try:
            return _plain(value.data())
        except Exception:  # noqa: BLE001, S110
            pass
    return str(value)


class _ConnectSentinel:
    """Marker used to open the connection on the worker thread."""


_CONNECT = _ConnectSentinel()


class GraphActor:
    """
    Thread-safe facade over a single RelateDB connection.

    Usage:
        with GraphActor("path/to/db.rl") as actor:
            actor.execute("CREATE (:N {id: $id})", {"id": "1"})
            rows = actor.execute("MATCH (n:N) RETURN n.id AS id")

        # or explicitly:
        actor = GraphActor(":memory:")
        ...
        actor.close()
    """

    def __init__(self, db_path: str | Path = ":memory:", *, read_only: bool = False) -> None:
        self._db_path = str(db_path)
        self._read_only = read_only
        self._queue: queue.Queue = queue.Queue()
        self._closed = False
        self._state_lock = threading.Lock()
        self._thread = threading.Thread(
            target=self._worker, name=f"GraphActor({self._db_path})", daemon=True
        )
        self._thread.start()
        # Connect eagerly on the worker thread so file locks are taken now.
        try:
            self._call(_CONNECT)
        except BaseException:
            self.close()
            raise

    # -- worker infrastructure ------------------------------------------

    def _worker(self) -> None:
        conn: relate.Connection | None = None
        while True:
            item = self._queue.get()
            if item is None:
                if conn is not None:
                    closers = ("close",) if self._read_only else ("commit", "flush", "close")
                    for closer in closers:
                        try:
                            getattr(conn, closer)()
                        except Exception:  # noqa: BLE001, S110
                            pass
                return
            fn, args, kwargs, reply = item
            if fn is _CONNECT:
                try:
                    conn = relate.connect(self._db_path, read_only=self._read_only)
                    reply.put((None, None))
                except BaseException as exc:  # noqa: BLE001
                    reply.put((None, exc))
                continue
            try:
                if conn is None:
                    raise RuntimeError("GraphActor connection failed to open")
                result = fn(conn, *args, **kwargs)
                reply.put((result, None))
            except BaseException as exc:  # noqa: BLE001
                reply.put((None, exc))

    def _call(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        reply: queue.Queue = queue.Queue()
        # Serialize the closed check and enqueue with close() so the sentinel
        # can never overtake a request whose caller is waiting for a reply.
        with self._state_lock:
            if self._closed:
                raise RuntimeError("GraphActor is closed")
            self._queue.put((fn, args, kwargs, reply))
        result, exc = reply.get()
        if exc is not None:
            raise exc
        return result

    # -- public API ------------------------------------------------------

    def execute(
        self, cypher: str, params: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        """
        Run a Cypher statement on the worker thread.

        Returns the result rows as plain dicts. Write statements are committed
        immediately (autocommit), so persisted state is visible to fresh
        connections and read_only=True subprocess readers right away.
        """
        return self._call(_run_execute, cypher, params)

    def commit(self) -> None:
        """Commit any pending transaction on the worker thread."""
        def _commit(conn: relate.Connection) -> None:
            conn.commit()
        self._call(_commit)

    def write_tx(self, fn: Callable[[relate.Connection], Any]) -> Any:
        """
        Run *fn* with the live connection on the worker thread.

        fn receives the Connection (valid only during this call, on the worker
        thread) and may execute several statements; the connection is committed
        afterwards. The return value must already be plain Python data.
        """
        def _runner(conn: relate.Connection) -> Any:
            result = fn(conn)
            conn.commit()
            return result
        return self._call(_runner)

    def close(self) -> None:
        """
        Close the connection on the worker thread and release the .rl lock.

        Safe to call multiple times.
        """
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            self._queue.put(None)
        self._thread.join(timeout=30)

    # -- context manager ---------------------------------------------------

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
