"""LeastCut CLI entrypoint."""

from __future__ import annotations

import typer

app = typer.Typer(name="leastcut", help="LeastCut – least-privilege IAM analyser.")


def main() -> None:
    """Legacy entrypoint shim (kept for backward compatibility)."""
    app()


if __name__ == "__main__":
    app()
