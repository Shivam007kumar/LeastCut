"""
Parse compiled GitHub Actions Workflow (.lock.yml) files into LockJobSpec objects.

parse_ghaw_lock(lock_path: Path) -> list[LockJobSpec]
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from leastcut.models import LockJobSpec

# SHA-pinned action pattern: owner/repo@40hexchars
_SHA_PIN_RE = re.compile(r"@[0-9a-f]{40}", re.IGNORECASE)


def _strip_leading_comments(text: str) -> str:
    """Remove leading # comment lines before the YAML content starts."""
    lines = text.splitlines(keepends=True)
    result: list[str] = []
    in_yaml = False
    for line in lines:
        stripped = line.strip()
        if not in_yaml:
            # Start YAML content on first non-comment, non-empty line
            if stripped and not stripped.startswith("#"):
                in_yaml = True
                result.append(line)
        else:
            result.append(line)
    return "".join(result)


def _collect_uses_from_steps(steps: list) -> list[str]:
    """Extract all 'uses:' values from a list of step dicts."""
    uses: list[str] = []
    for step in steps:
        if isinstance(step, dict):
            u = step.get("uses")
            if u and isinstance(u, str):
                uses.append(u)
    return uses


def parse_ghaw_lock(lock_path: Path) -> list[LockJobSpec]:
    """
    Parse a compiled .lock.yml GitHub Actions workflow file.

    Returns a list of LockJobSpec, one per job in the 'jobs:' dict.
    """
    text = lock_path.read_text(encoding="utf-8")
    # Strip the leading comment block so yaml.safe_load can parse the content
    cleaned = _strip_leading_comments(text)

    try:
        data = yaml.safe_load(cleaned)
    except yaml.YAMLError:
        return []

    if not isinstance(data, dict):
        return []

    jobs_dict = data.get("jobs", {})
    if not isinstance(jobs_dict, dict):
        return []

    result: list[LockJobSpec] = []
    for job_id, job_data in jobs_dict.items():
        if not isinstance(job_data, dict):
            continue

        # Permissions dict
        perms_raw = job_data.get("permissions", {})
        permissions: dict[str, str] = {}
        if isinstance(perms_raw, dict):
            for k, v in perms_raw.items():
                permissions[str(k)] = str(v) if v is not None else ""

        id_token_write = permissions.get("id-token", "").strip().lower() == "write"

        # Collect uses: values from steps
        steps = job_data.get("steps", [])
        if not isinstance(steps, list):
            steps = []
        uses_list = _collect_uses_from_steps(steps)

        # Identify unpinned actions (uses: without 40-hex SHA)
        unpinned: list[str] = [
            u for u in uses_list
            if not _SHA_PIN_RE.search(u)
        ]

        result.append(
            LockJobSpec(
                job_id=str(job_id),
                uses=uses_list,
                unpinned_actions=unpinned,
                id_token_write=id_token_write,
                permissions=permissions,
            )
        )

    return result
