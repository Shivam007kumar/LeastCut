"""
Parse compiled GitHub Actions Workflow (.lock.yml) files into LockJobSpec objects.

parse_ghaw_lock(lock_path: Path) -> list[LockJobSpec]
"""
from __future__ import annotations

import re
import warnings
from pathlib import Path

import yaml

from leastcut.models import LockJobSpec

# SHA-pinned action pattern: owner/repo@40hexchars
_SHA_PIN_RE = re.compile(r"^[0-9a-fA-F]{40}$")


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
    except yaml.YAMLError as exc:
        warnings.warn(
            f"Could not parse gh-aw lock file {lock_path}: {exc}",
            UserWarning,
            stacklevel=2,
        )
        return []

    if not isinstance(data, dict):
        warnings.warn(
            f"gh-aw lock file {lock_path} does not contain a YAML mapping",
            UserWarning,
            stacklevel=2,
        )
        return []

    jobs_dict = data.get("jobs", {})
    if not isinstance(jobs_dict, dict):
        warnings.warn(
            f"gh-aw lock file {lock_path} has no valid jobs mapping",
            UserWarning,
            stacklevel=2,
        )
        return []

    result: list[LockJobSpec] = []
    for job_id, job_data in jobs_dict.items():
        if not isinstance(job_data, dict):
            warnings.warn(
                f"Skipping malformed job {job_id!r} in gh-aw lock file {lock_path}: expected a mapping",
                UserWarning,
                stacklevel=2,
            )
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

        local_actions = [use for use in uses_list if use.startswith("./")]
        # Keep the historical unpinned_actions list intact for compatibility;
        # local action paths are separately classified and are not remote refs.
        unpinned: list[str] = [
            u for u in uses_list
            if not _is_sha_pinned(u)
        ]

        result.append(
            LockJobSpec(
                job_id=str(job_id),
                uses=uses_list,
                unpinned_actions=unpinned,
                local_actions=local_actions,
                id_token_write=id_token_write,
                permissions=permissions,
            )
        )

    return result


def _is_sha_pinned(reference: str) -> bool:
    if reference.startswith("./"):
        return False
    if reference.count("@") != 1:
        return False
    _, separator, ref = reference.rpartition("@")
    return bool(separator and _SHA_PIN_RE.fullmatch(ref))
