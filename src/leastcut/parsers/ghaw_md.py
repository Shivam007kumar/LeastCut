"""
Parse GitHub Actions Workflow markdown (.md) frontmatter files into WorkflowSpec objects.

parse_ghaw_markdown(md_path: Path) -> WorkflowSpec
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from leastcut.models import WorkflowSpec
from leastcut.parsers.ghaw_lock import parse_ghaw_lock


def _extract_toolsets(tools_section: Any) -> list[str]:
    """Extract toolset names from the tools.github.toolsets config."""
    if not isinstance(tools_section, dict):
        return []
    github = tools_section.get("github", {})
    if not isinstance(github, dict):
        return []
    toolsets = github.get("toolsets", [])
    if isinstance(toolsets, list):
        return [str(t) for t in toolsets]
    if isinstance(toolsets, str):
        return [toolsets]
    return []


def _extract_bash_allowed(tools_section: Any) -> bool | list[str]:
    """Extract bash permission from tools.bash."""
    if not isinstance(tools_section, dict):
        return False
    bash = tools_section.get("bash")
    if bash is None or bash is False:
        return False
    if bash is True:
        return True
    if isinstance(bash, list):
        return [str(b) for b in bash]
    if isinstance(bash, str):
        return [bash] if bash else False
    return bool(bash)


def _extract_network_allowed(fm: dict) -> list[str]:
    """
    Extract network_allowed from frontmatter.

    Cases:
    - explicit `network_allowed: [...]` list (LeastCut-normalized spelling)
    - `network: {allowed: [...]}` dict
    - `network: "defaults"` string → ["defaults"]
    - `network: [...]` list
    - absent → []
    """
    # Explicit normalized key first
    explicit = fm.get("network_allowed")
    if isinstance(explicit, list):
        return [str(n) for n in explicit]
    if isinstance(explicit, str):
        return [explicit]

    network = fm.get("network")
    if network is None:
        return []
    if isinstance(network, str):
        return [network]
    if isinstance(network, list):
        return [str(n) for n in network]
    if isinstance(network, dict):
        allowed = network.get("allowed", [])
        if isinstance(allowed, list):
            return [str(a) for a in allowed]
        if isinstance(allowed, str):
            return [allowed]
    return []


def _extract_safe_outputs(fm: dict) -> list[str]:
    """Extract safe-outputs keys from frontmatter."""
    so = fm.get("safe-outputs")
    if isinstance(so, dict):
        return list(so.keys())
    return []


def _extract_permissions(fm: dict) -> dict[str, str]:
    """Extract permissions dict from frontmatter."""
    perms = fm.get("permissions")
    if isinstance(perms, dict):
        return {str(k): str(v) for k, v in perms.items()}
    return {}


def _derive_id_token_write_from_lock(md_path: Path, fm: dict) -> bool:
    """
    Derive id_token_write by checking the matching .lock.yml file.
    Falls back to checking permissions.id-token == 'write'.
    """
    # Try the matching .lock.yml file (same stem, same directory)
    lock_path = md_path.parent / (md_path.stem + ".lock.yml")
    if lock_path.exists():
        try:
            jobs = parse_ghaw_lock(lock_path)
            for job in jobs:
                if job.id_token_write:
                    return True
        except Exception:  # noqa: BLE001, S110
            pass

    # Fallback: check frontmatter permissions
    perms = fm.get("permissions", {})
    return bool(isinstance(perms, dict) and perms.get("id-token") == "write")


def _extract_frontmatter(text: str) -> dict:
    """
    Extract YAML frontmatter from a gh-aw .md file.

    Handles:
    - Leading # comment lines before the opening ---
    - YAML keys like `on:` that parse as boolean True (converted to "on")
    - GitHub Actions template expressions (${{ ... }}) that break YAML
    """
    lines = text.splitlines(keepends=True)

    # Skip leading comment/blank lines to find the opening ---
    start_idx = None
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped == "---":
            start_idx = i
            break
        if stripped and not stripped.startswith("#"):
            return {}  # no frontmatter

    if start_idx is None:
        return {}

    # Find closing ---
    end_idx = None
    for i, line in enumerate(lines[start_idx + 1:], start_idx + 1):
        if line.strip() == "---":
            end_idx = i
            break

    if end_idx is None:
        return {}

    fm_text = "".join(lines[start_idx + 1 : end_idx])

    # Neutralize GitHub Actions template expressions that break YAML parsing
    fm_clean = re.sub(r"\$\{\{[^}]*\}\}", '""', fm_text)

    try:
        metadata = yaml.safe_load(fm_clean)
    except yaml.YAMLError:
        # Fallback: drop lines until YAML parses
        fm_lines = fm_clean.splitlines()
        metadata = None
        for n in range(len(fm_lines), 0, -1):
            try:
                parsed = yaml.safe_load("\n".join(fm_lines[:n]))
                if isinstance(parsed, dict) or parsed is None:
                    metadata = parsed
                    break
            except yaml.YAMLError:
                continue

    if not isinstance(metadata, dict):
        return {}

    # Normalize non-string keys (YAML parses `on:` as boolean True)
    normalized: dict[str, Any] = {}
    for k, v in metadata.items():
        key = k if isinstance(k, str) else _yaml_key_to_str(k)
        normalized[key] = v
    return normalized


def _yaml_key_to_str(key: Any) -> str:
    """Convert a non-string YAML key to its string form (True → 'on', etc.)."""
    if key is True:
        return "on"
    if key is False:
        return "false"
    if key is None:
        return "null"
    return str(key)


def parse_ghaw_markdown(md_path: Path) -> WorkflowSpec:
    """
    Parse a GitHub Actions Workflow .md file into a WorkflowSpec.

    Reads YAML frontmatter between --- delimiters (after any leading # comments).
    """
    text = md_path.read_text(encoding="utf-8")

    fm: dict = _extract_frontmatter(text)

    # ID: use file stem
    wf_id = md_path.stem

    # Name: from name: or description: or stem
    name = fm.get("name") or fm.get("description") or wf_id
    if not isinstance(name, str):
        name = str(name)

    source_path = str(md_path)

    permissions = _extract_permissions(fm)

    tools_section = fm.get("tools", {})
    toolsets = _extract_toolsets(tools_section)
    bash_allowed = _extract_bash_allowed(tools_section)

    network_allowed = _extract_network_allowed(fm)

    safe_outputs = _extract_safe_outputs(fm)

    id_token_write = _derive_id_token_write_from_lock(md_path, fm)

    return WorkflowSpec(
        id=wf_id,
        name=name,
        source_path=source_path,
        permissions=permissions,
        toolsets=toolsets,
        bash_allowed=bash_allowed,
        network_allowed=network_allowed,
        id_token_write=id_token_write,
        safe_outputs=safe_outputs,
    )
