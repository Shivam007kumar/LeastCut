"""
Patch generator: convert a CutResult into on-disk file modifications.

generate_patches(cut, original_files) -> dict[Path, str]

Returns a mapping from source Path to fully-patched file text for every
file affected by the cut actions. Keys are always Path objects; values are
the complete updated text (not diffs).

Supported file types:
  .tf   – Terraform HCL: rewrites aws_iam_policy policy bodies (jsonencode).
  .json – IAM JSON policies: rewrites Statement arrays.
  .md   – gh-aw workflow frontmatter: edits toolsets / network / bash via
          ruamel.yaml(typ="rt") so YAML comments survive verbatim.
"""

from __future__ import annotations

import io
import json
import re
from pathlib import Path

from ruamel.yaml import YAML

from leastcut.models import CutAction, CutResult

# ---------------------------------------------------------------------------
# YAML frontmatter helpers (comment-preserving via ruamel.yaml rt)
# ---------------------------------------------------------------------------


def _split_frontmatter(text: str) -> tuple[str, str, str]:
    """
    Split a markdown file into (before_fm, fm_text, body).

    body includes the closing '---' line and everything after it.
    """
    lines = text.splitlines(keepends=True)
    start_idx: int | None = None
    end_idx: int | None = None

    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped == "---":
            if start_idx is None:
                start_idx = i
            else:
                end_idx = i
                break

    if start_idx is None or end_idx is None:
        return "", text, ""

    before = "".join(lines[:start_idx])
    fm = "".join(lines[start_idx + 1 : end_idx])
    body = "".join(lines[end_idx:])
    return before, fm, body


def _apply_md_cut_actions(
    text: str,
    target_wf_id: str,
    actions: list[CutAction],
) -> str:
    """
    Apply trim_toolset and trim_domain CutActions to a gh-aw .md file's
    YAML frontmatter using ruamel.yaml(typ="rt") to preserve comments.
    """
    before, fm_text, body = _split_frontmatter(text)
    if not fm_text:
        return text

    toolsets_to_remove: set[str] = set()
    domains_to_remove: set[str] = set()
    for action in actions:
        if action.target_id != target_wf_id:
            continue
        if action.action_type == "trim_toolset":
            toolsets_to_remove.add(action.details.get("toolset", ""))
        elif action.action_type == "trim_domain":
            domains_to_remove.add(action.details.get("domain", ""))

    if not toolsets_to_remove and not domains_to_remove:
        return text

    yaml = YAML(typ="rt")
    yaml.preserve_quotes = True
    yaml.width = 4096

    try:
        fm_data = yaml.load(fm_text)
    except Exception:  # noqa: BLE001
        return text

    if not isinstance(fm_data, dict):
        return text

    # Trim toolsets under tools.github.toolsets
    if toolsets_to_remove:
        tools = fm_data.get("tools")
        if isinstance(tools, dict):
            github = tools.get("github")
            if isinstance(github, dict):
                toolsets = github.get("toolsets")
                if isinstance(toolsets, list):
                    github["toolsets"] = [
                        t for t in toolsets if t not in toolsets_to_remove
                    ]

    # Trim domains: top-level network_allowed list, network.allowed, or
    # a bare network list
    if domains_to_remove:
        handled = False
        explicit = fm_data.get("network_allowed")
        if isinstance(explicit, list):
            fm_data["network_allowed"] = [
                d for d in explicit if d not in domains_to_remove
            ]
            handled = True
        if not handled:
            network = fm_data.get("network")
            if isinstance(network, dict):
                allowed = network.get("allowed")
                if isinstance(allowed, list):
                    network["allowed"] = [
                        d for d in allowed if d not in domains_to_remove
                    ]
            elif isinstance(network, list):
                fm_data["network"] = [
                    d for d in network if d not in domains_to_remove
                ]

    buf = io.StringIO()
    yaml.dump(fm_data, buf)
    new_fm = buf.getvalue()

    return before + "---\n" + new_fm + body


# ---------------------------------------------------------------------------
# Terraform .tf patch helpers
# ---------------------------------------------------------------------------


def _hcl_string(s: str) -> str:
    """Serialize a literal Terraform string without interpolation or escapes."""
    escaped = s.replace("\\", "\\\\").replace('"', '\\"').replace("${", "$${")
    return '"' + escaped + '"'


def _hcl_list(items: list[str]) -> str:
    if not items:
        return "[]"
    return "[" + ", ".join(_hcl_string(i) for i in items) + "]"


def _statements_to_hcl_jsonencode(statements) -> str:
    """Build a Terraform jsonencode({...}) body in HCL object syntax."""
    stmt_parts: list[str] = []
    for s in statements:
        fields: list[str] = [f"Effect = {_hcl_string(s.effect)}"]
        if s.sid:
            fields.append(f"Sid = {_hcl_string(s.sid)}")
        if s.not_actions:
            fields.append(f"NotAction = {_hcl_list(s.not_actions)}")
        elif s.actions:
            fields.append(f"Action = {_hcl_list(s.actions)}")
        if s.not_resources:
            fields.append(f"NotResource = {_hcl_list(s.not_resources)}")
        elif s.resources:
            fields.append(f"Resource = {_hcl_list(s.resources)}")
        if s.conditions:
            # Serialize conditions as nested HCL maps
            cond_parts: list[str] = []
            for op, kv in s.conditions.items():
                inner = ", ".join(
                    f"{k} = {_hcl_string(v) if isinstance(v, str) else _hcl_list([str(x) for x in v])}"
                    for k, v in (kv.items() if isinstance(kv, dict) else [])
                )
                cond_parts.append(f"{op} = {{ {inner} }}")
            fields.append("Condition = { " + ", ".join(cond_parts) + " }")
        stmt_parts.append("      {\n        " + "\n        ".join(fields) + "\n      }")

    stmt_block = ",\n".join(stmt_parts) if stmt_parts else ""
    return (
        'jsonencode({\n'
        '    Version = "2012-10-17"\n'
        '    Statement = [\n'
        f"{stmt_block}\n"
        '    ]\n'
        '  })'
    )


def _find_jsonencode_end(text: str, start: int) -> int | None:
    """From the '(' at *start*, scan balanced parens to its matching ')'."""
    depth = 0
    i = start
    in_str = False
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _patch_tf_policy_body(
    original_text: str, policy_name: str, new_statements
) -> str:
    """
    Replace the jsonencode(...) policy body of the aws_iam_policy resource
    named *policy_name* with new statements serialized in HCL syntax.
    """
    # Locate the resource block header
    header = f'resource "aws_iam_policy" "{policy_name}"'
    header_idx = original_text.find(header)
    if header_idx == -1:
        return original_text

    # Find 'policy = jsonencode(' after the header (within ~8 KB).
    # Negative lookbehind so 'assume_role_policy = jsonencode(' does NOT match.
    window = original_text[header_idx : header_idx + 8192]
    m = re.search(r"(?<![A-Za-z_])policy\s*=\s*jsonencode\(", window)
    if m is None:
        # Data-source policy reference: policy = data.aws_iam_policy_document.NAME.json
        # Replace the reference with an inline jsonencode body.
        m2 = re.search(
            r"(?<![A-Za-z_])policy\s*=\s*data\.aws_iam_policy_document\.[\w-]+\.json",
            window,
        )
        if m2 is None:
            return original_text
        new_body = _statements_to_hcl_jsonencode(new_statements)
        return (
            original_text[: m2.start() + header_idx]
            + "policy = "
            + new_body
            + original_text[m2.end() + header_idx :]
        )

    open_paren_rel = m.end() - 1  # position of '('
    close_rel = _find_jsonencode_end(window, open_paren_rel)
    if close_rel is None:
        return original_text

    abs_close = header_idx + close_rel

    new_body = _statements_to_hcl_jsonencode(new_statements)
    return (
        original_text[: m.start() + header_idx]
        + "policy = "
        + new_body
        + original_text[abs_close + 1 :]
    )


def _inject_owner_tag(
    original_text: str,
    principal_id: str,
    owner_email: str,
) -> str:
    """
    Add (or merge into) the `tags` block of the aws_iam_role / aws_iam_user
    resource named *principal_id* so the patched Terraform carries the
    FinOps owner email.
    """
    for rtype in ("aws_iam_role", "aws_iam_user"):
        header = f'resource "{rtype}" "{principal_id}"'
        idx = original_text.find(header)
        if idx == -1:
            continue
        # Find the opening brace of the block
        brace_rel = original_text.find("{", idx)
        if brace_rel == -1:
            continue
        # Bound the window at this block's closing brace (a '}' at
        # column 0) so we never leak into the next resource.
        close_abs = original_text.find("\n}", brace_rel)
        if close_abs == -1:
            close_abs = min(brace_rel + 4096, len(original_text))
        window = original_text[brace_rel:close_abs]
        m = re.search(r"^[ \t]*tags[ \t]*=[ \t]*\{", window, re.MULTILINE)
        if m is not None:
            # Merge owner into the existing tags map
            tag_open_abs = brace_rel + m.start()
            close_rel = window.find("}", m.end())
            if close_rel == -1:
                continue
            existing_block = window[m.start() : close_rel]
            owner_match = re.search(
                r"(?m)^([ \t]*owner[ \t]*=[ \t]*).*$", existing_block
            )
            if owner_match:
                new_block = (
                    existing_block[: owner_match.start()]
                    + owner_match.group(1)
                    + _hcl_string(owner_email)
                    + existing_block[owner_match.end() :]
                )
            else:
                new_block = (
                    existing_block.rstrip()
                    + f"\n    owner = {_hcl_string(owner_email)}\n  "
                )
            return (
                original_text[:tag_open_abs]
                + new_block
                + original_text[brace_rel + close_rel :]
            )
        # No tags block: insert one right after the opening brace line
        insert_at = brace_rel + 1
        line_end = original_text.find("\n", brace_rel)
        if line_end != -1:
            insert_at = line_end + 1
        tag_block = f"  tags = {{\n    owner = {_hcl_string(owner_email)}\n  }}\n"
        return original_text[:insert_at] + tag_block + original_text[insert_at:]
    return original_text


# ---------------------------------------------------------------------------
# IAM JSON statement serialization
# ---------------------------------------------------------------------------


def _build_statement_dict(stmt) -> dict:
    d: dict = {"Effect": stmt.effect}
    if stmt.sid:
        d["Sid"] = stmt.sid
    if stmt.not_actions:
        d["NotAction"] = stmt.not_actions
    elif stmt.actions:
        d["Action"] = stmt.actions
    if stmt.not_resources:
        d["NotResource"] = stmt.not_resources
    elif stmt.resources:
        d["Resource"] = stmt.resources
    if stmt.conditions:
        d["Condition"] = stmt.conditions
    if stmt.principals:
        d["Principal"] = stmt.principals
    return d


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def generate_patches(
    cut: CutResult,
    original_files: dict[Path, str],
) -> dict[Path, str]:
    """
    Generate file-level patches from a CutResult.

    Returns dict[Path, str] — only files whose text actually changed.
    """
    result: dict[Path, str] = {}
    if not original_files:
        return result

    targeted_workflows: set[str] = set()
    for action in cut.actions:
        if action.action_type in ("trim_toolset", "trim_domain"):
            targeted_workflows.add(action.target_id)

    for file_path, original_text in original_files.items():
        suffix = Path(file_path).suffix.lower()

        if suffix == ".md":
            wf_id = Path(file_path).stem
            if wf_id not in targeted_workflows:
                continue
            patched = _apply_md_cut_actions(original_text, wf_id, cut.actions)
            if patched != original_text:
                result[Path(file_path)] = patched

        elif suffix == ".tf":
            patched_text = original_text
            for pol in cut.modified_policies:
                if not pol.statements:
                    # Empty replacement still needs writing (strips escalation)
                    pass
                attempt = _patch_tf_policy_body(
                    patched_text, pol.name, pol.statements
                )
                if attempt != patched_text:
                    patched_text = attempt
            # Inject FinOps owner tags
            for action in cut.actions:
                if action.action_type != "add_owner_tag":
                    continue
                owner = str(action.details.get("owner", ""))
                attempt = _inject_owner_tag(
                    patched_text, action.target_id, owner
                )
                if attempt != patched_text:
                    patched_text = attempt
            if patched_text != original_text:
                result[Path(file_path)] = patched_text

        elif suffix == ".json":
            try:
                data = json.loads(original_text)
            except json.JSONDecodeError:
                continue
            changed = False
            for pol in cut.modified_policies:
                if pol.statements and (
                    not getattr(pol, "source_path", "")
                    or pol.source_path == str(file_path)
                ):
                    data["Statement"] = [
                        _build_statement_dict(s) for s in pol.statements
                    ]
                    changed = True
                    break
            if changed:
                result[Path(file_path)] = json.dumps(data, indent=2) + "\n"

    return result
