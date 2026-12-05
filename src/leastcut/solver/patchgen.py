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

import hashlib
import io
import json
import re
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from leastcut.models import CutAction, CutResult, IAMPrincipal, PolicyStatement
from leastcut.parsers.terraform_hcl import parse_terraform_file
from leastcut.solver.diff import apply_cut_action_to_principal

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


def _hcl_value(value: Any) -> str:
    if isinstance(value, str):
        return _hcl_string(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_hcl_value(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(
            f"{key} = {_hcl_value(item)}" for key, item in value.items()
        ) + " }"
    return _hcl_string(str(value))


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
            fields.append("Condition = " + _hcl_value(s.conditions))
        if s.principals:
            fields.append("Principal = " + _hcl_value(s.principals))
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


def _patch_tf_jsonencode_attribute(
    original_text: str,
    resource_type: str,
    resource_name: str,
    attribute: str,
    new_statements,
) -> str:
    """
    Replace a policy-valued jsonencode attribute in a named Terraform resource.
    """
    # Locate the resource block header
    header = f'resource "{resource_type}" "{resource_name}"'
    header_idx = original_text.find(header)
    if header_idx == -1:
        return original_text

    # Find the requested attribute within the resource block.
    window = original_text[header_idx : header_idx + 8192]
    attr = re.escape(attribute)
    m = re.search(rf"(?<![A-Za-z_]){attr}\s*=\s*jsonencode\(", window)
    if m is None:
        # Data-source policy reference: policy = data.aws_iam_policy_document.NAME.json
        # Replace the reference with an inline jsonencode body.
        m2 = re.search(
            rf"(?<![A-Za-z_]){attr}\s*=\s*data\.aws_iam_policy_document\.[\w-]+\.json",
            window,
        ) if attribute == "policy" else None
        if m2 is None:
            return original_text
        new_body = _statements_to_hcl_jsonencode(new_statements)
        return (
            original_text[: m2.start() + header_idx]
            + f"{attribute} = "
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
        + f"{attribute} = "
        + new_body
        + original_text[abs_close + 1 :]
    )


def _patch_tf_policy_body(original_text: str, policy_name: str, new_statements) -> str:
    return _patch_tf_jsonencode_attribute(
        original_text, "aws_iam_policy", policy_name, "policy", new_statements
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


_CONDITION_INVERSES = {
    "stringequals": "StringNotEquals",
    "stringnotequals": "StringEquals",
    "stringlike": "StringNotLike",
    "stringnotlike": "StringLike",
    "stringequalsignorecase": "StringNotEqualsIgnoreCase",
    "stringnotequalsignorecase": "StringEqualsIgnoreCase",
    "arnequals": "ArnNotEquals",
    "arnnotequals": "ArnEquals",
    "arnlike": "ArnNotLike",
    "arnnotlike": "ArnLike",
    "ipaddress": "NotIpAddress",
    "notipaddress": "IpAddress",
    "numericequals": "NumericNotEquals",
    "numericnotequals": "NumericEquals",
    "numericlessthan": "NumericGreaterThanEquals",
    "numericlessthanequals": "NumericGreaterThan",
    "numericgreaterthan": "NumericLessThanEquals",
    "numericgreaterthanequals": "NumericLessThan",
    "dateequals": "DateNotEquals",
    "datenotequals": "DateEquals",
    "datelessthan": "DateGreaterThanEquals",
    "datelessthanequals": "DateGreaterThan",
    "dategreaterthan": "DateLessThanEquals",
    "dategreaterthanequals": "DateLessThan",
    "null": "Null",
    "bool": "Bool",
}


def _action_deny_statements(action: CutAction) -> list[PolicyStatement]:
    """Convert a supported restrictive CutAction into explicit Deny statements."""
    details = action.details
    if action.action_type == "add_deny":
        return [PolicyStatement(
            effect="Deny",
            actions=[str(details.get("action", "*"))],
            resources=[str(details.get("resource", "*"))],
            not_resources=[str(value) for value in details.get("not_resources", [])],
            conditions=details.get("conditions", {}) or {},
        )]
    if action.action_type == "scope_resource":
        resources = [str(value) for value in details.get("resources", [])]
        if not resources:
            raise ValueError("scope_resource action requires at least one retained resource")
        return [PolicyStatement(
            effect="Deny",
            actions=[str(details.get("action", "*"))],
            not_resources=resources,
        )]
    if action.action_type == "add_condition":
        requested = details.get("condition", {})
        if not isinstance(requested, dict) or not requested:
            raise ValueError("add_condition action requires a non-empty condition")
        denies: list[PolicyStatement] = []
        for operator, key_values in requested.items():
            if not isinstance(key_values, dict):
                raise TypeError(f"Invalid add_condition value for {operator}")
            prefix, separator, base = str(operator).partition(":")
            base_operator = base if separator else str(operator)
            if_exists = base_operator.casefold().endswith("ifexists")
            if if_exists:
                base_operator = base_operator[:-8]
            inverse = _CONDITION_INVERSES.get(base_operator.casefold())
            if inverse is None:
                raise ValueError(f"Cannot safely invert condition operator: {operator}")
            if separator:
                if prefix.casefold() == "foranyvalue":
                    inverse_prefix = "ForAllValues"
                elif prefix.casefold() == "forallvalues":
                    inverse_prefix = "ForAnyValue"
                else:
                    raise ValueError(f"Cannot safely invert condition operator: {operator}")
                inverse = f"{inverse_prefix}:{inverse}"
            for key, value in key_values.items():
                normalized_base = base_operator.casefold()
                if normalized_base in {"bool", "null"}:
                    value_items = value if isinstance(value, list) else [value]
                    value = [not (item if isinstance(item, bool) else str(item).casefold() == "true") for item in value_items]
                deny_conditions = {inverse: {str(key): value}}
                if if_exists:
                    # The original IfExists condition matches absent keys.
                    # Require key presence before applying its inverse.
                    deny_conditions["Null"] = {str(key): "false"}
                denies.append(PolicyStatement(
                    effect="Deny",
                    actions=[str(details.get("action", "*"))],
                    resources=["*"],
                    conditions=deny_conditions,
                ))
        return denies
    return []


def _local_tf_principals(
    file_path: Path,
    text: str,
    supplied_principals: list[IAMPrincipal],
) -> list[IAMPrincipal]:
    parsed: list[IAMPrincipal] = []
    if file_path.is_file():
        try:
            parsed, _ = parse_terraform_file(file_path)
        except Exception:  # noqa: BLE001 - patching must continue to safe diagnostics
            parsed = []
    if parsed:
        return parsed
    for match in re.finditer(r'resource\s+"aws_iam_(role|user|group)"\s+"([^\"]+)"', text):
        kind, name = match.groups()
        candidate = next((p for p in supplied_principals if p.name == name and p.kind == kind), None)
        if candidate is not None:
            parsed.append(candidate)
        else:
            parsed.append(IAMPrincipal(id=name, name=name, kind=kind))
    return parsed


def _principal_matches_target(principal: IAMPrincipal, target_id: str) -> bool:
    if target_id in {principal.id, principal.name, principal.arn}:
        return True
    marker = f":{principal.kind}/"
    return target_id.endswith((marker + principal.name, marker + principal.name.split("/")[-1]))


def _append_inline_deny_resource(
    text: str,
    principal: IAMPrincipal,
    actions: list[CutAction],
) -> str:
    statements = [
        statement
        for action in actions
        for statement in _action_deny_statements(action)
    ]
    if not statements:
        return text
    resource_type = {
        "role": "aws_iam_role_policy",
        "user": "aws_iam_user_policy",
        "group": "aws_iam_group_policy",
    }.get(principal.kind)
    identity_type = f"aws_iam_{principal.kind}"
    if resource_type is None or f'resource "{identity_type}" "{principal.name}"' not in text:
        return text
    token = hashlib.sha1(principal.id.encode("utf-8")).hexdigest()[:10]
    label = f"leastcut_deny_{token}"
    existing_labels = set(re.findall(r'resource\s+"[^"]+"\s+"([^"]+)"', text))
    suffix = 1
    base_label = label
    while label in existing_labels:
        label = f"{base_label}_{suffix}"
        suffix += 1
    ref_attribute = {"role": "role", "user": "user", "group": "group"}[principal.kind]
    block = (
        f'\nresource "{resource_type}" "{label}" {{\n'
        f'  name = "leastcut-deny-{token}"\n'
        f'  {ref_attribute} = {identity_type}.{principal.name}.name\n'
        f'  policy = {_statements_to_hcl_jsonencode(statements)}\n'
        "}\n"
    )
    return text.rstrip() + "\n" + block


def _snapshot_identity_matches(item: dict, target_id: str) -> bool:
    candidates = {
        str(item.get("UserName") or ""),
        str(item.get("RoleName") or ""),
        str(item.get("GroupName") or ""),
        str(item.get("Arn") or ""),
    }
    if target_id in candidates:
        return True
    arn = str(item.get("Arn") or "")
    if ":role/" in arn:
        role_path = arn.split(":role/", 1)[1]
        return target_id in {role_path, role_path.rsplit("/", 1)[-1]}
    return False


def _apply_snapshot_trust_action(item: dict, action: CutAction) -> bool:
    """Apply pin_oidc_sub to a role's serialized trust policy."""
    raw_policy = item.get("AssumeRolePolicyDocument")
    if isinstance(raw_policy, str):
        try:
            policy = json.loads(raw_policy)
        except json.JSONDecodeError:
            return False
    elif isinstance(raw_policy, dict):
        policy = raw_policy
    else:
        return False
    if not isinstance(policy, dict):
        return False
    condition = action.details.get("condition")
    if not isinstance(condition, dict):
        subject = action.details.get("sub") or action.details.get("subject")
        if not subject:
            raise ValueError("pin_oidc_sub requires details.condition or details.sub")
        key = str(action.details.get("condition_key", "token.actions.githubusercontent.com:sub"))
        condition = {"StringEquals": {key: subject}}
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    changed = False
    for statement in statements:
        if not isinstance(statement, dict) or str(statement.get("Effect", "")).casefold() != "allow":
            continue
        actions = statement.get("Action", [])
        actions = [actions] if isinstance(actions, str) else actions
        if not any(
            str(value).casefold() in {"sts:assumerolewithwebidentity", "sts:*", "*"}
            for value in actions
        ):
            continue
        current = statement.setdefault("Condition", {})
        if not isinstance(current, dict):
            raise TypeError("Role trust policy Condition must be a mapping")
        for operator, values in condition.items():
            if not isinstance(values, dict):
                raise TypeError("pin_oidc_sub condition values must be mappings")
            existing = current.setdefault(operator, {})
            if not isinstance(existing, dict):
                raise TypeError("Role trust condition operator must contain a mapping")
            existing.update(values)
        changed = True
    if changed:
        item["AssumeRolePolicyDocument"] = (
            json.dumps(policy) if isinstance(raw_policy, str) else policy
        )
    return changed


def _patch_iam_snapshot(data: dict, actions: list[CutAction]) -> bool:
    changed = False
    identity_lists = (
        ("UserDetailList", "UserPolicyList", "user"),
        ("RoleDetailList", "RolePolicyList", "role"),
        ("GroupDetailList", "GroupPolicyList", "group"),
    )
    for entries_key, policies_key, kind in identity_lists:
        entries = data.get(entries_key)
        if not isinstance(entries, list):
            continue
        for item in entries:
            if not isinstance(item, dict):
                continue
            target_actions = [a for a in actions if _snapshot_identity_matches(item, a.target_id)]
            deny_actions = [
                a for a in target_actions
                if a.action_type in {"add_deny", "scope_resource", "add_condition"}
            ]
            if deny_actions:
                statements = [s for a in deny_actions for s in _action_deny_statements(a)]
                digest = hashlib.sha1(str(item.get("Arn", item.get(f"{kind.title()}Name", ""))).encode()).hexdigest()[:10]
                item.setdefault(policies_key, []).append({
                    "PolicyName": f"LeastCutDeny-{digest}",
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [_build_statement_dict(s) for s in statements],
                    },
                })
                changed = True
            for action in target_actions:
                if action.action_type == "pin_oidc_sub" and kind == "role":
                    changed = _apply_snapshot_trust_action(item, action) or changed
                if action.action_type != "add_owner_tag":
                    continue
                owner = str(action.details.get("owner", ""))
                tags = item.setdefault("Tags", [])
                if isinstance(tags, list):
                    existing = next((tag for tag in tags if isinstance(tag, dict) and tag.get("Key") == "owner"), None)
                    if existing is None:
                        tags.append({"Key": "owner", "Value": owner})
                    else:
                        existing["Value"] = owner
                    changed = True
    return changed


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
    principals: list[IAMPrincipal] | None = None,
) -> dict[Path, str]:
    """
    Generate file-level patches from a CutResult.

    Returns dict[Path, str] — only files whose text actually changed.
    """
    result: dict[Path, str] = {}
    if not original_files:
        return result
    supplied_principals = list(principals or [])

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
            local_principals = _local_tf_principals(
                Path(file_path), original_text, supplied_principals
            )
            for pol in cut.modified_policies:
                attempt = _patch_tf_policy_body(
                    patched_text, pol.id, pol.statements
                )
                if attempt != patched_text:
                    patched_text = attempt
            for local_principal in local_principals:
                relevant: list[CutAction] = []
                for action in cut.actions:
                    if _principal_matches_target(local_principal, action.target_id):
                        relevant.append(action)
                        continue
                    supplied = next(
                        (p for p in supplied_principals if p.id == action.target_id),
                        None,
                    )
                    if supplied is not None and supplied.kind == local_principal.kind and (
                        supplied.name == local_principal.name
                        or _principal_matches_target(local_principal, supplied.arn)
                    ):
                        relevant.append(action)

                for action in relevant:
                    if action.action_type == "add_owner_tag":
                        patched_text = _inject_owner_tag(
                            patched_text,
                            local_principal.name,
                            str(action.details.get("owner", "")),
                        )
                    elif action.action_type == "pin_oidc_sub":
                        updated = apply_cut_action_to_principal(local_principal, action)
                        if updated.assume_role_policy is not None and updated.assume_role_policy != local_principal.assume_role_policy:
                            patched_text = _patch_tf_jsonencode_attribute(
                                patched_text,
                                f"aws_iam_{local_principal.kind}",
                                local_principal.name,
                                "assume_role_policy",
                                updated.assume_role_policy.statements,
                            )

                deny_actions = [
                    action for action in relevant
                    if action.action_type in {"add_deny", "scope_resource", "add_condition"}
                ]
                if deny_actions:
                    patched_text = _append_inline_deny_resource(
                        patched_text, local_principal, deny_actions
                    )
            if patched_text != original_text:
                result[Path(file_path)] = patched_text

        elif suffix == ".json":
            try:
                data = json.loads(original_text)
            except json.JSONDecodeError:
                continue
            if not isinstance(data, dict):
                continue
            changed = False
            changed = _patch_iam_snapshot(data, cut.actions)
            for pol in cut.modified_policies:
                if pol.source_path and Path(pol.source_path).resolve() != Path(file_path).resolve():
                    continue
                source_match = getattr(pol, "source_path", "") == str(file_path)
                id_match = str(data.get("Id", "")) == pol.id or str(data.get("Id", "")) == pol.name
                if source_match or id_match:
                    data["Statement"] = [
                        _build_statement_dict(s) for s in pol.statements
                    ]
                    changed = True
                    break
            if "Statement" in data:
                for action in cut.actions:
                    if action.target_id not in {str(data.get("Id", "")), str(data.get("PolicyName", ""))}:
                        continue
                    statements = _action_deny_statements(action)
                    if statements:
                        existing = data.get("Statement", [])
                        if isinstance(existing, dict):
                            existing = [existing]
                        data["Statement"] = list(existing) + [
                            _build_statement_dict(statement) for statement in statements
                        ]
                        changed = True
            if changed:
                result[Path(file_path)] = json.dumps(data, indent=2) + "\n"

    return result
