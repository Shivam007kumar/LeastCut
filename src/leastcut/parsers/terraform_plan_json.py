"""Parse resolved IAM resources from ``terraform show -json`` plan output.

Terraform has already evaluated modules, ``for_each``, ``count``, and locals
in this representation, so this parser walks the expanded planned resource
tree instead of attempting to evaluate HCL expressions itself.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from leastcut.models import IAMPrincipal, PolicyDocument, PolicyStatement


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _string_list(value: Any) -> list[str]:
    return [str(item) for item in _as_list(value) if item is not None]


def _parse_policy(value: Any, *, doc_id: str, name: str = "", arn: str = "") -> PolicyDocument:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            value = {}
    if not isinstance(value, dict):
        value = {}

    raw_statements = value.get("Statement", value.get("statement", []))
    statements: list[PolicyStatement] = []
    for raw in _as_list(raw_statements):
        if not isinstance(raw, dict):
            continue
        action = raw.get("Action", raw.get("action"))
        not_action = raw.get("NotAction", raw.get("not_action"))
        resource = raw.get("Resource", raw.get("resource"))
        not_resource = raw.get("NotResource", raw.get("not_resource"))
        raw_principal = raw.get("Principal", raw.get("principal", {}))
        principals: dict[str, list[str]] = {}
        if isinstance(raw_principal, dict):
            principals = {
                str(kind): _string_list(principal_values)
                for kind, principal_values in raw_principal.items()
            }
        elif raw_principal:
            principals["AWS"] = _string_list(raw_principal)

        raw_conditions = raw.get("Condition", raw.get("condition", {}))
        conditions: dict[str, dict[str, Any]] = {}
        if isinstance(raw_conditions, dict):
            for operator, entries in raw_conditions.items():
                if isinstance(entries, dict):
                    conditions[str(operator)] = {
                        str(key): values if isinstance(values, (list, str, int, bool)) else str(values)
                        for key, values in entries.items()
                    }

        statements.append(PolicyStatement(
            sid=str(raw.get("Sid", raw.get("sid", "")) or ""),
            effect=str(raw.get("Effect", raw.get("effect", "Allow")) or "Allow"),
            actions=_string_list(action),
            not_actions=_string_list(not_action),
            resources=_string_list(resource),
            not_resources=_string_list(not_resource),
            conditions=conditions,
            principals=principals,
        ))

    return PolicyDocument(
        id=doc_id,
        name=name or doc_id,
        arn=arn,
        statements=statements,
        managed_by_aws=":policy/" in arn and ":aws:policy/" in arn,
        content_unknown=not bool(statements) and bool(arn),
    )


def _walk_modules(module: dict[str, Any]):
    for resource in module.get("resources", []) or []:
        if isinstance(resource, dict) and resource.get("mode", "managed") == "managed":
            yield resource
    for child in module.get("child_modules", []) or []:
        if isinstance(child, dict):
            yield from _walk_modules(child)


def _principal_aliases(resource: dict[str, Any], values: dict[str, Any]) -> set[str]:
    aliases = {str(resource.get("address", ""))}
    for key in ("name", "arn", "id"):
        if values.get(key):
            aliases.add(str(values[key]))
    aliases.discard("")
    return aliases


def parse_terraform_plan_json(plan_path: Path) -> tuple[list[IAMPrincipal], list[PolicyDocument]]:
    """Parse IAM principals and policies from a saved Terraform plan JSON."""
    data = json.loads(Path(plan_path).read_text(encoding="utf-8"))
    planned = data.get("planned_values", {}) if isinstance(data, dict) else {}
    root_module = planned.get("root_module", {}) if isinstance(planned, dict) else {}
    resources = list(_walk_modules(root_module)) if isinstance(root_module, dict) else []

    principal_resources: list[tuple[dict[str, Any], dict[str, Any]]] = []
    policy_resources: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for resource in resources:
        resource_type = str(resource.get("type", ""))
        values = resource.get("values") or {}
        if not isinstance(values, dict):
            continue
        if resource_type in {"aws_iam_role", "aws_iam_user", "aws_iam_group"}:
            principal_resources.append((resource, values))
        elif resource_type == "aws_iam_policy":
            policy_resources.append((resource, values))

    principals: list[IAMPrincipal] = []
    principal_by_alias: dict[str, IAMPrincipal] = {}
    aliases_by_id: dict[str, set[str]] = {}
    for resource, values in principal_resources:
        resource_type = str(resource.get("type", ""))
        kind = resource_type.removeprefix("aws_iam_")
        address = str(resource.get("address", ""))
        name = str(values.get("name") or resource.get("name") or address)
        arn = str(values.get("arn") or "")
        principal_id = arn or address or name
        raw_tags = values.get("tags")
        principal = IAMPrincipal(
            id=principal_id,
            name=name,
            kind=kind,
            arn=arn,
            tags=(
                {str(k): str(v) for k, v in raw_tags.items()}
                if isinstance(raw_tags, dict)
                else {}
            ),
        )
        boundary_arn = values.get("permissions_boundary")
        if isinstance(boundary_arn, dict):
            boundary_arn = boundary_arn.get("arn") or boundary_arn.get("policy_arn")
        if boundary_arn:
            principal.permissions_boundary = _parse_policy(
                {}, doc_id=str(boundary_arn), name=str(boundary_arn), arn=str(boundary_arn)
            )
        if kind == "role" and values.get("assume_role_policy"):
            principal.assume_role_policy = _parse_policy(
                values["assume_role_policy"],
                doc_id=f"trust-{principal_id}",
                name=f"{name}-trust",
            )
        principals.append(principal)
        aliases = _principal_aliases(resource, values)
        aliases.add(principal_id)
        aliases_by_id[principal_id] = aliases
        for alias in aliases:
            principal_by_alias[alias] = principal

    policies: list[PolicyDocument] = []
    policy_by_arn: dict[str, PolicyDocument] = {}
    for resource, values in policy_resources:
        address = str(resource.get("address", ""))
        arn = str(values.get("arn") or "")
        name = str(values.get("name") or resource.get("name") or address)
        policy = _parse_policy(
            values.get("policy"),
            doc_id=arn or address or name,
            name=name,
            arn=arn,
        )
        policies.append(policy)
        for alias in (arn, address, name, str(values.get("id") or "")):
            if alias:
                policy_by_arn[alias] = policy

    for principal in principals:
        boundary = principal.permissions_boundary
        if boundary is not None and boundary.arn in policy_by_arn:
            principal.permissions_boundary = policy_by_arn[boundary.arn]

    # Inline role/user policies appear as separate Terraform resources.
    for resource in resources:
        resource_type = str(resource.get("type", ""))
        if resource_type not in {"aws_iam_role_policy", "aws_iam_user_policy"}:
            continue
        values = resource.get("values") or {}
        if not isinstance(values, dict):
            continue
        owner = str(values.get("role") or values.get("user") or "")
        principal = principal_by_alias.get(owner)
        if principal is None:
            continue
        address = str(resource.get("address", ""))
        name = str(values.get("name") or resource.get("name") or address)
        policy = _parse_policy(
            values.get("policy"),
            doc_id=address or f"inline-{principal.id}-{name}",
            name=name,
        )
        principal.inline_policies.append(policy)
        policies.append(policy)

    # Attach managed or locally declared policies to roles and users.
    for resource in resources:
        resource_type = str(resource.get("type", ""))
        if resource_type not in {
            "aws_iam_role_policy_attachment",
            "aws_iam_user_policy_attachment",
        }:
            continue
        values = resource.get("values") or {}
        if not isinstance(values, dict):
            continue
        owner_key = "role" if resource_type == "aws_iam_role_policy_attachment" else "user"
        principal = principal_by_alias.get(str(values.get(owner_key) or ""))
        if principal is None:
            continue
        arn = str(values.get("policy_arn") or "")
        policy = policy_by_arn.get(arn)
        if policy is None:
            policy = _parse_policy(
                {}, doc_id=arn or str(resource.get("address", "")), name=arn, arn=arn
            )
            policies.append(policy)
            if arn:
                policy_by_arn[arn] = policy
        if all(existing.id != policy.id for existing in principal.attached_policies):
            principal.attached_policies.append(policy)

    return principals, policies
