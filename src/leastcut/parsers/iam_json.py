"""
Parse AWS IAM JSON structures into PolicyDocument and IAMPrincipal objects.

parse_iam_policy_document(data: dict) -> PolicyDocument
parse_iam_authorization_details(data: dict) -> tuple[list[IAMPrincipal], list[PolicyDocument]]
"""
from __future__ import annotations

from typing import Any

from leastcut.models import IAMPrincipal, PolicyDocument, PolicyStatement

_DEFAULT_ACCOUNT = "123456789012"


def _coerce_list(value: Any) -> list[str]:
    """Normalize string or list to a list of strings."""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _parse_statement(stmt: dict) -> PolicyStatement:
    """Convert a single IAM JSON statement dict to PolicyStatement."""
    effect = stmt.get("Effect", "Allow")

    actions: list[str] = []
    not_actions: list[str] = []
    if "NotAction" in stmt:
        not_actions = _coerce_list(stmt["NotAction"])
    elif "Action" in stmt:
        actions = _coerce_list(stmt["Action"])

    resources: list[str] = []
    not_resources: list[str] = []
    if "NotResource" in stmt:
        not_resources = _coerce_list(stmt["NotResource"])
    elif "Resource" in stmt:
        resources = _coerce_list(stmt["Resource"])

    conditions: dict[str, dict[str, Any]] = {}
    raw_cond = stmt.get("Condition", {})
    if isinstance(raw_cond, dict):
        for op, kv in raw_cond.items():
            if isinstance(kv, dict):
                conditions[op] = {}
                for k, v in kv.items():
                    conditions[op][k] = _coerce_list(v) if isinstance(v, list) else v

    principals: dict[str, list[str]] = {}
    raw_principal = stmt.get("Principal")
    if isinstance(raw_principal, dict):
        for ptype, parns in raw_principal.items():
            principals[ptype] = _coerce_list(parns)
    elif isinstance(raw_principal, str):
        if raw_principal == "*":
            principals["AWS"] = ["*"]
        else:
            principals["AWS"] = [raw_principal]

    sid = stmt.get("Sid", "")

    return PolicyStatement(
        sid=sid,
        effect=effect,
        actions=actions,
        not_actions=not_actions,
        resources=resources,
        not_resources=not_resources,
        conditions=conditions,
        principals=principals,
    )


def parse_iam_policy_document(data: dict) -> PolicyDocument:
    """
    Parse a standalone AWS IAM JSON policy document dict into a PolicyDocument.

    Expected format:
    {
      "Version": "2012-10-17",
      "Statement": [...]
    }
    """
    stmts_raw = data.get("Statement", [])
    if isinstance(stmts_raw, dict):
        stmts_raw = [stmts_raw]

    statements = [_parse_statement(s) for s in stmts_raw if isinstance(s, dict)]

    policy_id = data.get("Id", "iam-policy")
    return PolicyDocument(
        id=str(policy_id),
        name=str(policy_id),
        statements=statements,
    )


def _parse_attached_policy_list(policy_list: list[dict]) -> list[PolicyDocument]:
    """Parse a list of AttachedPolicy or PolicyDetail objects."""
    docs: list[PolicyDocument] = []
    for pol in policy_list:
        if not isinstance(pol, dict):
            continue
        policy_name = pol.get("PolicyName", "")
        policy_arn = pol.get("PolicyArn", "")
        policy_doc = pol.get("PolicyDocument")

        if policy_doc and isinstance(policy_doc, dict):
            doc = parse_iam_policy_document(policy_doc)
            doc = doc.model_copy(update={
                "id": policy_name or doc.id,
                "name": policy_name or doc.name,
                "arn": policy_arn,
                "managed_by_aws": policy_arn.startswith("arn:aws:iam::aws:policy/"),
            })
            docs.append(doc)
        elif policy_name:
            # Stub without body
            docs.append(PolicyDocument(
                id=policy_name,
                name=policy_name,
                arn=policy_arn,
                managed_by_aws=policy_arn.startswith("arn:aws:iam::aws:policy/"),
                content_unknown=True,
            ))
    return docs


def _resolve_attached(
    pol_ref: Any,
    managed_policies: dict[str, PolicyDocument],
) -> PolicyDocument | None:
    """
    Resolve an AttachedManagedPolicies entry to a PolicyDocument.

    Known ARNs resolve to the parsed body; unknown ARNs (typically AWS-managed
    policies whose content is not embedded in the snapshot) produce a visible
    stub marked content_unknown so evaluators conservatively over-approximate it.
    """
    arn = pol_ref.get("PolicyArn", "") if isinstance(pol_ref, dict) else ""
    if not arn:
        return None
    if arn in managed_policies:
        return managed_policies[arn]
    name = arn.split("/")[-1] or arn
    return PolicyDocument(
        id=arn,
        name=name,
        arn=arn,
        managed_by_aws=arn.startswith("arn:aws:iam::aws:policy/"),
        content_unknown=True,
    )


def parse_iam_authorization_details(
    data: dict,
) -> tuple[list[IAMPrincipal], list[PolicyDocument]]:
    """
    Parse an AWS IAM GetAccountAuthorizationDetails response dict.

    Expected keys: UserDetailList, RoleDetailList, GroupDetailList, Policies
    Returns (principals, all_policy_docs).
    """
    principals: list[IAMPrincipal] = []
    all_docs: list[PolicyDocument] = []

    # Build a lookup of managed policy ARN → PolicyDocument
    managed_policies: dict[str, PolicyDocument] = {}
    for pol in data.get("Policies", []):
        if not isinstance(pol, dict):
            continue
        pol_name = pol.get("PolicyName", "")
        pol_arn = pol.get("Arn", "")
        default_version = pol.get("DefaultVersionList", [{}])[0] if pol.get("DefaultVersionList") else {}
        pol_doc_raw = default_version.get("Document") if default_version else None
        if pol_doc_raw and isinstance(pol_doc_raw, dict):
            doc = parse_iam_policy_document(pol_doc_raw)
            doc = doc.model_copy(update={
                "id": pol_name or doc.id,
                "name": pol_name,
                "arn": pol_arn,
                "managed_by_aws": pol_arn.startswith("arn:aws:iam::aws:policy/"),
            })
        else:
            doc = PolicyDocument(
                id=pol_name,
                name=pol_name,
                arn=pol_arn,
                managed_by_aws=pol_arn.startswith("arn:aws:iam::aws:policy/"),
                content_unknown=True,
            )
        managed_policies[pol_arn] = doc
        all_docs.append(doc)

    # Users
    for user in data.get("UserDetailList", []):
        if not isinstance(user, dict):
            continue
        user_name = user.get("UserName", "")
        user_arn = user.get("Arn", "")
        account_id = user_arn.split(":")[4] if user_arn and len(user_arn.split(":")) > 4 else _DEFAULT_ACCOUNT
        if not user_arn:
            user_arn = f"arn:aws:iam::{account_id}:user/{user_name}"

        # Attached managed policies
        attached: list[PolicyDocument] = []
        for pol_ref in user.get("AttachedManagedPolicies", []):
            doc = _resolve_attached(pol_ref, managed_policies)
            if doc is not None:
                attached.append(doc)

        # Inline user policies
        inline: list[PolicyDocument] = []
        for inline_pol in user.get("UserPolicyList", []):
            if not isinstance(inline_pol, dict):
                continue
            pol_name = inline_pol.get("PolicyName", "")
            pol_doc = inline_pol.get("PolicyDocument")
            if pol_doc and isinstance(pol_doc, dict):
                doc = parse_iam_policy_document(pol_doc)
                doc = doc.model_copy(update={"id": pol_name, "name": pol_name})
                inline.append(doc)
                all_docs.append(doc)
            elif pol_name:
                doc = PolicyDocument(id=pol_name, name=pol_name, content_unknown=True)
                inline.append(doc)
                all_docs.append(doc)

        # Permissions boundary
        boundary: PolicyDocument | None = None
        boundary_ref = user.get("PermissionsBoundary", {})
        if isinstance(boundary_ref, dict):
            boundary_arn = boundary_ref.get("PermissionsBoundaryArn", "")
            if boundary_arn:
                boundary = _resolve_attached(
                    {"PolicyArn": boundary_arn}, managed_policies
                )

        principals.append(IAMPrincipal(
            id=user_name,
            name=user_name,
            kind="user",
            arn=user_arn,
            attached_policies=attached,
            inline_policies=inline,
            permissions_boundary=boundary,
        ))

    # Roles
    for role in data.get("RoleDetailList", []):
        if not isinstance(role, dict):
            continue
        role_name = role.get("RoleName", "")
        role_arn = role.get("Arn", "")
        account_id = role_arn.split(":")[4] if role_arn and len(role_arn.split(":")) > 4 else _DEFAULT_ACCOUNT
        if not role_arn:
            role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"

        attached: list[PolicyDocument] = []
        for pol_ref in role.get("AttachedManagedPolicies", []):
            doc = _resolve_attached(pol_ref, managed_policies)
            if doc is not None:
                attached.append(doc)

        inline: list[PolicyDocument] = []
        for inline_pol in role.get("RolePolicyList", []):
            if not isinstance(inline_pol, dict):
                continue
            pol_name = inline_pol.get("PolicyName", "")
            pol_doc = inline_pol.get("PolicyDocument")
            if pol_doc and isinstance(pol_doc, dict):
                doc = parse_iam_policy_document(pol_doc)
                doc = doc.model_copy(update={"id": pol_name, "name": pol_name})
                inline.append(doc)
                all_docs.append(doc)
            elif pol_name:
                doc = PolicyDocument(id=pol_name, name=pol_name, content_unknown=True)
                inline.append(doc)
                all_docs.append(doc)

        # Assume role policy
        assume_policy: PolicyDocument | None = None
        assume_doc_raw = role.get("AssumeRolePolicyDocument")
        if isinstance(assume_doc_raw, dict):
            assume_policy = parse_iam_policy_document(assume_doc_raw)
            assume_policy = assume_policy.model_copy(update={
                "id": f"{role_name}-trust",
                "name": f"{role_name}-trust",
            })

        # Permissions boundary
        boundary: PolicyDocument | None = None
        boundary_ref = role.get("PermissionsBoundary", {})
        if isinstance(boundary_ref, dict):
            boundary_arn = boundary_ref.get("PermissionsBoundaryArn", "")
            if boundary_arn:
                boundary = _resolve_attached(
                    {"PolicyArn": boundary_arn}, managed_policies
                )

        # Tags
        tags: dict[str, str] = {}
        for tag in role.get("Tags", []):
            if isinstance(tag, dict):
                tags[tag.get("Key", "")] = tag.get("Value", "")

        principals.append(IAMPrincipal(
            id=role_name,
            name=role_name,
            kind="role",
            arn=role_arn,
            attached_policies=attached,
            inline_policies=inline,
            assume_role_policy=assume_policy,
            permissions_boundary=boundary,
            tags=tags,
        ))

    # Groups
    for group in data.get("GroupDetailList", []):
        if not isinstance(group, dict):
            continue
        group_name = group.get("GroupName", "")
        group_arn = group.get("Arn", "")
        account_id = group_arn.split(":")[4] if group_arn and len(group_arn.split(":")) > 4 else _DEFAULT_ACCOUNT
        if not group_arn:
            group_arn = f"arn:aws:iam::{account_id}:group/{group_name}"

        attached: list[PolicyDocument] = []
        for pol_ref in group.get("AttachedManagedPolicies", []):
            doc = _resolve_attached(pol_ref, managed_policies)
            if doc is not None:
                attached.append(doc)

        inline: list[PolicyDocument] = []
        for inline_pol in group.get("GroupPolicyList", []):
            if not isinstance(inline_pol, dict):
                continue
            pol_name = inline_pol.get("PolicyName", "")
            pol_doc = inline_pol.get("PolicyDocument")
            if pol_doc and isinstance(pol_doc, dict):
                doc = parse_iam_policy_document(pol_doc)
                doc = doc.model_copy(update={"id": pol_name, "name": pol_name})
                inline.append(doc)
                all_docs.append(doc)
            elif pol_name:
                doc = PolicyDocument(id=pol_name, name=pol_name, content_unknown=True)
                inline.append(doc)
                all_docs.append(doc)

        principals.append(IAMPrincipal(
            id=group_name,
            name=group_name,
            kind="group",
            arn=group_arn,
            attached_policies=attached,
            inline_policies=inline,
        ))

    return principals, all_docs
