"""
Immutable diff/apply helpers for CutActions.

Each function takes an IAMPrincipal or WorkflowSpec and a CutAction, applies
the action, and returns a NEW object (never mutates in place).

Supported action_types:
  add_deny          – Add a Deny statement to a principal's inline policy
  scope_resource    – Narrow a policy statement's resource list
  add_condition     – Add a condition to an Allow statement
  detach_policy     – Remove an attached policy from a principal
  trim_toolset      – Remove a toolset from a WorkflowSpec
  trim_domain       – Remove a domain from a WorkflowSpec's network_allowed
  pin_oidc_sub      – Add strict StringEquals sub condition to trust policy
  add_owner_tag     – Record the owner tag requirement (metadata only)
  remove_statement  – Remove a matching statement from an inline policy
"""

from __future__ import annotations

import copy
from typing import Any

from leastcut.models import (
    CutAction,
    IAMPrincipal,
    PolicyDocument,
    PolicyStatement,
    WorkflowSpec,
)

# ---------------------------------------------------------------------------
# Policy-level helpers
# ---------------------------------------------------------------------------


def _add_deny_to_principal(
    principal: IAMPrincipal,
    action: str,
    resource: str,
    conditions: dict[str, Any] | None = None,
    not_resources: list[str] | None = None,
) -> IAMPrincipal:
    """
    Return a new principal with a targeted Deny statement in an inline policy.

    When *not_resources* is given the Deny applies everywhere EXCEPT those
    resources (IAM NotResource semantics), so observed usage on the listed
    ARNs survives.
    """
    deny_stmt = PolicyStatement(
        effect="Deny",
        actions=[action],
        resources=[] if not_resources else [resource],
        not_resources=list(not_resources) if not_resources else [],
        conditions=conditions or {},
    )
    deny_pol = PolicyDocument(
        id=f"inline-deny-{principal.id}-{action.replace(':', '-')}",
        name=f"LeastCutDeny-{action.replace(':', '-')}",
        statements=[deny_stmt],
    )
    new_inline = list(principal.inline_policies) + [deny_pol]
    return principal.model_copy(update={"inline_policies": new_inline})


def _scope_resource_on_principal(
    principal: IAMPrincipal,
    action: str,
    new_resources: list[str],
) -> IAMPrincipal:
    """Narrow the resource list of Allow statements for `action` in all policies."""
    def _patch_policy(doc: PolicyDocument) -> PolicyDocument:
        new_stmts = []
        changed = False
        for stmt in doc.statements:
            if stmt.effect != "Allow":
                new_stmts.append(stmt)
                continue
            stmt_actions = [a.lower() for a in stmt.actions]
            action_lower = action.lower()
            if not any(
                action_lower == a or a.endswith("*") and action_lower.startswith(a[:-1])
                for a in stmt_actions
            ):
                new_stmts.append(stmt)
                continue
            # Scope this statement
            new_stmt = stmt.model_copy(update={"resources": new_resources})
            new_stmts.append(new_stmt)
            changed = True
        if not changed:
            return doc
        return doc.model_copy(update={"statements": new_stmts})

    new_attached = [_patch_policy(p) for p in principal.attached_policies]
    new_inline = [_patch_policy(p) for p in principal.inline_policies]
    return principal.model_copy(update={
        "attached_policies": new_attached,
        "inline_policies": new_inline,
    })


def _add_condition_to_principal(
    principal: IAMPrincipal,
    action: str,
    condition: dict[str, Any],
) -> IAMPrincipal:
    """Add a condition to Allow statements for `action` in all policies."""
    def _patch_policy(doc: PolicyDocument) -> PolicyDocument:
        new_stmts = []
        changed = False
        for stmt in doc.statements:
            if stmt.effect != "Allow":
                new_stmts.append(stmt)
                continue
            stmt_actions = [a.lower() for a in stmt.actions]
            action_lower = action.lower()
            if not any(
                action_lower == a or (a.endswith("*") and action_lower.startswith(a[:-1]))
                for a in stmt_actions
            ):
                new_stmts.append(stmt)
                continue
            merged = copy.deepcopy(stmt.conditions)
            for op, kv in condition.items():
                if op in merged:
                    merged[op].update(kv)
                else:
                    merged[op] = dict(kv)
            new_stmt = stmt.model_copy(update={"conditions": merged})
            new_stmts.append(new_stmt)
            changed = True
        if not changed:
            return doc
        return doc.model_copy(update={"statements": new_stmts})

    new_attached = [_patch_policy(p) for p in principal.attached_policies]
    new_inline = [_patch_policy(p) for p in principal.inline_policies]
    return principal.model_copy(update={
        "attached_policies": new_attached,
        "inline_policies": new_inline,
    })


def _replace_policy_on_principal(
    principal: IAMPrincipal,
    policy_id: str,
    statements: list[PolicyStatement],
) -> IAMPrincipal:
    """Return a new principal with the named policy's statements replaced."""
    def _patch(doc: PolicyDocument) -> PolicyDocument:
        if doc.id != policy_id:
            return doc
        return doc.model_copy(update={"statements": list(statements)})

    new_attached = [_patch(p) for p in principal.attached_policies]
    new_inline = [_patch(p) for p in principal.inline_policies]
    return principal.model_copy(update={
        "attached_policies": new_attached,
        "inline_policies": new_inline,
    })


def _detach_policy_from_principal(
    principal: IAMPrincipal,
    policy_id: str,
) -> IAMPrincipal:
    """Return a new principal with the named policy removed from attached_policies."""
    new_attached = [p for p in principal.attached_policies if p.id != policy_id]
    new_inline = [p for p in principal.inline_policies if p.id != policy_id]
    return principal.model_copy(update={
        "attached_policies": new_attached,
        "inline_policies": new_inline,
    })


# ---------------------------------------------------------------------------
# WorkflowSpec helpers
# ---------------------------------------------------------------------------


def _trim_toolset(wf: WorkflowSpec, toolset: str) -> WorkflowSpec:
    new_toolsets = [t for t in wf.toolsets if t != toolset]
    return wf.model_copy(update={"toolsets": new_toolsets})


def _trim_domain(wf: WorkflowSpec, domain: str) -> WorkflowSpec:
    new_domains = [d for d in wf.network_allowed if d != domain]
    return wf.model_copy(update={"network_allowed": new_domains})


def _grant_usage_policy(principal: IAMPrincipal, statements: list[PolicyStatement]) -> IAMPrincipal:
    """Return a new principal with an inline LeastCut grant policy appended."""
    grant_pol = PolicyDocument(
        id=f"leastcut-grants-{principal.id}",
        name=f"LeastCutRollbackGrants-{principal.name}",
        statements=list(statements),
    )
    new_inline = list(principal.inline_policies) + [grant_pol]
    return principal.model_copy(update={"inline_policies": new_inline})


def _remove_statement_from_principal(
    principal: IAMPrincipal,
    policy_id: str,
    sid: str,
    statement_index: int | None,
) -> IAMPrincipal:
    """Remove an identified statement from one attached or inline policy."""
    if not policy_id:
        raise ValueError("remove_statement requires a policy_id")
    if not sid and statement_index is None:
        raise ValueError("remove_statement requires a sid or statement_index")

    all_policies = principal.attached_policies + principal.inline_policies
    matching_policies = [policy for policy in all_policies if policy.id == policy_id]
    if not matching_policies:
        raise ValueError(f"remove_statement policy not found: {policy_id}")

    def patch(policy: PolicyDocument) -> PolicyDocument:
        if policy.id != policy_id:
            return policy
        if sid:
            selected = [
                index
                for index, statement in enumerate(policy.statements)
                if statement.sid == sid
            ]
        else:
            selected = [statement_index] if statement_index is not None else []
        selected = [index for index in selected if 0 <= index < len(policy.statements)]
        if not selected:
            raise ValueError(f"remove_statement selector not found in policy: {policy_id}")
        statements = [
            statement
            for index, statement in enumerate(policy.statements)
            if index not in selected
        ]
        return policy.model_copy(update={"statements": statements})

    return principal.model_copy(update={
        "attached_policies": [patch(policy) for policy in principal.attached_policies],
        "inline_policies": [patch(policy) for policy in principal.inline_policies],
    })


def _pin_oidc_sub(principal: IAMPrincipal, details: dict[str, Any]) -> IAMPrincipal:
    """Apply an OIDC subject condition to all web-identity Allow trust statements."""
    trust = principal.assume_role_policy
    if trust is None:
        return principal
    condition = details.get("condition")
    if not isinstance(condition, dict):
        sub = details.get("sub") or details.get("subject")
        if not sub:
            raise ValueError("pin_oidc_sub requires details.condition or details.sub")
        key = str(details.get("condition_key", "token.actions.githubusercontent.com:sub"))
        condition = {"StringEquals": {key: sub}}
    if not all(isinstance(op, str) and isinstance(kv, dict) for op, kv in condition.items()):
        raise ValueError("pin_oidc_sub condition must be an operator-to-key/value mapping")

    statements: list[PolicyStatement] = []
    for statement in trust.statements:
        if statement.effect != "Allow" or not any(
            action.lower() in {"sts:assumerolewithwebidentity", "sts:*", "*"}
            for action in statement.actions
        ):
            statements.append(statement)
            continue
        merged = {op: dict(values) for op, values in statement.conditions.items()}
        for operator, key_values in condition.items():
            merged.setdefault(operator, {}).update(key_values)
        statements.append(statement.model_copy(update={"conditions": merged}))
    return principal.model_copy(update={
        "assume_role_policy": trust.model_copy(update={"statements": statements})
    })


# ---------------------------------------------------------------------------
# Public API: apply_cut_action
# ---------------------------------------------------------------------------


def apply_cut_action_to_principal(
    principal: IAMPrincipal,
    action: CutAction,
) -> IAMPrincipal:
    """
    Apply a single CutAction onto a principal, returning a new IAMPrincipal.

    action_type dispatch:
      add_deny      → details: {action, resource, conditions?}
      scope_resource→ details: {action, resources: list[str]}
      add_condition → details: {action, condition: dict}
      detach_policy → details: {policy_id}
      add_owner_tag → add the owner tag to the principal model
    """
    if action.action_type == "add_deny":
        act = action.details.get("action", "*")
        res = action.details.get("resource", "*")
        conds = action.details.get("conditions")
        not_res = action.details.get("not_resources")
        return _add_deny_to_principal(principal, act, res, conds, not_res)

    if action.action_type == "scope_resource":
        act = action.details.get("action", "*")
        new_res = action.details.get("resources", ["*"])
        return _scope_resource_on_principal(principal, act, new_res)

    if action.action_type == "add_condition":
        act = action.details.get("action", "*")
        cond = action.details.get("condition", {})
        return _add_condition_to_principal(principal, act, cond)

    if action.action_type == "detach_policy":
        pol_id = action.details.get("policy_id", "")
        return _detach_policy_from_principal(principal, pol_id)

    if action.action_type == "replace_policy":
        pol_id = action.details.get("policy_id", "")
        stmts = [
            PolicyStatement(**s) if isinstance(s, dict) else s
            for s in action.details.get("statements", [])
        ]
        return _replace_policy_on_principal(principal, pol_id, stmts)

    if action.action_type == "grant_usage":
        stmts = [
            PolicyStatement(**s) if isinstance(s, dict) else s
            for s in action.details.get("statements", [])
        ]
        return _grant_usage_policy(principal, stmts)

    if action.action_type == "add_owner_tag":
        tags = dict(principal.tags)
        owner = str(action.details.get("owner", ""))
        if not owner:
            raise ValueError("add_owner_tag requires a non-empty owner")
        tags["owner"] = owner
        return principal.model_copy(update={"tags": tags})

    if action.action_type == "pin_oidc_sub":
        return _pin_oidc_sub(principal, action.details)

    if action.action_type == "remove_statement":
        index = action.details.get("statement_index")
        return _remove_statement_from_principal(
            principal,
            str(action.details.get("policy_id", "")),
            str(action.details.get("sid", "")),
            int(index) if index is not None else None,
        )

    raise ValueError(f"Unsupported principal CutAction type: {action.action_type}")


def apply_cut_action_to_workflow(
    wf: WorkflowSpec,
    action: CutAction,
) -> WorkflowSpec:
    """Apply a single CutAction onto a WorkflowSpec."""
    if action.action_type == "trim_toolset":
        toolset = action.details.get("toolset", "")
        return _trim_toolset(wf, toolset)
    if action.action_type == "trim_domain":
        domain = action.details.get("domain", "")
        return _trim_domain(wf, domain)
    raise ValueError(f"Unsupported workflow CutAction type: {action.action_type}")


def apply_all_cut_actions(
    principals: list[IAMPrincipal],
    workflows: list[WorkflowSpec],
    cut_actions: list[CutAction],
) -> tuple[list[IAMPrincipal], list[WorkflowSpec]]:
    """
    Apply all CutActions to principals and workflows.

    Returns (patched_principals, patched_workflows).
    """
    p_map = {p.id: p for p in principals}
    wf_map = {w.id: w for w in workflows}

    for action in cut_actions:
        tid = action.target_id
        if tid in p_map:
            if action.action_type == "replace_policy":
                policy_id = str(action.details.get("policy_id", ""))
                holders = [
                    principal_id
                    for principal_id, principal in p_map.items()
                    if any(policy.id == policy_id for policy in principal.attached_policies + principal.inline_policies)
                ]
                for principal_id in holders:
                    p_map[principal_id] = apply_cut_action_to_principal(p_map[principal_id], action)
                if not holders:
                    p_map[tid] = apply_cut_action_to_principal(p_map[tid], action)
            else:
                p_map[tid] = apply_cut_action_to_principal(p_map[tid], action)
        elif tid in wf_map:
            wf_map[tid] = apply_cut_action_to_workflow(wf_map[tid], action)
        else:
            raise ValueError(f"CutAction target does not exist: {tid}")

    # Preserve original order
    patched_principals = [p_map.get(p.id, p) for p in principals]
    patched_workflows = [wf_map.get(w.id, w) for w in workflows]
    return patched_principals, patched_workflows
