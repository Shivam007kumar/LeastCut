"""
Parse Terraform HCL files into IAMPrincipal and PolicyDocument objects.

Handles:
- jsonencode({...}) policy bodies
- data "aws_iam_policy_document" blocks
- Variable references (var.NAME)
- Inline and attached policies
- aws_iam_user, aws_iam_role, aws_iam_group
- aws_iam_user_policy_attachment, aws_iam_role_policy_attachment
- aws_iam_user_policy (inline), aws_iam_role_policy (inline)
"""
from __future__ import annotations

import json
import re
import warnings
from pathlib import Path
from typing import Any

import hcl2

from leastcut.models import IAMPrincipal, PolicyDocument, PolicyStatement

# ---------------------------------------------------------------------------
# String utilities
# ---------------------------------------------------------------------------

_DEFAULT_ACCOUNT = "123456789012"
_ACCOUNT_ID = re.compile(r"[0-9]{12}")
_IAM_ARN = re.compile(r"arn:[^:]+:iam::([0-9]{12}):[^:]+")


def _strip_quotes(value: Any) -> str:
    """Strip surrounding double-quotes from hcl2-parsed string values."""
    if not isinstance(value, str):
        return str(value) if value is not None else ""
    s = value.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    return s


def _coerce_list(value: Any) -> list[str]:
    """Coerce a value (string or list) to a list of unquoted strings."""
    if value is None:
        return []
    if isinstance(value, list):
        return [_strip_quotes(v) for v in value]
    return [_strip_quotes(value)]


def _resolve_var(value: str, variables: dict[str, str]) -> str:
    """Expand ${var.NAME} and var.NAME references."""
    if not isinstance(value, str):
        return value

    def _replacer(m: re.Match) -> str:
        name = m.group(1) or m.group(2)
        return variables.get(name, "")

    result = re.sub(r'\$\{var\.([^}]+)\}', _replacer, value)
    result = re.sub(r'\bvar\.(\w[\w-]*)', _replacer, result)
    return result


# ---------------------------------------------------------------------------
# jsonencode parser
# ---------------------------------------------------------------------------

def _parse_jsonencode(policy_str: str) -> dict | None:
    """
    Parse a ${jsonencode({...})} string into a Python dict.
    Returns None when the string is not in jsonencode format.
    """
    if not isinstance(policy_str, str):
        return None
    s = policy_str.strip()
    # Strip outer ${ ... } if present
    if s.startswith("${") and s.endswith("}"):
        s = s[2:-1].strip()

    # Match jsonencode(...)
    m = re.match(r'^jsonencode\((.*)\)\s*$', s, re.DOTALL)
    if not m:
        return None

    hcl_obj = m.group(1).strip()

    # Wrap in a locals block and re-parse with hcl2
    wrapped = f"locals {{ policy = {hcl_obj} }}"
    try:
        parsed = hcl2.loads(wrapped)
    except Exception:  # noqa: BLE001
        return None

    locals_list = parsed.get("locals", [])
    if not locals_list:
        return None

    # hcl2 returns a list of dicts for locals
    locals_block = locals_list[0] if isinstance(locals_list, list) else locals_list
    policy_val = locals_block.get("policy")
    if not isinstance(policy_val, dict):
        return None
    return policy_val


# ---------------------------------------------------------------------------
# Policy body → PolicyDocument converter
# ---------------------------------------------------------------------------

def _coerce_statement_field(value: Any) -> list[str]:
    """Normalize a potentially quoted list/string field from hcl2."""
    if value is None:
        return []
    if isinstance(value, list):
        return [_strip_quotes(v) for v in value]
    return [_strip_quotes(value)]


def _parse_conditions_from_hcl(cond_list: list[dict]) -> dict[str, dict[str, Any]]:
    """Parse a list of HCL condition blocks into an IAM conditions dict."""
    conditions: dict[str, dict[str, Any]] = {}
    for cond in cond_list:
        if not isinstance(cond, dict):
            continue
        test = _strip_quotes(cond.get("test", ""))
        variable = _strip_quotes(cond.get("variable", ""))
        values_raw = cond.get("values", [])
        values = [_strip_quotes(v) for v in (values_raw if isinstance(values_raw, list) else [values_raw])]
        if test and variable:
            if test not in conditions:
                conditions[test] = {}
            conditions[test][variable] = values
    return conditions


def _parse_conditions_from_json(cond_dict: dict) -> dict[str, dict[str, Any]]:
    """Parse a JSON-style condition dict (from jsonencode or inline JSON)."""
    result: dict[str, dict[str, Any]] = {}
    for op, kv in cond_dict.items():
        op_clean = _strip_quotes(op)
        if not isinstance(kv, dict):
            continue
        result[op_clean] = {}
        for k, v in kv.items():
            k_clean = _strip_quotes(k)
            if isinstance(v, list):
                result[op_clean][k_clean] = [_strip_quotes(x) for x in v]
            else:
                result[op_clean][k_clean] = _strip_quotes(v)
    return result


def _statements_from_json_dict(policy_dict: dict) -> list[PolicyStatement]:
    """Convert a JSON-style IAM policy dict to PolicyStatement objects."""
    stmts_raw = policy_dict.get("Statement", [])
    if isinstance(stmts_raw, dict):
        stmts_raw = [stmts_raw]

    statements: list[PolicyStatement] = []
    for stmt in stmts_raw:
        if not isinstance(stmt, dict):
            continue
        effect = _strip_quotes(stmt.get("Effect", "Allow"))

        # Action / NotAction
        actions: list[str] = []
        not_actions: list[str] = []
        if "NotAction" in stmt:
            not_actions = _coerce_statement_field(stmt["NotAction"])
        elif "Action" in stmt:
            actions = _coerce_statement_field(stmt["Action"])

        # Resource / NotResource
        resources: list[str] = []
        not_resources: list[str] = []
        if "NotResource" in stmt:
            not_resources = _coerce_statement_field(stmt["NotResource"])
        elif "Resource" in stmt:
            resources = _coerce_statement_field(stmt["Resource"])

        # Conditions
        conditions: dict[str, dict[str, Any]] = {}
        raw_cond = stmt.get("Condition")
        if isinstance(raw_cond, dict):
            conditions = _parse_conditions_from_json(raw_cond)

        # Principals (trust policies)
        principals: dict[str, list[str]] = {}
        raw_principal = stmt.get("Principal")
        if isinstance(raw_principal, dict):
            for ptype, parns in raw_principal.items():
                ptype_clean = _strip_quotes(ptype)
                principals[ptype_clean] = _coerce_statement_field(parns)
        elif isinstance(raw_principal, str):
            stripped = _strip_quotes(raw_principal)
            if stripped == "*":
                principals["AWS"] = ["*"]
            else:
                principals["AWS"] = [stripped]

        sid = _strip_quotes(stmt.get("Sid", ""))
        statements.append(
            PolicyStatement(
                sid=sid,
                effect=effect,
                actions=actions,
                not_actions=not_actions,
                resources=resources,
                not_resources=not_resources,
                conditions=conditions,
                principals=principals,
            )
        )
    return statements


def _statements_from_hcl_dict(policy_dict: dict) -> list[PolicyStatement]:
    """
    Convert an HCL-parsed policy object (from jsonencode re-parse)
    to PolicyStatement objects. Keys like 'Version' and 'Statement' are HCL-cased.
    """
    # The hcl2 parser returns double-quoted strings for all values
    stmts_raw = policy_dict.get("Statement", [])
    if isinstance(stmts_raw, dict):
        stmts_raw = [stmts_raw]

    statements: list[PolicyStatement] = []
    for stmt in stmts_raw:
        if not isinstance(stmt, dict):
            continue
        effect = _strip_quotes(stmt.get("Effect", "Allow"))

        # Action / NotAction
        actions: list[str] = []
        not_actions: list[str] = []
        if "NotAction" in stmt:
            raw_na = stmt["NotAction"]
            not_actions = _coerce_statement_field(raw_na)
        elif "Action" in stmt:
            raw_a = stmt["Action"]
            actions = _coerce_statement_field(raw_a)

        # Resource / NotResource
        resources: list[str] = []
        not_resources: list[str] = []
        if "NotResource" in stmt:
            not_resources = _coerce_statement_field(stmt["NotResource"])
        elif "Resource" in stmt:
            resources = _coerce_statement_field(stmt["Resource"])

        # Conditions (JSON-style from jsonencode)
        conditions: dict[str, dict[str, Any]] = {}
        raw_cond = stmt.get("Condition")
        if isinstance(raw_cond, dict):
            conditions = _parse_conditions_from_json(raw_cond)

        # Principals
        principals: dict[str, list[str]] = {}
        raw_principal = stmt.get("Principal")
        if isinstance(raw_principal, dict):
            for ptype, parns in raw_principal.items():
                ptype_clean = _strip_quotes(ptype)
                principals[ptype_clean] = _coerce_statement_field(parns)
        elif isinstance(raw_principal, str):
            stripped = _strip_quotes(raw_principal)
            if stripped == "*":
                principals["AWS"] = ["*"]
            else:
                principals["AWS"] = [stripped]

        sid = _strip_quotes(stmt.get("Sid", ""))
        statements.append(
            PolicyStatement(
                sid=sid,
                effect=effect,
                actions=actions,
                not_actions=not_actions,
                resources=resources,
                not_resources=not_resources,
                conditions=conditions,
                principals=principals,
            )
        )
    return statements


def _statements_from_data_source_block(ds_block: dict) -> list[PolicyStatement]:
    """
    Convert an aws_iam_policy_document data source block (from hcl2 parsing)
    to PolicyStatement objects.
    """
    statement_list = ds_block.get("statement", [])
    if not isinstance(statement_list, list):
        return []

    statements: list[PolicyStatement] = []
    for stmt in statement_list:
        if not isinstance(stmt, dict):
            continue
        effect = _strip_quotes(stmt.get("effect", "Allow"))

        # actions / not_actions
        actions: list[str] = []
        not_actions: list[str] = []
        if "not_actions" in stmt:
            not_actions = _coerce_statement_field(stmt["not_actions"])
        elif "actions" in stmt:
            actions = _coerce_statement_field(stmt["actions"])

        # resources / not_resources
        resources: list[str] = []
        not_resources: list[str] = []
        if "not_resources" in stmt:
            not_resources = _coerce_statement_field(stmt["not_resources"])
        elif "resources" in stmt:
            resources = _coerce_statement_field(stmt["resources"])

        # condition blocks (list of {test, variable, values})
        conditions: dict[str, dict[str, Any]] = {}
        cond_list = stmt.get("condition", [])
        if isinstance(cond_list, list):
            conditions = _parse_conditions_from_hcl(cond_list)
        elif isinstance(cond_list, dict):
            conditions = _parse_conditions_from_hcl([cond_list])

        # principals blocks
        principals: dict[str, list[str]] = {}
        principal_list = stmt.get("principals", [])
        if isinstance(principal_list, list):
            for pb in principal_list:
                if isinstance(pb, dict):
                    ptype = _strip_quotes(pb.get("type", "AWS"))
                    identifiers = _coerce_statement_field(pb.get("identifiers", []))
                    if ptype not in principals:
                        principals[ptype] = []
                    principals[ptype].extend(identifiers)
        elif isinstance(principal_list, dict):
            ptype = _strip_quotes(principal_list.get("type", "AWS"))
            identifiers = _coerce_statement_field(principal_list.get("identifiers", []))
            principals[ptype] = identifiers

        sid = _strip_quotes(stmt.get("sid", ""))
        statements.append(
            PolicyStatement(
                sid=sid,
                effect=effect,
                actions=actions,
                not_actions=not_actions,
                resources=resources,
                not_resources=not_resources,
                conditions=conditions,
                principals=principals,
            )
        )
    return statements


def _policy_body_to_statements(
    body: Any,
    source_path: str,
    variables: dict[str, str],
) -> list[PolicyStatement]:
    """
    Attempt to parse a policy body from multiple possible formats:
    1. jsonencode({...}) string
    2. Plain JSON string
    3. Already-parsed dict
    """
    if isinstance(body, str):
        # Resolve variable references first
        resolved = _resolve_var(body, variables)

        # Try jsonencode format
        hcl_dict = _parse_jsonencode(resolved)
        if hcl_dict is not None:
            return _statements_from_hcl_dict(hcl_dict)

        # Try plain JSON
        try:
            json_dict = json.loads(resolved)
            if isinstance(json_dict, dict):
                return _statements_from_json_dict(json_dict)
        except (json.JSONDecodeError, ValueError):
            pass

        # It may be a data source reference like
        # "data.aws_iam_policy_document.NAME.json" – handled by caller
        return []

    if isinstance(body, dict):
        # Already a dict (rarely happens directly)
        return _statements_from_json_dict(body)

    return []


# ---------------------------------------------------------------------------
# Main TF file parser
# ---------------------------------------------------------------------------

class _TFState:
    """Mutable parsing state accumulated while walking a TF file."""

    def __init__(self, tf_file: Path, variables: dict[str, str]) -> None:
        self.tf_file = tf_file
        self.source_path = str(tf_file)
        self.variables = variables
        self.account_id = _DEFAULT_ACCOUNT
        self.account_id_inferred = True

        # Raw resource registries keyed by TF resource name
        self.users: dict[str, dict] = {}
        self.roles: dict[str, dict] = {}
        self.groups: dict[str, dict] = {}

        # Policies keyed by TF resource name
        self.policies: dict[str, PolicyDocument] = {}

        # Data source policy documents keyed by TF data source name
        self.data_policy_docs: dict[str, dict] = {}  # raw hcl block
        self.caller_identities: dict[str, dict] = {}

        # Attachment lists: principal_tf_name → list of policy_tf_name
        self.user_policy_attachments: dict[str, list[str]] = {}
        self.role_policy_attachments: dict[str, list[str]] = {}
        self.group_policy_attachments: dict[str, list[str]] = {}

        # Inline policy bodies: principal_tf_name → list of (name, statements)
        self.user_inline_policies: dict[str, list[tuple[str, list[PolicyStatement]]]] = {}
        self.role_inline_policies: dict[str, list[tuple[str, list[PolicyStatement]]]] = {}

        # Variable defaults from this file
        self.var_defaults: dict[str, str] = {}

    def effective_variables(self) -> dict[str, str]:
        merged = dict(self.var_defaults)
        merged.update(self.variables)
        return merged

    def _resolve_policy_ref(self, raw_ref: str) -> str | None:
        """
        Resolve a policy ARN or TF reference to a TF policy name.
        Returns the TF resource name or None if unresolvable.
        """
        ref = _strip_quotes(raw_ref)
        # aws_iam_policy.NAME.arn → NAME
        m = re.match(r'aws_iam_policy\.([^.]+)\.arn', ref)
        if m:
            return m.group(1)
        # ${aws_iam_policy.NAME.arn}
        m = re.match(r'\$\{aws_iam_policy\.([^.}]+)\.arn\}', ref)
        if m:
            return m.group(1)
        return None

    def _resolve_principal_name(self, raw_ref: str, kind: str) -> str | None:
        """
        Resolve aws_iam_user.NAME.name / aws_iam_role.NAME.name references.
        Returns TF resource name or None.
        """
        ref = _strip_quotes(raw_ref)
        # e.g. aws_iam_user.fp1-allow-and-deny-user.name
        pattern = rf'aws_iam_{kind}\.([^.]+)\.name'
        m = re.match(pattern, ref)
        if m:
            return m.group(1)
        m = re.match(rf'\$\{{aws_iam_{kind}\.([^.}}]+)\.name\}}', ref)
        if m:
            return m.group(1)
        # Plain string name
        return ref if ref else None

    def _get_data_source_statements(self, ds_name: str) -> list[PolicyStatement]:
        """Retrieve statements from an aws_iam_policy_document data source."""
        block = self.data_policy_docs.get(ds_name)
        if block is None:
            return []
        return _statements_from_data_source_block(block)

    @staticmethod
    def _parse_tags(attrs: dict) -> dict[str, str]:
        """Parse a Terraform `tags` attribute into a plain str dict."""
        raw = attrs.get("tags")
        if not isinstance(raw, dict):
            return {}
        tags: dict[str, str] = {}
        for key, value in raw.items():
            if str(key).startswith("__"):
                continue
            if isinstance(value, dict) and "__expr__" in value:
                value = value.get("__expr__")
            tags[_strip_quotes(str(key))] = _strip_quotes(str(value)) if value is not None else ""
        return tags

    def _resolve_policy_body(self, body: Any) -> list[PolicyStatement]:
        """
        Parse policy body, handling data source references.
        body may be:
          - jsonencode string
          - "data.aws_iam_policy_document.NAME.json"
          - plain JSON string
        """
        if not isinstance(body, str):
            return _policy_body_to_statements(body, self.source_path, self.effective_variables())

        resolved = _resolve_var(body, self.effective_variables())

        # Check for data source reference
        m = re.match(r'data\.aws_iam_policy_document\.([^.]+)\.json', resolved)
        if m:
            ds_name = m.group(1)
            return self._get_data_source_statements(ds_name)

        # Also check with ${ } wrapper
        m = re.match(r'\$\{data\.aws_iam_policy_document\.([^.}]+)\.json\}', resolved)
        if m:
            ds_name = m.group(1)
            return self._get_data_source_statements(ds_name)

        return _policy_body_to_statements(resolved, self.source_path, self.effective_variables())

    def collect_inputs(self, parsed: dict) -> None:
        """Collect account and policy inputs before processing resource blocks."""
        # --- Variables ---
        for var_block in parsed.get("variable", []):
            if not isinstance(var_block, dict):
                continue
            for var_name, var_attrs in var_block.items():
                vname = _strip_quotes(var_name)
                if isinstance(var_attrs, dict):
                    default = var_attrs.get("default")
                    if default is not None:
                        self.var_defaults[vname] = _strip_quotes(str(default))

        # --- Data sources ---
        for data_block in parsed.get("data", []):
            if not isinstance(data_block, dict):
                continue
            for ds_type, ds_names in data_block.items():
                ds_type_clean = _strip_quotes(ds_type)
                if not isinstance(ds_names, dict):
                    continue
                for ds_name, ds_attrs in ds_names.items():
                    name_clean = _strip_quotes(ds_name)
                    if not isinstance(ds_attrs, dict):
                        continue
                    if ds_type_clean == "aws_iam_policy_document":
                        self.data_policy_docs[name_clean] = ds_attrs
                    elif ds_type_clean == "aws_caller_identity":
                        self.caller_identities[name_clean] = ds_attrs

    def resolve_account(self) -> None:
        variables = self.effective_variables()
        for source in (self.variables, variables):
            for key in ("account_id", "aws_account_id"):
                account = _strip_quotes(source.get(key))
                if _ACCOUNT_ID.fullmatch(account):
                    self.account_id, self.account_id_inferred = account, False
                    return

        accounts = set()
        for name, attrs in self.caller_identities.items():
            for attr in ("account_id", "arn"):
                value = variables.get(f"data.aws_caller_identity.{name}.{attr}", attrs.get(attr))
                resolved = _resolve_var(_strip_quotes(value), variables)
                match = _IAM_ARN.fullmatch(resolved)
                account = match[1] if match else resolved
                if _ACCOUNT_ID.fullmatch(account):
                    accounts.add(account)
        if len(accounts) == 1:
            self.account_id, self.account_id_inferred = accounts.pop(), False

    def _principal_arn(self, kind: str, label: str, attrs: dict) -> tuple[str, bool]:
        variables = self.effective_variables()
        explicit_arn = _resolve_var(_strip_quotes(attrs.get("arn")), variables)
        if _IAM_ARN.fullmatch(explicit_arn):
            return explicit_arn, False
        name = _resolve_var(_strip_quotes(attrs.get("name")), variables)
        if not re.fullmatch(r"[\w+=,.@-]+", name):
            name = label
        return f"arn:aws:iam::{self.account_id}:{kind}/{name}", self.account_id_inferred

    def process_hcl(self, parsed: dict) -> None:
        """Walk the hcl2-parsed resources after resolving account inputs."""
        # --- Resources ---
        for resource_block in parsed.get("resource", []):
            if not isinstance(resource_block, dict):
                continue
            for res_type, res_instances in resource_block.items():
                rtype = _strip_quotes(res_type)
                if not isinstance(res_instances, dict):
                    continue
                for res_name, res_attrs in res_instances.items():
                    rname = _strip_quotes(res_name)
                    attrs = res_attrs if isinstance(res_attrs, dict) else {}
                    self._process_resource(rtype, rname, attrs)

    def _process_resource(self, rtype: str, rname: str, attrs: dict) -> None:
        """Dispatch a single resource block."""
        if rtype == "aws_iam_user":
            self.users[rname] = attrs

        elif rtype == "aws_iam_role":
            self.roles[rname] = attrs

        elif rtype == "aws_iam_group":
            self.groups[rname] = attrs

        elif rtype == "aws_iam_policy":
            self._process_managed_policy(rname, attrs)

        elif rtype == "aws_iam_user_policy_attachment":
            self._process_user_policy_attachment(rname, attrs)

        elif rtype == "aws_iam_role_policy_attachment":
            self._process_role_policy_attachment(rname, attrs)

        elif rtype == "aws_iam_group_policy_attachment":
            self._process_group_policy_attachment(rname, attrs)

        elif rtype == "aws_iam_user_policy":
            self._process_inline_user_policy(rname, attrs)

        elif rtype == "aws_iam_role_policy":
            self._process_inline_role_policy(rname, attrs)

        # aws_iam_access_key, aws_iam_instance_profile, etc. → ignored

    def _process_managed_policy(self, policy_tf_name: str, attrs: dict) -> None:
        name = _strip_quotes(attrs.get("name", policy_tf_name))
        policy_body = attrs.get("policy", "")

        arn = f"arn:aws:iam::{self.account_id}:policy/{name}"

        # Check if AWS-managed (by ARN prefix)
        managed_by_aws = arn.startswith("arn:aws:iam::aws:policy/")

        statements = self._resolve_policy_body(policy_body)
        doc = PolicyDocument(
            id=policy_tf_name,
            name=name,
            arn=arn,
            statements=statements,
            managed_by_aws=managed_by_aws,
            source_path=self.source_path,
        )
        self.policies[policy_tf_name] = doc

    def _process_user_policy_attachment(self, _rname: str, attrs: dict) -> None:
        user_ref = _strip_quotes(attrs.get("user", ""))
        policy_ref = _strip_quotes(attrs.get("policy_arn", ""))

        user_name = self._resolve_principal_name(user_ref, "user")
        policy_name = self._resolve_policy_ref(policy_ref)

        if user_name and policy_name:
            self.user_policy_attachments.setdefault(user_name, []).append(policy_name)
        elif user_name and policy_ref.startswith("arn:aws:iam::aws:policy/"):
            # AWS managed policy - create a stub PolicyDocument for it
            pol_name = policy_ref.split("/")[-1]
            if pol_name not in self.policies:
                self.policies[pol_name] = PolicyDocument(
                    id=pol_name,
                    name=pol_name,
                    arn=policy_ref,
                    managed_by_aws=True,
                    source_path=self.source_path,
                )
            self.user_policy_attachments.setdefault(user_name, []).append(pol_name)

    def _process_role_policy_attachment(self, _rname: str, attrs: dict) -> None:
        role_ref = _strip_quotes(attrs.get("role", ""))
        policy_ref = _strip_quotes(attrs.get("policy_arn", ""))

        role_name = self._resolve_principal_name(role_ref, "role")
        policy_name = self._resolve_policy_ref(policy_ref)

        if role_name and policy_name:
            self.role_policy_attachments.setdefault(role_name, []).append(policy_name)
        elif role_name and policy_ref.startswith("arn:aws:iam::aws:policy/"):
            pol_name = policy_ref.split("/")[-1]
            if pol_name not in self.policies:
                self.policies[pol_name] = PolicyDocument(
                    id=pol_name,
                    name=pol_name,
                    arn=policy_ref,
                    managed_by_aws=True,
                    source_path=self.source_path,
                )
            self.role_policy_attachments.setdefault(role_name, []).append(pol_name)

    def _process_group_policy_attachment(self, _rname: str, attrs: dict) -> None:
        group_ref = _strip_quotes(attrs.get("group", ""))
        policy_ref = _strip_quotes(attrs.get("policy_arn", ""))

        group_name = self._resolve_principal_name(group_ref, "group")
        policy_name = self._resolve_policy_ref(policy_ref)

        if group_name and policy_name:
            self.group_policy_attachments.setdefault(group_name, []).append(policy_name)

    def _process_inline_user_policy(self, _rname: str, attrs: dict) -> None:
        user_ref = _strip_quotes(attrs.get("user", ""))
        policy_name = _strip_quotes(attrs.get("name", _rname))
        policy_body = attrs.get("policy", "")

        user_name = self._resolve_principal_name(user_ref, "user")
        if user_name is None:
            user_name = user_ref

        stmts = self._resolve_policy_body(policy_body)
        self.user_inline_policies.setdefault(user_name, []).append((policy_name, stmts))

    def _process_inline_role_policy(self, _rname: str, attrs: dict) -> None:
        role_ref = _strip_quotes(attrs.get("role", ""))
        policy_name = _strip_quotes(attrs.get("name", _rname))
        policy_body = attrs.get("policy", "")

        role_name = self._resolve_principal_name(role_ref, "role")
        if role_name is None:
            role_name = role_ref

        stmts = self._resolve_policy_body(policy_body)
        self.role_inline_policies.setdefault(role_name, []).append((policy_name, stmts))

    def build_principals(self) -> tuple[list[IAMPrincipal], list[PolicyDocument]]:
        """Assemble IAMPrincipal objects from accumulated state."""
        principals: list[IAMPrincipal] = []
        all_docs: list[PolicyDocument] = list(self.policies.values())

        # Build users
        for user_tf_name in self.users:
            arn, inferred = self._principal_arn("user", user_tf_name, self.users[user_tf_name])
            attached = [
                self.policies[pname]
                for pname in self.user_policy_attachments.get(user_tf_name, [])
                if pname in self.policies
            ]
            inline: list[PolicyDocument] = []
            for pol_name, stmts in self.user_inline_policies.get(user_tf_name, []):
                doc = PolicyDocument(
                    id=f"{user_tf_name}::{pol_name}",
                    name=pol_name,
                    statements=stmts,
                    source_path=self.source_path,
                )
                inline.append(doc)
                all_docs.append(doc)

            principals.append(
                IAMPrincipal(
                    id=user_tf_name,
                    name=user_tf_name,
                    kind="user",
                    arn=arn,
                    account_id_inferred=inferred,
                    attached_policies=attached,
                    inline_policies=inline,
                    tags=self._parse_tags(self.users.get(user_tf_name, {})),
                )
            )

        # Build roles
        for role_tf_name, attrs in self.roles.items():
            arn, inferred = self._principal_arn("role", role_tf_name, attrs)
            attached = [
                self.policies[pname]
                for pname in self.role_policy_attachments.get(role_tf_name, [])
                if pname in self.policies
            ]
            inline: list[PolicyDocument] = []
            for pol_name, stmts in self.role_inline_policies.get(role_tf_name, []):
                doc = PolicyDocument(
                    id=f"{role_tf_name}::{pol_name}",
                    name=pol_name,
                    statements=stmts,
                    source_path=self.source_path,
                )
                inline.append(doc)
                all_docs.append(doc)

            # Parse assume_role_policy
            assume_policy: PolicyDocument | None = None
            assume_body = attrs.get("assume_role_policy")
            if assume_body:
                stmts = self._resolve_policy_body(assume_body)
                if stmts:
                    assume_policy = PolicyDocument(
                        id=f"{role_tf_name}::assume_role_policy",
                        name=f"{role_tf_name}-trust",
                        statements=stmts,
                        source_path=self.source_path,
                    )

            principals.append(
                IAMPrincipal(
                    id=role_tf_name,
                    name=role_tf_name,
                    kind="role",
                    arn=arn,
                    account_id_inferred=inferred,
                    attached_policies=attached,
                    inline_policies=inline,
                    assume_role_policy=assume_policy,
                    tags=self._parse_tags(attrs),
                )
            )

        # Build groups
        for group_tf_name in self.groups:
            arn, inferred = self._principal_arn("group", group_tf_name, self.groups[group_tf_name])
            attached = [
                self.policies[pname]
                for pname in self.group_policy_attachments.get(group_tf_name, [])
                if pname in self.policies
            ]
            principals.append(
                IAMPrincipal(
                    id=group_tf_name,
                    name=group_tf_name,
                    kind="group",
                    arn=arn,
                    account_id_inferred=inferred,
                    attached_policies=attached,
                    tags=self._parse_tags(self.groups.get(group_tf_name, {})),
                )
            )

        return principals, all_docs


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def parse_terraform_file(
    tf_file: Path,
    *,
    variables: dict[str, str] | None = None,
) -> tuple[list[IAMPrincipal], list[PolicyDocument]]:
    """
    Parse a single Terraform HCL file.
    Returns (principals, policy_documents).
    """
    return parse_terraform_files([Path(tf_file)], variables=variables)


def parse_terraform_files(
    tf_files: list[Path],
    *,
    variables: dict[str, str] | None = None,
) -> tuple[list[IAMPrincipal], list[PolicyDocument]]:
    """Parse related HCL files into one shared resource/attachment graph."""
    files = sorted(Path(path) for path in tf_files)
    if not files:
        return [], []
    state = _TFState(files[0], variables or {})
    parsed_files = []
    for tf_file in files:
        try:
            text = tf_file.read_text(encoding="utf-8")
            if re.search(r'\bdynamic\s+"statement"\s*\{', text):
                warnings.warn(
                    f"Dynamic IAM statement block in {tf_file} cannot be fully expanded "
                    "from static HCL; use terraform show -json and --plan-json",
                    UserWarning,
                    stacklevel=2,
                )
            parsed = hcl2.loads(text)
        except Exception as exc:  # noqa: BLE001
            warnings.warn(
                f"Could not parse Terraform file {tf_file}: {exc}",
                UserWarning,
                stacklevel=2,
            )
            continue
        parsed_files.append((tf_file, parsed))
        state.collect_inputs(parsed)
    state.resolve_account()
    for tf_file, parsed in parsed_files:
        state.source_path = str(tf_file)
        state.process_hcl(parsed)
    return state.build_principals()


def parse_terraform_dir(
    tf_dir: Path,
    *,
    variables: dict[str, str] | None = None,
    recursive: bool = False,
) -> tuple[list[IAMPrincipal], list[PolicyDocument]]:
    """
    Parse *.tf files in a directory; set ``recursive=True`` for modules.
    Returns merged (principals, policy_documents).
    """
    root = Path(tf_dir)
    tf_files = sorted(root.rglob("*.tf") if recursive else root.glob("*.tf"))
    return parse_terraform_files(tf_files, variables=variables)
