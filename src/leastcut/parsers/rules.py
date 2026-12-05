"""
Load privilege-escalation rules from pathfinding.cloud YAML files.

load_pathfinding_rules(rules_dir, *, cloud="aws") -> list[EscalationRule]

Schema version: 1.8.1 (DataDog/pathfinding.cloud)
"""

from __future__ import annotations

import warnings
from pathlib import Path

import yaml

from leastcut.models import EscalationPermission, EscalationRule

# ---------------------------------------------------------------------------
# Service → AWS endpoint domain mapping for iam:PassRole rules
# ---------------------------------------------------------------------------

_SERVICE_DOMAIN: dict[str, str] = {
    "lambda": "lambda.amazonaws.com",
    "ec2": "ec2.amazonaws.com",
    "glue": "glue.amazonaws.com",
    "sagemaker": "sagemaker.amazonaws.com",
    "cloudformation": "cloudformation.amazonaws.com",
    "ssm": "ssm.amazonaws.com",
    "codebuild": "codebuild.amazonaws.com",
    "stepfunctions": "states.amazonaws.com",
    "ecs": "ecs.amazonaws.com",
    "emr": "elasticmapreduce.amazonaws.com",
    "scheduler": "scheduler.amazonaws.com",
    "datapipeline": "datapipeline.amazonaws.com",
    "gamelift": "gamelift.amazonaws.com",
    "imagebuilder": "imagebuilder.amazonaws.com",
    "kinesisanalytics": "kinesisanalytics.amazonaws.com",
    "omics": "omics.amazonaws.com",
    "emrserverless": "emr-serverless.amazonaws.com",
    "braket": "braket.amazonaws.com",
    "apprunner": "apprunner.amazonaws.com",
    "batch": "batch.amazonaws.com",
    "bedrock": "bedrock.amazonaws.com",
    "cognitoidentity": "cognito-identity.amazonaws.com",
}

# Cloud-prefix patterns that identify non-AWS rules
_NON_AWS_ID_PREFIXES = ("gcp-", "azure-")
_NON_AWS_DIR_NAMES = ("gcp", "azure")


def _is_aws_rule_path(yaml_path: Path) -> bool:
    """Return True when this YAML file is an AWS rule (not GCP/Azure)."""
    # Check directory hierarchy for gcp/azure subdirectory
    for part in yaml_path.parts:
        if part.lower() in _NON_AWS_DIR_NAMES:
            return False
    return True


def _is_aws_rule_id(rule_id: str) -> bool:
    """Return True when the rule ID does not have a GCP/Azure cloud prefix."""
    lower = rule_id.lower()
    return not any(lower.startswith(p) for p in _NON_AWS_ID_PREFIXES)


def _strip_quotes(value: str) -> str:
    """Strip leading/trailing double-quotes from hcl2-parsed string values."""
    if isinstance(value, str) and len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    return value


def _parse_permission_entry(entry: dict) -> EscalationPermission:
    """Convert a raw YAML permission dict to EscalationPermission."""
    perm = str(entry.get("permission", ""))
    rc = entry.get("resourceConstraints") or entry.get("resource_constraints")
    return EscalationPermission(
        permission=perm,
        resource_constraints=str(rc) if rc else None,
    )


def _infer_passed_to_service(
    rule: EscalationRule,
) -> None:
    """
    For PassRole-based rules, infer the target service and annotate the
    iam:PassRole EscalationPermission with passed_to_service.

    Logic: if the rule has iam:PassRole in required_permissions and the rule's
    services list contains a non-iam service, derive the endpoint domain.
    """
    has_passrole = any(
        ep.permission.lower() == "iam:passrole"
        for ep in rule.required_permissions
    )
    if not has_passrole:
        return

    # Identify the target service (non-iam, non-sts entries in services)
    target_services = [
        s for s in rule.services
        if s.lower() not in ("iam", "sts")
    ]
    if not target_services:
        # Try to extract from rule name: "iam:PassRole + lambda:CreateFunction"
        name_lower = rule.name.lower()
        for svc_key in _SERVICE_DOMAIN:
            if svc_key in name_lower:
                target_services = [svc_key]
                break

    if not target_services:
        return

    # Use the first non-iam service
    target_svc = target_services[0].lower()
    endpoint = _SERVICE_DOMAIN.get(target_svc)
    if not endpoint:
        # Try prefix match
        for key, val in _SERVICE_DOMAIN.items():
            if target_svc.startswith(key) or key.startswith(target_svc):
                endpoint = val
                break

    if not endpoint:
        return

    # Annotate all iam:PassRole required permissions
    for ep in rule.required_permissions:
        if ep.permission.lower() == "iam:passrole":
            # Use model_copy to set the field (it's a Pydantic model)
            ep.__dict__["passed_to_service"] = endpoint
            # For Pydantic v2, use object.__setattr__
            object.__setattr__(ep, "passed_to_service", endpoint)


def _load_yaml_file(path: Path) -> dict | None:
    """Load a YAML rule and emit a diagnostic instead of hiding bad inputs."""
    try:
        text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(text)
        if not isinstance(data, dict):
            warnings.warn(
                f"Rule file {path} does not contain a YAML mapping",
                UserWarning,
                stacklevel=2,
            )
            return None
        return data
    except (OSError, yaml.YAMLError) as exc:
        warnings.warn(
            f"Could not load rule file {path}: {exc}",
            UserWarning,
            stacklevel=2,
        )
        return None


def _build_rule(data: dict, source_path: Path) -> EscalationRule | None:
    """
    Convert a raw YAML rule dict to an EscalationRule.
    Returns None if the data is missing required fields.
    """
    rule_id = data.get("id", "")
    if not rule_id:
        warnings.warn(
            f"Rule file {source_path} is missing its id field",
            UserWarning,
            stacklevel=2,
        )
        return None

    name = data.get("name", rule_id)
    category = data.get("category", "")
    services_raw = data.get("services", [])
    services = [str(s) for s in (services_raw if isinstance(services_raw, list) else [])]
    description = data.get("description", "")

    permissions_block = data.get("permissions", {})
    if not isinstance(permissions_block, dict):
        permissions_block = {}

    required_raw = permissions_block.get("required", []) or []
    additional_raw = permissions_block.get("additional", []) or []

    required_permissions = [
        _parse_permission_entry(e)
        for e in required_raw
        if isinstance(e, dict)
    ]
    additional_permissions = [
        _parse_permission_entry(e)
        for e in additional_raw
        if isinstance(e, dict)
    ]

    rule = EscalationRule(
        id=rule_id,
        name=name,
        category=category,
        services=services,
        description=description,
        required_permissions=required_permissions,
        additional_permissions=additional_permissions,
    )

    # Annotate PassRole rules with passed_to_service
    _infer_passed_to_service(rule)

    return rule


def load_pathfinding_rules(
    rules_dir: Path,
    *,
    cloud: str = "aws",
) -> list[EscalationRule]:
    """
    Recursively load *.yaml / *.yml rule files from *rules_dir*.

    Filters:
    - Only returns rules for the specified *cloud* (default "aws").
    - Skips files in gcp/ or azure/ subdirectories.
    - Skips rules whose id starts with "gcp-" or "azure-".

    Returns a list of EscalationRule sorted by id.
    """
    rules: list[EscalationRule] = []
    seen_ids: set[str] = set()

    rules_path = Path(rules_dir)
    if not rules_path.exists():
        return rules

    # Collect all yaml files
    yaml_files = sorted(
        list(rules_path.rglob("*.yaml")) + list(rules_path.rglob("*.yml"))
    )

    for yaml_path in yaml_files:
        # Skip non-AWS paths when cloud == "aws"
        if cloud == "aws" and not _is_aws_rule_path(yaml_path):
            continue

        data = _load_yaml_file(yaml_path)
        if data is None:
            continue

        try:
            rule = _build_rule(data, yaml_path)
        except (TypeError, ValueError) as exc:
            warnings.warn(
                f"Could not build escalation rule from {yaml_path}: {exc}",
                UserWarning,
                stacklevel=2,
            )
            continue
        if rule is None:
            continue

        # Filter by cloud prefix on ID
        if cloud == "aws" and not _is_aws_rule_id(rule.id):
            continue

        # Deduplicate
        if rule.id in seen_ids:
            continue
        seen_ids.add(rule.id)

        rules.append(rule)

    # Sort by id for determinism
    rules.sort(key=lambda r: r.id)
    return rules
