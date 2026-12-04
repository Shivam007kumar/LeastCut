"""
Parse observed runtime usage records into ObservedUsage objects.

parse_cloudtrail_records(data: dict | list) -> list[ObservedUsage]
parse_usage_jsonl(path: Path) -> list[ObservedUsage]
"""
from __future__ import annotations

import json
from pathlib import Path

from leastcut.models import ObservedUsage


def _cloudtrail_record_to_usage(record: dict) -> ObservedUsage | None:
    """
    Convert a single CloudTrail event record to an ObservedUsage.

    CloudTrail records have:
    - eventSource: "iam.amazonaws.com"
    - eventName: "CreatePolicyVersion"
    - userIdentity.arn or userIdentity.userName
    - resources: list of {ARN, accountId, type}
    """
    if not isinstance(record, dict):
        return None

    # Derive principal ID
    user_identity = record.get("userIdentity", {})
    principal_id = ""
    if isinstance(user_identity, dict):
        principal_id = (
            user_identity.get("userName")
            or user_identity.get("arn")
            or user_identity.get("principalId")
            or ""
        )

    if not principal_id:
        return None

    # Build action string from eventSource + eventName
    event_source = record.get("eventSource", "")
    event_name = record.get("eventName", "")
    if not event_name:
        return None

    service = event_source.replace(".amazonaws.com", "")
    action = f"{service}:{event_name}" if service else event_name

    # Determine resource
    resources_list = record.get("resources")
    resource_arn = "*"
    if isinstance(resources_list, list) and resources_list:
        first = resources_list[0]
        if isinstance(first, dict):
            resource_arn = first.get("ARN") or first.get("arn") or "*"

    return ObservedUsage(
        principal_or_workflow_id=principal_id,
        iam_calls=[(action, resource_arn)],
    )


def _merge_usages(usages: list[ObservedUsage]) -> list[ObservedUsage]:
    """Merge multiple ObservedUsage records with the same principal_id."""
    merged: dict[str, ObservedUsage] = {}
    for u in usages:
        pid = u.principal_or_workflow_id
        if pid not in merged:
            merged[pid] = ObservedUsage(
                principal_or_workflow_id=pid,
                iam_calls=list(u.iam_calls),
                tools_used=list(u.tools_used),
                domains_used=list(u.domains_used),
            )
        else:
            existing = merged[pid]
            # Extend all lists with deduplication
            existing_calls = set(existing.iam_calls)
            for call in u.iam_calls:
                if call not in existing_calls:
                    existing.iam_calls.append(call)  # type: ignore[attr-defined]
                    existing_calls.add(call)
            existing_tools = set(existing.tools_used)
            for tool in u.tools_used:
                if tool not in existing_tools:
                    existing.tools_used.append(tool)  # type: ignore[attr-defined]
                    existing_tools.add(tool)
            existing_domains = set(existing.domains_used)
            for domain in u.domains_used:
                if domain not in existing_domains:
                    existing.domains_used.append(domain)  # type: ignore[attr-defined]
                    existing_domains.add(domain)
            if u.owner and not existing.owner:
                existing.owner = u.owner  # type: ignore[attr-defined]
    return list(merged.values())


def parse_cloudtrail_records(data: dict | list) -> list[ObservedUsage]:
    """
    Parse AWS CloudTrail JSON (Records[] format) or a list of records.

    Accepts:
    - {"Records": [...]}  — standard CloudTrail JSON
    - [record, ...]       — raw list
    """
    if isinstance(data, dict):
        records = data.get("Records", [])
        if not isinstance(records, list):
            records = []
    elif isinstance(data, list):
        records = data
    else:
        return []

    raw_usages: list[ObservedUsage] = []
    for record in records:
        u = _cloudtrail_record_to_usage(record)
        if u is not None:
            raw_usages.append(u)

    return _merge_usages(raw_usages)


def parse_usage_jsonl(path: Path) -> list[ObservedUsage]:
    """
    Parse a JSONL file (one JSON object per line) into ObservedUsage records.

    Each line may be:
    - A CloudTrail-style record (eventSource, eventName, userIdentity)
    - A gh-aw audit log line (action, actor, etc.)
    """
    raw_usages: list[ObservedUsage] = []
    path_obj = Path(path)
    if not path_obj.exists():
        return []

    text = path_obj.read_text(encoding="utf-8")
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue

        # Try CloudTrail format
        u = _cloudtrail_record_to_usage(record)
        if u is not None:
            raw_usages.append(u)
            continue

        # Try gh-aw audit format: {workflow_id, tool_name, domain}
        wf_id = record.get("workflow_id")
        if wf_id:
            raw_usages.append(
                ObservedUsage(
                    principal_or_workflow_id=str(wf_id),
                    tools_used=[str(record["tool_name"])] if record.get("tool_name") else [],
                    domains_used=[str(record["domain"])] if record.get("domain") else [],
                )
            )
            continue

        # Try FinOps / generic format: {principal_id, action, resource, owner?}
        pid = record.get("principal_id")
        if pid:
            action = record.get("action") or record.get("event")
            owner = str(record.get("owner", "") or "")
            if action:
                resource = str(record.get("resource", "*"))
                raw_usages.append(
                    ObservedUsage(
                        principal_or_workflow_id=str(pid),
                        iam_calls=[(str(action), resource)],
                        owner=owner,
                    )
                )
            elif owner:
                # Owner-only CUR 2.0 attribution line
                raw_usages.append(
                    ObservedUsage(
                        principal_or_workflow_id=str(pid),
                        owner=owner,
                    )
                )
            continue

        # Try gh-aw audit format: {action, actor, ...}
        actor = record.get("actor") or record.get("user") or record.get("principal")
        if action and actor:
            raw_usages.append(
                ObservedUsage(
                    principal_or_workflow_id=str(actor),
                    iam_calls=[(str(action), "*")],
                )
            )

    return _merge_usages(raw_usages)
