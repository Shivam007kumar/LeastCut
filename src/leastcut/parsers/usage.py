"""
Parse observed runtime usage records into ObservedUsage objects.

parse_cloudtrail_records(data: dict | list) -> list[ObservedUsage]
parse_usage_jsonl(path: Path) -> list[ObservedUsage]
"""
from __future__ import annotations

import gzip
import json
import re
from pathlib import Path
from typing import Any, TextIO

from leastcut.models import IAMPrincipal, ObservedUsage, WorkflowSpec

_ASSUMED_ROLE_ARN_RE = re.compile(
    r"^arn:(?P<partition>[^:]+):sts::(?P<account>\d{12}):assumed-role/(?P<role>.+?)/[^/]+$"
)


def normalize_assumed_role_arn(arn: str) -> str:
    """Convert an STS assumed-role session ARN to its IAM role ARN."""
    match = _ASSUMED_ROLE_ARN_RE.fullmatch(arn)
    if not match:
        return arn
    return (
        f"arn:{match.group('partition')}:iam::{match.group('account')}:"
        f"role/{match.group('role')}"
    )


def _role_name_from_arn(arn: str) -> str:
    normalized = normalize_assumed_role_arn(arn)
    marker = ":role/"
    return normalized.rsplit(marker, 1)[-1].rsplit("/", 1)[-1] if marker in normalized else ""


def normalize_usage_targets(
    usages: list[ObservedUsage],
    principals: list[IAMPrincipal],
    workflows: list[WorkflowSpec],
    *,
    strict: bool = False,
) -> tuple[list[ObservedUsage], list[str]]:
    """Resolve usage IDs to loaded principal/workflow IDs without guessing collisions."""
    aliases: dict[str, set[str]] = {}
    for principal in principals:
        candidates = {principal.id, principal.name, principal.arn}
        if principal.kind == "role":
            candidates.add(_role_name_from_arn(principal.arn))
        for alias in candidates:
            if alias:
                aliases.setdefault(alias, set()).add(principal.id)
    for workflow in workflows:
        for alias in {workflow.id, workflow.name, Path(workflow.source_path).stem if workflow.source_path else ""}:
            if alias:
                aliases.setdefault(alias, set()).add(workflow.id)

    normalized: list[ObservedUsage] = []
    unresolved: list[str] = []
    for usage in usages:
        raw_id = usage.principal_or_workflow_id
        candidate_aliases = {raw_id, normalize_assumed_role_arn(raw_id)}
        role_name = _role_name_from_arn(raw_id)
        if role_name:
            candidate_aliases.add(role_name)
        matches = set().union(*(aliases.get(alias, set()) for alias in candidate_aliases))
        if len(matches) != 1:
            if usage.iam_calls or usage.tools_used or usage.domains_used or usage.owner:
                unresolved.append(raw_id)
            normalized.append(usage)
            continue
        target = next(iter(matches))
        normalized.append(
            usage.model_copy(update={"principal_or_workflow_id": target}, deep=True)
        )
    unresolved = list(dict.fromkeys(unresolved))
    if strict and unresolved:
        joined = ", ".join(unresolved)
        raise ValueError(f"Usage references unknown or ambiguous principals/workflows: {joined}")
    return normalized, unresolved


def _cloudtrail_record_to_usages(record: dict) -> list[ObservedUsage]:
    """
    Convert a single CloudTrail event record to an ObservedUsage.

    CloudTrail records have:
    - eventSource: "iam.amazonaws.com"
    - eventName: "CreatePolicyVersion"
    - userIdentity.arn or userIdentity.userName
    - resources: list of {ARN, accountId, type}
    """
    if not isinstance(record, dict):
        return []

    # Derive principal ID
    user_identity = record.get("userIdentity", {})
    principal_id = ""
    if isinstance(user_identity, dict):
        session_context = user_identity.get("sessionContext")
        issuer = session_context.get("sessionIssuer") if isinstance(session_context, dict) else None
        issuer_arn = issuer.get("arn") if isinstance(issuer, dict) else None
        identity_arn = str(user_identity.get("arn") or "")
        principal_id = (
            issuer_arn
            or normalize_assumed_role_arn(identity_arn)
            or user_identity.get("userName")
            or user_identity.get("principalId")
            or ""
        )

    if not principal_id:
        return []

    # Build action string from eventSource + eventName
    event_source = str(record.get("eventSource") or "")
    event_name = str(record.get("eventName") or "")
    if not event_name:
        return []

    service = event_source.replace(".amazonaws.com", "")
    action = f"{service}:{event_name}" if service else event_name

    # Determine resource
    resources_list = record.get("resources")
    resource_arns: list[str] = []
    if isinstance(resources_list, list) and resources_list:
        for resource in resources_list:
            if isinstance(resource, dict):
                arn = resource.get("ARN") or resource.get("arn")
                if arn:
                    resource_arns.append(str(arn))
    if not resource_arns:
        resource_arns = ["*"]

    return [
        ObservedUsage(
            principal_or_workflow_id=str(principal_id),
            iam_calls=[(action, resource_arn)],
        )
        for resource_arn in dict.fromkeys(resource_arns)
    ]


def _cloudtrail_record_to_usage(record: dict) -> ObservedUsage | None:
    """Backward-compatible helper returning the first resource record."""
    usages = _cloudtrail_record_to_usages(record)
    return usages[0] if usages else None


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
                existing.owner = u.owner
    return list(merged.values())


def _record_to_usage(record: dict) -> list[ObservedUsage]:
    """Parse one CloudTrail, gh-aw audit, or FinOps record."""
    if isinstance(record.get("Records"), list):
        return [
            usage
            for item in record["Records"]
            for usage in _cloudtrail_record_to_usages(item)
        ]

    cloudtrail_usages = _cloudtrail_record_to_usages(record)
    if cloudtrail_usages:
        return cloudtrail_usages

    workflow_id = record.get("workflow_id")
    if workflow_id:
        return [ObservedUsage(
            principal_or_workflow_id=str(workflow_id),
            tools_used=[str(record["tool_name"])] if record.get("tool_name") else [],
            domains_used=[str(record["domain"])] if record.get("domain") else [],
        )]

    principal_id = record.get("principal_id")
    action = record.get("action") or record.get("event")
    owner = str(record.get("owner", "") or "")
    if principal_id:
        if action:
            return [ObservedUsage(
                principal_or_workflow_id=str(principal_id),
                iam_calls=[(str(action), str(record.get("resource", "*")))],
                owner=owner,
            )]
        if owner:
            return [ObservedUsage(principal_or_workflow_id=str(principal_id), owner=owner)]
        return []

    actor = record.get("actor") or record.get("user") or record.get("principal")
    if action and actor:
        return [ObservedUsage(
            principal_or_workflow_id=str(actor),
            iam_calls=[(str(action), str(record.get("resource", "*")))],
        )]
    return []


class _JSONStream:
    """Small buffered JSON reader that decodes one top-level array item at a time."""

    def __init__(self, stream: TextIO, chunk_size: int = 64 * 1024) -> None:
        self.stream = stream
        self.chunk_size = chunk_size
        self.buffer = ""
        self.position = 0
        self.eof = False
        self.decoder = json.JSONDecoder()

    def _fill(self) -> bool:
        if self.eof:
            return False
        if self.position:
            self.buffer = self.buffer[self.position:]
            self.position = 0
        chunk = self.stream.read(self.chunk_size)
        if not chunk:
            self.eof = True
            return False
        self.buffer += chunk
        return True

    def _ensure(self, offset: int = 0) -> bool:
        while len(self.buffer) <= self.position + offset and not self.eof:
            self._fill()
        return len(self.buffer) > self.position + offset

    def skip_space(self) -> None:
        while True:
            while self._ensure() and self.buffer[self.position].isspace():
                self.position += 1
            if self._ensure():
                return

    def peek(self) -> str:
        self.skip_space()
        return self.buffer[self.position] if self._ensure() else ""

    def take(self, expected: str) -> None:
        self.skip_space()
        if not self._ensure() or self.buffer[self.position] != expected:
            raise ValueError(f"Expected {expected!r} in JSON stream")
        self.position += 1

    def value(self) -> Any:
        self.skip_space()
        while True:
            try:
                value, end = self.decoder.raw_decode(self.buffer, self.position)
                self.position = end
                return value
            except json.JSONDecodeError:
                if not self._fill():
                    raise

    def skip_value(self) -> None:
        """Skip a JSON value without materializing a large nested value."""
        self.skip_space()
        if self.peek() not in ("{", "["):
            self.value()
            return
        depth = 0
        quoted = False
        escaped = False
        while self._ensure():
            char = self.buffer[self.position]
            self.position += 1
            if quoted:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = False
                continue
            if char == '"':
                quoted = True
            elif char in "[{":
                depth += 1
            elif char in "]}":
                depth -= 1
                if depth == 0:
                    return
        raise ValueError("Unexpected end of JSON while skipping a value")

    def array_items(self):
        self.take("[")
        first = True
        while True:
            token = self.peek()
            if token == "]":
                self.position += 1
                return
            if not token:
                raise ValueError("Unexpected end of JSON array")
            if not first:
                self.take(",")
            first = False
            yield self.value()


def _iter_json_document(stream: TextIO):
    """Stream root-array items or a CloudTrail object's Records array."""
    reader = _JSONStream(stream)
    token = reader.peek()
    if token == "[":
        yield from reader.array_items()
        return
    if token != "{":
        value = reader.value()
        if isinstance(value, list):
            yield from value
        elif isinstance(value, dict):
            yield value
        return

    reader.take("{")
    first = True
    while reader.peek() != "}":
        if not reader.peek():
            raise ValueError("Unexpected end of JSON object")
        if not first:
            reader.take(",")
        first = False
        key = reader.value()
        reader.take(":")
        if key == "Records" and reader.peek() == "[":
            yield from reader.array_items()
            return
        reader.skip_value()
    # A small standalone CloudTrail event object has no Records array.
    # The caller reopens it with json.load after this streaming pass yields none.


def _open_text(path: Path) -> TextIO:
    if path.name.lower().endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8")
    return path.open("r", encoding="utf-8")


def _merge_into(merged: dict[str, ObservedUsage], usage: ObservedUsage) -> None:
    pid = usage.principal_or_workflow_id
    existing = merged.get(pid)
    if existing is None:
        merged[pid] = usage.model_copy(deep=True)
        return
    for field in ("iam_calls", "tools_used", "domains_used"):
        target = getattr(existing, field)
        for value in getattr(usage, field):
            if value not in target:
                target.append(value)
    if usage.owner and not existing.owner:
        existing.owner = usage.owner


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
        raw_usages.extend(_cloudtrail_record_to_usages(record))

    return _merge_usages(raw_usages)


def parse_usage_jsonl(path: Path, *, strict: bool = True) -> list[ObservedUsage]:
    """
    Parse a JSONL file (one JSON object per line) into ObservedUsage records.

    Each line may be:
    - A CloudTrail-style record (eventSource, eventName, userIdentity)
    - A gh-aw audit log line (action, actor, etc.)
    """
    path_obj = Path(path)
    if not path_obj.exists():
        raise FileNotFoundError(path_obj)
    json_lines = path_obj.name.lower().endswith((".jsonl", ".ndjson", ".jsonl.gz", ".ndjson.gz"))
    merged: dict[str, ObservedUsage] = {}

    if json_lines:
        with _open_text(path_obj) as stream:
            for line_number, line in enumerate(stream, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    if strict:
                        raise ValueError(
                            f"Malformed JSON in {path_obj} at line {line_number}: {exc.msg}"
                        ) from exc
                    continue
                if not isinstance(record, dict):
                    if strict:
                        raise ValueError(
                            f"Expected a JSON object in {path_obj} at line {line_number}"
                        )
                    continue
                for usage in _record_to_usage(record):
                    _merge_into(merged, usage)
        return list(merged.values())

    # CloudTrail's JSON export stores all events in Records[]. Decode one
    # event at a time from plain or gzip-compressed JSON.
    try:
        with _open_text(path_obj) as stream:
            saw_records = False
            for record in _iter_json_document(stream):
                saw_records = True
                if isinstance(record, dict):
                    for usage in _record_to_usage(record):
                        _merge_into(merged, usage)
        if saw_records:
            return list(merged.values())
    except (json.JSONDecodeError, ValueError, UnicodeDecodeError) as exc:
        if strict:
            raise ValueError(f"Malformed JSON in {path_obj}: {exc}") from exc

    # A standalone event document, or a JSONL file with a nonstandard suffix.
    # Only this fallback materializes a JSON object rather than a Records array.
    try:
        with _open_text(path_obj) as stream:
            data = json.load(stream)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        if strict:
            # Accept JSONL content even when the file has a nonstandard suffix,
            # but report the first malformed line precisely.
            line_usages: list[ObservedUsage] = []
            with _open_text(path_obj) as stream:
                for line_number, line in enumerate(stream, start=1):
                    if not line.strip():
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError as line_exc:
                        raise ValueError(
                            f"Malformed JSON in {path_obj} at line {line_number}: {line_exc.msg}"
                        ) from line_exc
                    if isinstance(record, dict):
                        line_usages.extend(_record_to_usage(record))
            if line_usages:
                return _merge_usages(line_usages)
            raise ValueError(f"Malformed JSON in {path_obj}: {exc}") from exc
        with _open_text(path_obj) as stream:
            for line in stream:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(record, dict):
                    for usage in _record_to_usage(record):
                        _merge_into(merged, usage)
        return list(merged.values())

    records = data.get("Records", []) if isinstance(data, dict) else data
    for record in records if isinstance(records, list) else [data]:
        if isinstance(record, dict):
            for usage in _record_to_usage(record):
                _merge_into(merged, usage)
    return list(merged.values())


def parse_usage_file(path: Path, *, strict: bool = True) -> list[ObservedUsage]:
    """Parse an explicitly provided usage path, failing on missing or malformed data."""
    return parse_usage_jsonl(path, strict=strict)
