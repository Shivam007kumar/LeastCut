"""
Parse observed runtime usage records into ObservedUsage objects.

parse_cloudtrail_records(data: dict | list) -> list[ObservedUsage]
parse_usage_jsonl(path: Path) -> list[ObservedUsage]
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any, TextIO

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
                existing.owner = u.owner
    return list(merged.values())


def _record_to_usage(record: dict) -> list[ObservedUsage]:
    """Parse one CloudTrail, gh-aw audit, or FinOps record."""
    if isinstance(record.get("Records"), list):
        return [
            usage
            for item in record["Records"]
            if (usage := _cloudtrail_record_to_usage(item)) is not None
        ]

    cloudtrail_usage = _cloudtrail_record_to_usage(record)
    if cloudtrail_usage is not None:
        return [cloudtrail_usage]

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
    path_obj = Path(path)
    if not path_obj.exists():
        return []
    json_lines = path_obj.name.lower().endswith((".jsonl", ".ndjson", ".jsonl.gz", ".ndjson.gz"))
    merged: dict[str, ObservedUsage] = {}

    if json_lines:
        with _open_text(path_obj) as stream:
            for line in stream:
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(record, dict):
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
    except (json.JSONDecodeError, ValueError):
        pass

    # A standalone event document, or a JSONL file with a nonstandard suffix.
    # Only this fallback materializes a JSON object rather than a Records array.
    try:
        with _open_text(path_obj) as stream:
            data = json.load(stream)
    except (json.JSONDecodeError, UnicodeDecodeError):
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
