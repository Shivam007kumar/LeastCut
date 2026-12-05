"""
Parse observed runtime usage records into ObservedUsage objects.

parse_cloudtrail_records(data: dict | list) -> list[ObservedUsage]
parse_usage_jsonl(path: Path) -> list[ObservedUsage]
"""
from __future__ import annotations

import gzip
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, TextIO

from leastcut.models import IAMPrincipal, ObservedUsage, WorkflowSpec

_ASSUMED_ROLE_ARN_RE = re.compile(
    r"^arn:(?P<partition>[^:]+):sts::(?P<account>\d{12}):assumed-role/(?P<role>.+?)/[^/]+$"
)
_ACCOUNT_ARN_RE = re.compile(r"^arn:[^:]+:[^:]+:[^:]*:(\d{12}):")
_TELEMETRY_KEYS = {
    "principal_id", "iam_calls", "eventName", "workflow_id", "userIdentity",
    "tools_used", "domains_used", "owner", "action", "event", "tool_name",
    "domain", "actor", "user", "principal", "eventSource", "resource", "resources",
}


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


def _arn_account(arn: str) -> str:
    match = _ACCOUNT_ARN_RE.match(arn)
    return match[1] if match else ""


def normalize_usage_targets(
    usages: list[ObservedUsage],
    principals: list[IAMPrincipal],
    workflows: list[WorkflowSpec],
    *,
    strict: bool = False,
) -> tuple[list[ObservedUsage], list[str]]:
    """Resolve usage IDs to loaded principal/workflow IDs without guessing collisions."""
    aliases: dict[str, set[str]] = {}
    principal_accounts = {
        p.id: "" if p.account_id_inferred else _arn_account(p.arn) or _arn_account(p.id)
        for p in principals
    }
    inferred_ids = {p.id for p in principals if p.account_id_inferred}
    role_ids = {p.id for p in principals if p.kind == "role"}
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

    resolved: list[tuple[ObservedUsage, str | None]] = []
    observed_accounts: dict[str, set[str]] = defaultdict(set)
    unresolved: list[str] = []
    for usage in usages:
        raw_id = usage.principal_or_workflow_id
        canonical_arn = normalize_assumed_role_arn(raw_id)
        matches = aliases.get(raw_id, set()) | aliases.get(canonical_arn, set())
        account = _arn_account(raw_id)
        role_name = _role_name_from_arn(canonical_arn)
        if account:
            matches = {
                pid for pid in matches
                if (not role_name or pid not in inferred_ids)
                and principal_accounts.get(pid) in {"", account}
            }
        if not matches and role_name:
            matches = {
                pid for pid in aliases.get(role_name, set())
                if pid in role_ids
                and (not account or principal_accounts[pid] in {"", account})
            }
            if account:
                exact_account = {pid for pid in matches if principal_accounts[pid] == account}
                matches = exact_account or matches
        if len(matches) != 1:
            if usage.iam_calls or usage.tools_used or usage.domains_used or usage.owner:
                unresolved.append(raw_id)
            resolved.append((usage, None))
            continue
        target = next(iter(matches))
        resolved.append((usage, target))
        if account and target in inferred_ids:
            observed_accounts[target].add(account)

    normalized = []
    for usage, target in resolved:
        if target is None:
            normalized.append(usage)
        elif len(observed_accounts.get(target, ())) > 1:
            unresolved.append(usage.principal_or_workflow_id)
            normalized.append(usage)
        else:
            normalized.append(
                usage.model_copy(update={"principal_or_workflow_id": target}, deep=True)
            )
    unresolved = list(dict.fromkeys(unresolved))
    if strict and unresolved:
        joined = ", ".join(unresolved)
        raise ValueError(f"Usage references unknown or ambiguous principals/workflows: {joined}")
    return normalized, unresolved


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _cloudtrail_identity(record: dict) -> str:
    identity = record.get("userIdentity")
    if not isinstance(identity, dict):
        return ""
    session_context = identity.get("sessionContext")
    issuer = session_context.get("sessionIssuer") if isinstance(session_context, dict) else None
    issuer_arn = _text(issuer.get("arn")) if isinstance(issuer, dict) else ""
    identity_arn = normalize_assumed_role_arn(_text(identity.get("arn")))
    if _arn_account(identity_arn) and _arn_account(issuer_arn) != _arn_account(identity_arn):
        issuer_arn = ""
    return issuer_arn or identity_arn or _text(identity.get("userName")) or _text(identity.get("principalId"))


def _cloudtrail_record_to_usages(record: dict, *, principal_id: str = "") -> list[ObservedUsage]:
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
    principal_id = principal_id or _cloudtrail_identity(record)

    if not principal_id:
        return []

    # Build action string from eventSource + eventName
    event_source = _text(record.get("eventSource"))
    event_name = _text(record.get("eventName"))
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


class _IncompleteTelemetryError(ValueError):
    """A telemetry object has no identity or no observed operation."""


def _record_to_usage(record: dict, line_no: int) -> list[ObservedUsage]:
    """Parse one CloudTrail, gh-aw audit, or FinOps record."""
    principal_id = _cloudtrail_identity(record) or next(
        (value for key in ("principal_id", "workflow_id", "actor", "user", "principal")
         if (value := _text(record.get(key)))),
        "",
    )
    if not principal_id:
        raise _IncompleteTelemetryError(f"Incomplete telemetry record at line {line_no}: missing identity")

    cloudtrail_usages = _cloudtrail_record_to_usages(record, principal_id=principal_id)
    if cloudtrail_usages:
        return cloudtrail_usages

    action = _text(record.get("action")) or _text(record.get("event"))
    usage = ObservedUsage(
        principal_or_workflow_id=str(principal_id),
        iam_calls=record.get("iam_calls", []),
        tools_used=record.get("tools_used", []),
        domains_used=record.get("domains_used", []),
        owner=_text(record.get("owner")),
    )
    if action and (record.get("principal_id") or not record.get("workflow_id")):
        usage.iam_calls.append((str(action), str(record.get("resource", "*"))))
    if tool := _text(record.get("tool_name")):
        usage.tools_used.append(tool)
    if domain := _text(record.get("domain")):
        usage.domains_used.append(domain)
    if not (
        any(_text(action) and _text(resource) for action, resource in usage.iam_calls)
        or any(_text(tool) for tool in usage.tools_used)
        or any(_text(domain) for domain in usage.domains_used)
        or usage.owner
    ):
        raise _IncompleteTelemetryError(f"Incomplete telemetry record at line {line_no}: missing usage payload")
    return [usage]


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"{value} is not valid JSON")


class _JSONStream:
    """Small buffered JSON reader that decodes one top-level array item at a time."""

    def __init__(self, stream: TextIO, chunk_size: int = 64 * 1024) -> None:
        self.stream = stream
        self.chunk_size = chunk_size
        self.buffer = ""
        self.position = 0
        self.line_number = 1
        self.eof = False
        self.decoder = json.JSONDecoder(parse_constant=_reject_json_constant)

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

    def _ensure(self) -> bool:
        while len(self.buffer) <= self.position and not self.eof:
            self._fill()
        return len(self.buffer) > self.position

    def skip_space(self) -> bool:
        saw_newline = False
        while self._ensure() and self.buffer[self.position] in " \t\r\n":
            saw_newline |= self.buffer[self.position] in "\r\n"
            self.line_number += self.buffer[self.position] == "\n"
            self.position += 1
        return saw_newline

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
                # A number at the buffer boundary may continue in the next chunk.
                if type(value) in (int, float):
                    at_value_boundary = end < len(self.buffer) and self.buffer[end] in ",]} \t\r\n"
                    if not at_value_boundary and self._fill():
                        continue
                self.line_number += self.buffer.count("\n", self.position, end)
                self.position = end
                return value
            except json.JSONDecodeError:
                if not self._fill():
                    raise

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
            self.skip_space()
            yield self.line_number, self.value()


def _iter_json_document(stream: TextIO, *, allow_multiple: bool = False):
    """Stream records while validating the entire JSON document."""
    reader = _JSONStream(stream)
    if reader.peek() == "[":
        yield from reader.array_items()
    else:
        while True:
            line_no = reader.line_number
            reader.take("{")
            record = {}
            streamed_records = False
            first = True
            while reader.peek() != "}":
                if not first:
                    reader.take(",")
                first = False
                key = reader.value()
                if not isinstance(key, str):
                    raise ValueError("Expected a JSON object key")  # noqa: TRY004
                reader.take(":")
                if key == "Records":
                    if streamed_records:
                        raise ValueError("Duplicate CloudTrail Records key")
                    yield from reader.array_items()
                    streamed_records = True
                else:
                    record[key] = reader.value()
            reader.take("}")
            if not streamed_records:
                yield line_no, record
            if not allow_multiple or not reader.skip_space() or reader.peek() != "{":
                break
    if reader.peek():
        raise ValueError("Unexpected data after the JSON document")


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


def _validated_record(record: Any, line_no: int) -> list[ObservedUsage]:
    if not isinstance(record, dict):
        raise ValueError("Expected a JSON object")  # noqa: TRY004
    if "Records" in record:
        if not isinstance(record["Records"], list):
            raise ValueError("Expected a CloudTrail Records array")
        return [usage for item in record["Records"] for usage in _validated_record(item, line_no)]
    if not (_TELEMETRY_KEYS & record.keys()):
        raise ValueError("Unrecognized telemetry object")
    return _record_to_usage(record, line_no)


def parse_usage_jsonl(path: Path, *, strict: bool = True) -> list[ObservedUsage]:
    """Read JSONL, CloudTrail JSON, or a stream from a FIFO or file descriptor."""
    path_obj = Path(path)
    suffix = path_obj.name.lower().removesuffix(".gz")
    json_lines = suffix.endswith((".jsonl", ".ndjson"))
    merged: dict[str, ObservedUsage] = {}

    with _open_text(path_obj) as stream:
        if json_lines:
            for line_number, line in enumerate(stream, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line, parse_constant=_reject_json_constant)
                    for usage in _validated_record(record, line_number):
                        _merge_into(merged, usage)
                except _IncompleteTelemetryError:
                    raise
                except ValueError as exc:
                    if strict:
                        raise ValueError(f"Invalid telemetry in {path_obj} at line {line_number}: {exc}") from exc
        else:
            # Process substitution and named pipes commonly have no extension.
            # Read them once, accepting either a JSON export or a stream of objects.
            try:
                for line_number, record in _iter_json_document(stream, allow_multiple=not suffix.endswith(".json")):
                    try:
                        for usage in _validated_record(record, line_number):
                            _merge_into(merged, usage)
                    except _IncompleteTelemetryError:
                        raise
                    except ValueError:
                        if strict:
                            raise
            except _IncompleteTelemetryError:
                raise
            except ValueError as exc:
                if strict:
                    raise ValueError(f"Invalid telemetry JSON in {path_obj}: {exc}") from exc
                return []
    return list(merged.values())


def parse_usage_file(path: Path, *, strict: bool = True) -> list[ObservedUsage]:
    """Parse an explicitly provided usage path, failing on missing or malformed data."""
    return parse_usage_jsonl(path, strict=strict)
