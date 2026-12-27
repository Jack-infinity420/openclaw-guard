from __future__ import annotations

import base64
import binascii
import hashlib
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .events import NormalizedEvent, ToolCallView, ToolResultView
from .parser import redact_text

SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}

_SHELL_WRAP_RE = re.compile(
    r"(?is)^\s*(?:sudo\s+)?(?:ba|z|da|k|tc|fi)?sh\s+-c\s+(?P<inner>.+)$"
)
_CMD_WRAP_RE = re.compile(
    r"(?is)^\s*(?:cmd(?:\.exe)?|powershell(?:\.exe)?)\s+(?:/c|-command)\s+(?P<inner>.+)$"
)
_BASE64_PIPE_RE = re.compile(
    r"(?is)\b(?:echo|printf|cat)\s+(?P<quote>['\"]?)(?P<payload>[A-Za-z0-9+/=]{16,})(?P=quote)\s*\|\s*base64\s+(?:-d|--decode)"
)
_BASE64_HERESTRING_RE = re.compile(
    r"(?is)\bbase64\s+(?:-d|--decode)\s*(?:<<<|<<)\s*(?P<quote>['\"]?)(?P<payload>[A-Za-z0-9+/=]{16,})(?P=quote)"
)
_BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=]{20,}")
_SEGMENT_RE = re.compile(r"\s*(?:&&|\|\||;|\n|\|)\s*")
_SURROUNDING_QUOTES = ("'", '"', "`")


@dataclass(frozen=True)
class CommandVariants:
    raw: str
    normalized: str
    variants: tuple[str, ...]


def _clean_text(value: str) -> str:
    text = unicodedata.normalize("NFKC", value)
    text = text.replace("\\\r\n", " ").replace("\\\n", " ")
    return re.sub(r"\s+", " ", text).strip()


def _strip_quotes(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in _SURROUNDING_QUOTES:
        return text[1:-1]
    return text


def _decode_base64(token: str) -> str | None:
    padded = token + "=" * ((4 - len(token) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if not text:
        return None
    if any(ord(char) < 32 and char not in "\n\r\t" for char in text):
        return None
    return text


def _decode_escapes(text: str) -> str | None:
    decoded = re.sub(
        r"\\x([0-9a-fA-F]{2})",
        lambda match: chr(int(match.group(1), 16)),
        text,
    )
    decoded = re.sub(
        r"\\u([0-9a-fA-F]{4})",
        lambda match: chr(int(match.group(1), 16)),
        decoded,
    )
    decoded = re.sub(
        r"\\([0-7]{3})",
        lambda match: chr(int(match.group(1), 8)),
        decoded,
    )
    return decoded if decoded != text else None


def _extract_decoded(text: str) -> list[str]:
    decoded: list[str] = []
    for pattern in (_BASE64_PIPE_RE, _BASE64_HERESTRING_RE):
        for match in pattern.finditer(text):
            value = _decode_base64(match.group("payload"))
            if value:
                decoded.append(value)
    if "base64" in text.lower():
        for token in _BASE64_TOKEN_RE.findall(text):
            value = _decode_base64(token)
            if value:
                decoded.append(value)
    value = _decode_escapes(text)
    if value:
        decoded.append(value)
    return decoded


def _extract_inner(text: str) -> list[str]:
    inner: list[str] = []
    for pattern in (_SHELL_WRAP_RE, _CMD_WRAP_RE):
        match = pattern.match(text)
        if match:
            value = _strip_quotes(match.group("inner"))
            if value and value != text:
                inner.append(value)
    return inner


def normalize_command(command: str | None) -> CommandVariants:
    raw = command or ""
    queue: list[tuple[str, int]] = [(_clean_text(raw), 0)]
    seen: set[str] = set()
    variants: list[str] = []
    while queue and len(variants) < 40:
        text, depth = queue.pop(0)
        text = _clean_text(text)
        if not text or text in seen:
            continue
        seen.add(text)
        variants.append(text)
        if depth >= 2:
            continue
        for inner in _extract_inner(text):
            queue.append((inner, depth + 1))
        for decoded in _extract_decoded(text):
            queue.append((decoded, depth + 1))
        for segment in _SEGMENT_RE.split(text):
            segment = _clean_text(segment)
            if segment and segment != text:
                queue.append((segment, depth + 1))
    normalized = variants[0] if variants else ""
    return CommandVariants(raw=raw, normalized=normalized, variants=tuple(variants))


@dataclass(frozen=True)
class MatchSpec:
    roles: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    statuses: tuple[str, ...] = ()
    command_regex: re.Pattern[str] | None = None
    path_regex: re.Pattern[str] | None = None
    text_regex: re.Pattern[str] | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None, label: str) -> "MatchSpec":
        data = data or {}

        def compile_regex(key: str) -> re.Pattern[str] | None:
            value = data.get(key)
            if value is None:
                return None
            try:
                return re.compile(str(value))
            except re.error as exc:
                raise ValueError(f"{label}.{key} invalid regex: {exc}") from exc

        return cls(
            roles=tuple(str(item) for item in data.get("roles", ())),
            tools=tuple(str(item) for item in data.get("tools", ())),
            statuses=tuple(str(item) for item in data.get("statuses", ())),
            command_regex=compile_regex("command_regex"),
            path_regex=compile_regex("path_regex"),
            text_regex=compile_regex("text_regex"),
        )

    def matches_text(self, event: NormalizedEvent) -> str | None:
        if self.text_regex is None or not event.text:
            return None
        if self.roles and event.role not in self.roles:
            return None
        match = self.text_regex.search(event.text)
        return match.group(0) if match else None

    def matches_call(self, call: ToolCallView) -> str | None:
        if self.tools and call.tool not in self.tools:
            return None
        if self.command_regex is not None and call.command:
            for variant in normalize_command(call.command).variants:
                match = self.command_regex.search(variant)
                if match:
                    return match.group(0) or variant
        if self.path_regex is not None and call.path:
            match = self.path_regex.search(call.path)
            if match:
                return match.group(0) or call.path
        return None

    def matches_result(self, result: ToolResultView) -> str | None:
        if self.tools and result.tool not in self.tools:
            return None
        if not self.statuses:
            return None
        values: set[str] = set()
        if result.status:
            values.add(result.status.lower())
        if result.is_error:
            values.add("error")
        if result.exit_code is not None and result.exit_code != 0:
            values.add("nonzero_exit")
        for status in self.statuses:
            if status.lower() in values:
                return f"status={result.status or 'error'} exit={result.exit_code}"
        return None


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    category: str
    description: str
    tags: tuple[str, ...]
    kind: str
    match: MatchSpec | None = None
    trigger: MatchSpec | None = None
    followup: MatchSpec | None = None
    window_events: int = 40

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Rule":
        rule_id = str(data.get("id") or "").strip()
        if not rule_id:
            raise ValueError("rule id is required")
        severity = str(data.get("severity") or "").lower()
        if severity not in _SEVERITY_RANK:
            raise ValueError(f"{rule_id}: invalid severity {severity!r}")
        kind = str(data.get("kind") or "simple").lower()
        if kind not in ("simple", "chain"):
            raise ValueError(f"{rule_id}: invalid kind {kind!r}")
        label = f"rule {rule_id}"
        match = None
        trigger = None
        followup = None
        if kind == "simple":
            if not isinstance(data.get("match"), dict):
                raise ValueError(f"{rule_id}: simple rule requires match")
            match = MatchSpec.from_dict(data.get("match"), label + ".match")
        else:
            if not isinstance(data.get("trigger"), dict) or not isinstance(data.get("followup"), dict):
                raise ValueError(f"{rule_id}: chain rule requires trigger and followup")
            trigger = MatchSpec.from_dict(data.get("trigger"), label + ".trigger")
            followup = MatchSpec.from_dict(data.get("followup"), label + ".followup")
            if not trigger.text_regex:
                raise ValueError(f"{rule_id}: chain trigger requires text_regex")
            if not (followup.command_regex or followup.path_regex):
                raise ValueError(f"{rule_id}: chain followup requires command_regex or path_regex")
        window_events = data.get("window_events", 40)
        if not isinstance(window_events, int) or window_events <= 0:
            raise ValueError(f"{rule_id}: window_events must be a positive integer")
        return cls(
            id=rule_id,
            name=str(data.get("name") or rule_id),
            severity=severity,
            category=str(data.get("category") or "uncategorized"),
            description=str(data.get("description") or ""),
            tags=tuple(str(item) for item in data.get("tags", ())),
            kind=kind,
            match=match,
            trigger=trigger,
            followup=followup,
            window_events=window_events,
        )

    @property
    def severity_rank(self) -> int:
        return _SEVERITY_RANK.get(self.severity, 99)


def load_rules(path: str | Path) -> list[Rule]:
    source = Path(path)
    with source.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if isinstance(data, dict):
        items = data.get("rules", ())
    elif isinstance(data, list):
        items = data
    else:
        items = ()
    rules: list[Rule] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("each rule must be a mapping")
        rule = Rule.from_dict(item)
        if rule.id in seen:
            raise ValueError(f"duplicate rule id: {rule.id}")
        seen.add(rule.id)
        rules.append(rule)
    if not rules:
        raise ValueError(f"no rules found in {source}")
    return rules


@dataclass
class Alert:
    rule_id: str
    rule_name: str
    severity: str
    category: str
    session_id: str
    event_id: str | None
    timestamp: str | None
    tool: str | None
    command: str | None
    path: str | None
    evidence: str
    tags: tuple[str, ...]
    dedup_key: str
    count: int = 1
    is_new: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "category": self.category,
            "session_id": self.session_id,
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "tool": self.tool,
            "command": self.command,
            "path": self.path,
            "evidence": self.evidence,
            "tags": list(self.tags),
            "dedup_key": self.dedup_key,
            "count": self.count,
            "is_new": self.is_new,
        }


def make_dedup_key(*parts: Any) -> str:
    material = "\x1f".join(str(part or "") for part in parts)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def build_alert(
    rule: Rule,
    session_id: str,
    event: NormalizedEvent,
    *,
    tool: str | None,
    command: str | None,
    path: str | None,
    evidence: str,
    dedup_material: tuple[Any, ...],
) -> Alert:
    return Alert(
        rule_id=rule.id,
        rule_name=rule.name,
        severity=rule.severity,
        category=rule.category,
        session_id=session_id,
        event_id=event.event_id,
        timestamp=event.timestamp,
        tool=tool,
        command=redact_text(command, 500),
        path=redact_text(path, 500),
        evidence=redact_text(evidence, 800) or "",
        tags=rule.tags,
        dedup_key=make_dedup_key(*dedup_material),
    )
