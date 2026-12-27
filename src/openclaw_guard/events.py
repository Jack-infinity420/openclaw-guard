from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .parser import redact_text

_TEXT_LIMIT = 12000


@dataclass
class ToolCallView:
    call_id: str
    tool: str
    command: str | None
    path: str | None
    arguments: dict[str, Any]
    parent_event_id: str | None
    timestamp: str | None


@dataclass
class ToolResultView:
    call_id: str | None
    tool: str | None
    status: str | None
    exit_code: int | None
    duration_ms: int | None
    is_error: bool
    error: str | None
    event_id: str | None
    timestamp: str | None


@dataclass
class NormalizedEvent:
    event_id: str | None
    parent_id: str | None
    timestamp: str | None
    event_type: str
    role: str | None
    text: str
    session_id: str | None = None
    tool_calls: list[ToolCallView] = field(default_factory=list)
    tool_result: ToolResultView | None = None
    custom_type: str | None = None
    data: dict[str, Any] = field(default_factory=dict)
    seq: int = 0


def _content_text(message: dict[str, Any]) -> str:
    content = message.get("content")
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for item in content:
        if not isinstance(item, dict):
            continue
        item_type = item.get("type")
        if item_type in ("text", "thinking"):
            value = item.get(item_type)
            if isinstance(value, str) and value:
                parts.append(value)
    text = "\n".join(parts)
    if len(text) > _TEXT_LIMIT:
        text = text[:_TEXT_LIMIT]
    return text


def _tool_calls(message: dict[str, Any], event_id: str | None, timestamp: str | None) -> list[ToolCallView]:
    content = message.get("content")
    if not isinstance(content, list):
        return []
    calls: list[ToolCallView] = []
    for index, item in enumerate(content):
        if not isinstance(item, dict) or item.get("type") != "toolCall":
            continue
        arguments = item.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        call_id = item.get("id")
        if not isinstance(call_id, str):
            call_id = f"{event_id or 'event'}:{index}"
        command = arguments.get("command")
        path = arguments.get("path")
        calls.append(
            ToolCallView(
                call_id=call_id,
                tool=str(item.get("name") or "unknown"),
                command=str(command) if command is not None else None,
                path=str(path) if path is not None else None,
                arguments=arguments,
                parent_event_id=event_id,
                timestamp=timestamp,
            )
        )
    return calls


def _tool_result(message: dict[str, Any], event_id: str | None, timestamp: str | None) -> ToolResultView:
    details = message.get("details")
    if not isinstance(details, dict):
        details = {}
    status = details.get("status")
    is_error = bool(message.get("isError")) or status == "error"
    return ToolResultView(
        call_id=message.get("toolCallId"),
        tool=message.get("toolName") or details.get("tool"),
        status=str(status) if status is not None else None,
        exit_code=details.get("exitCode") if isinstance(details.get("exitCode"), int) else None,
        duration_ms=details.get("durationMs") if isinstance(details.get("durationMs"), int) else None,
        is_error=is_error,
        error=redact_text(message.get("errorMessage") or details.get("error")),
        event_id=event_id,
        timestamp=timestamp,
    )


def normalize_event(event: dict[str, Any], fallback_session_id: str | None = None) -> NormalizedEvent:
    event_type = str(event.get("type") or "unknown")
    event_id = event.get("id") if isinstance(event.get("id"), str) else None
    parent_id = event.get("parentId") if isinstance(event.get("parentId"), str) else None
    timestamp = event.get("timestamp") if isinstance(event.get("timestamp"), str) else None
    session_id = event_id if event_type == "session" else fallback_session_id
    role: str | None = None
    text = ""
    calls: list[ToolCallView] = []
    result: ToolResultView | None = None
    custom_type: str | None = None
    data: dict[str, Any] = {}

    if event_type == "message":
        message = event.get("message")
        if not isinstance(message, dict):
            message = {}
        role = str(message.get("role") or "unknown")
        text = _content_text(message)
        calls = _tool_calls(message, event_id, timestamp)
        if role == "toolResult":
            result = _tool_result(message, event_id, timestamp)
    elif event_type == "custom":
        custom_type = event.get("customType") if isinstance(event.get("customType"), str) else None
        raw_data = event.get("data")
        if isinstance(raw_data, dict):
            data = raw_data

    return NormalizedEvent(
        event_id=event_id,
        parent_id=parent_id,
        timestamp=timestamp,
        event_type=event_type,
        role=role,
        text=text,
        session_id=session_id,
        tool_calls=calls,
        tool_result=result,
        custom_type=custom_type,
        data=data,
    )
