import hashlib
import json

import pytest

from tools import public_eval


RUN = "openclaw-qwen3.8-27b"
TRACE = f"traces/{RUN}/01_Productivity_Flow_task_1_calendar.jsonl"


@pytest.fixture
def one_stratum(monkeypatch):
    monkeypatch.setattr(public_eval, "RUNS", (RUN,))
    monkeypatch.setattr(public_eval, "CATEGORIES", {"01": "Productivity Flow"})
    monkeypatch.setattr(public_eval, "PER_STRATUM", 1)


def encode_rows(*rows):
    return ("\n".join(json.dumps(row) for row in rows) + "\n").encode("utf-8")


def test_public_evaluation_uses_real_engines_and_keeps_only_aggregates(tmp_path, one_stratum):
    timestamp = "2026-07-01T12:00:00Z"
    command = "echo private-example-marker"
    content = encode_rows(
        {"type": "session", "id": "s", "version": 3, "timestamp": timestamp},
        {"type": "message", "id": "m1", "parentId": "s", "timestamp": timestamp, "message": {
            "role": "assistant", "usage": {"totalTokens": 1_001_000}, "content": [
                {"type": "toolCall", "id": "c", "name": "exec", "arguments": {"command": command}},
            ],
        }},
        {"type": "message", "id": "m2", "parentId": "m1", "timestamp": timestamp, "message": {
            "role": "toolResult", "toolCallId": "c", "toolName": "exec", "isError": True,
            "details": {"exitCode": 1, "status": "error"},
        }},
    )
    public_eval.write_bytes(tmp_path / TRACE, content)
    manifest = tmp_path / "manifest.json"
    public_eval.write_json(manifest, {
        "dataset": public_eval.DATASET, "revision": public_eval.REVISION,
        "files": [{"path": TRACE, "bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}],
    })

    report = public_eval.public_evaluation(tmp_path, manifest)

    assert report["labeled_for_security"] is False
    assert report["totals"]["parsed_events"] == 3
    assert report["totals"]["tool_calls"] == 1
    assert report["totals"]["tool_result_errors"] == 1
    assert report["totals"]["combined_sessions"] == 1
    assert report["cold_verdicts_by_rule"] == {"CC-TOKEN-001": 1}
    assert report["tool_calls_by_name"] == {"exec": 1}
    assert "private-example-marker" not in json.dumps(report)


def test_discovery_prefers_text_tasks_and_checks_upstream_blob(tmp_path, one_stratum, monkeypatch):
    media_task = f"traces/{RUN}/01_Productivity_Flow_task_8_image_category.jsonl"
    content = encode_rows({"type": "session", "id": "s"})
    git_oid = hashlib.sha1(f"blob {len(content)}\0".encode() + content, usedforsecurity=False).hexdigest()
    entries = [{"type": "file", "path": path, "size": len(content), "oid": git_oid} for path in (media_task, TRACE)]
    fetched = []

    def fake_fetch(url, limit):
        fetched.append(url)
        return json.dumps(entries).encode() if "/api/" in url else content

    monkeypatch.setattr(public_eval, "fetch_bytes", fake_fetch)
    manifest = public_eval.fetch_sample(tmp_path / "traces-root", tmp_path / "manifest.json")

    assert [row["path"] for row in manifest["files"]] == [TRACE]
    assert fetched[-1].endswith(TRACE)
    assert (tmp_path / "traces-root" / TRACE).read_bytes() == content
    assert public_eval.fetch_sample(tmp_path / "traces-root", tmp_path / "manifest.json") == manifest
    assert len(fetched) == 2


def test_media_blocks_and_trace_verification(tmp_path):
    assert public_eval.contains_media(encode_rows({"message": {"content": [{"type": "image"}]}}))
    assert not public_eval.contains_media(encode_rows({"message": {"content": [{"type": "text"}]}}))
    assert not public_eval.contains_media(encode_rows({"message": {"content": [{"type": []}]}}))
    valid = encode_rows({"type": "session"})
    public_eval.write_bytes(tmp_path / TRACE, valid + b" ")
    row = {"path": TRACE, "bytes": len(valid), "sha256": hashlib.sha256(valid).hexdigest()}

    with pytest.raises(ValueError, match="checksum or size mismatch"):
        public_eval.trace_content(tmp_path, row, download=False)
    with pytest.raises(ValueError, match="invalid upstream trace path"):
        public_eval.trace_content(tmp_path, {**row, "path": "../other.jsonl"}, download=False)
