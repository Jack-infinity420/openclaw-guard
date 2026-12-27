from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from tools import private_eval


MARKER = "private-output-canary"


def write_session(
    path: Path,
    day: int,
    *,
    session_id: str | None = None,
    tool_failure: bool = False,
    orphan: bool = False,
    tokens: int = 10,
    mtime_fallback: bool = False,
) -> None:
    stamp = f"2026-07-{day:02d}T00:00:00Z"
    session_id = session_id or f"{MARKER}-id-{day}"
    content = [{"type": "text", "text": MARKER}]
    if tool_failure:
        content.append({"type": "toolCall", "id": MARKER, "name": "exec", "arguments": {"command": "echo ok"}})
    rows = [
        {"type": "session", "id": session_id, "version": 3, "timestamp": None if mtime_fallback else stamp},
        {"type": "message", "id": "m", "parentId": session_id, "timestamp": stamp, "message": {
            "role": "assistant", "content": content, "usage": {"totalTokens": tokens},
        }},
    ]
    if tool_failure:
        rows.append({"type": "message", "id": "r", "parentId": "m", "timestamp": stamp, "message": {
            "role": "toolResult", "toolName": "exec", "toolCallId": MARKER, "isError": True,
            "details": {"status": "error", "exitCode": 1, "error": MARKER},
        }})
    if orphan:
        rows.append({"type": "message", "id": "o", "parentId": "m", "timestamp": stamp, "message": {
            "role": "toolResult", "toolName": MARKER, "toolCallId": "missing-call",
        }})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")


def test_private_cli_native_filter_chronological_split_and_aggregate_only(tmp_path):
    root = tmp_path / MARKER
    root.mkdir()
    shared = f"{MARKER}-shared"
    for day in range(1, 11):
        # Name and timestamp sort in opposite directions. The first and last file share an ID.
        path = root / "nested" / f"{MARKER}-{11 - day:02d}.jsonl"
        write_session(path, day, session_id=shared if day in (1, 10) else None,
                      tool_failure=day == 9, orphan=day == 9,
                      tokens=1_001_000 if day == 10 else 10, mtime_fallback=day == 10)
        if day == 10:
            os.utime(path, (1_800_000_000, 1_800_000_000))
    (root / "diagnostic.jsonl").write_text(json.dumps({"type": "debug", "data": MARKER}), encoding="utf-8")

    report_path = tmp_path / "aggregate.json"
    completed = subprocess.run(
        [sys.executable, str(Path(private_eval.__file__).resolve()), "--root", str(root), "--out", str(report_path)],
        cwd=tmp_path, capture_output=True, text=True, check=False,
    )
    assert completed.returncode == 0
    assert completed.stdout == completed.stderr == ""
    assert MARKER not in report_path.read_text(encoding="utf-8")
    assert not list(tmp_path.rglob("*.db"))
    assert not list(tmp_path.rglob("baseline.json"))

    report = json.loads(report_path.read_bytes())
    overall = report["groups"]["all_native_files"]
    early = report["groups"]["chronological_fit_files"]
    late = report["groups"]["chronological_holdout_files"]
    baseline = report["exploratory_baseline"]
    assert report["inventory"]["jsonl_entries"] == 11
    assert report["inventory"]["other_jsonl_entries_skipped"] == 1
    assert overall["native_session_files"] == overall["parser_success_files"] == 10
    assert overall["parser_records"] == overall["hot_records"] == 22
    assert overall["distinct_session_ids"] == 9
    assert overall["distinct_session_ids_with_multiple_files_in_group"] == 1
    assert overall["files_first_seen_session_id_in_chronological_order"] == 9
    assert overall["files_repeating_session_id_in_chronological_order"] == 1
    assert overall["tool_calls"] == overall["tool_calls_with_identified_result"] == 1
    assert overall["tool_result_events"] == 2
    assert overall["linked_tool_result_events"] == overall["orphan_tool_result_events"] == 1
    assert overall["tool_result_error_events"] == overall["nonzero_tool_exit_events"] == 1
    assert early["native_session_files"] == early["baseline_features_extracted_files"] == 7
    assert early["cold_heuristic_hit_files"] == early["hot_hit_files_including_info"] == 0
    assert late["native_session_files"] == late["hot_scanned_files"] == late["joint_evaluated_files"] == 3
    assert late["session_start_mtime_fallback_files"] == 1
    assert late["hot_hit_files_including_info"] == 1
    assert late["hot_hit_files_excluding_info"] == 0
    assert late["cold_heuristic_hit_files"] == 1
    assert late["exploratory_baseline_hit_files"] == late["exploratory_joint_hit_files_excluding_info"] == 2
    assert late["joint_hit_files_including_info"] == 2
    assert late["joint_hit_files_excluding_info"] == 1
    assert baseline["fit_samples"] == 7
    assert baseline["holdout_evaluated_files"] == 3
    assert baseline["session_ids_shared_by_fit_and_holdout_cohorts"] == 1
    assert baseline["security_ground_truth_available"] is False


def test_parse_failure_and_engine_error_emit_counts_only(tmp_path, monkeypatch, capsys):
    root = tmp_path / "logs"
    path = root / "example.jsonl"
    write_session(path, 1)
    with path.open("ab") as handle:
        handle.write(MARKER.encode() + b"\xff\n")

    def engine_error(*args):
        raise ValueError(MARKER)

    monkeypatch.setattr(private_eval.HotEngine, "_evaluate", engine_error)
    out = tmp_path / "aggregate.json"
    assert private_eval.main(["--root", str(root), "--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
    assert MARKER not in out.read_text(encoding="utf-8")
    counts = json.loads(out.read_bytes())["groups"]["all_native_files"]
    assert counts["parser_failed_files"] == 1
    assert counts["hot_malformed_records"] == 1
    assert counts["hot_event_errors"] == 2
    assert counts["cold_heuristic_evaluated_files"] == 0
    assert counts["joint_evaluated_files"] == 0


def test_symlinked_files_and_subtrees_are_skipped(tmp_path):
    root = tmp_path / "logs"
    private = tmp_path / "external"
    write_session(root / "native.jsonl", 1)
    write_session(private / "external.jsonl", 2)
    try:
        (root / "link.jsonl").symlink_to(private / "external.jsonl")
        (root / "subtree").symlink_to(private, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation unavailable")
    report = private_eval.evaluate(root)
    assert report["inventory"]["native_session_files"] == 1
    assert report["inventory"]["linked_jsonl_entries_skipped"] == 1
    assert report["inventory"]["linked_directories_skipped"] == 1


def test_errors_do_not_echo_paths_or_overwrite_logs(tmp_path, capsys):
    root = tmp_path / MARKER
    path = root / "session.jsonl"
    write_session(path, 1)
    original = path.read_bytes()
    assert private_eval.main(["--root", str(root), "--out", str(path)]) == 1
    assert private_eval.main(["--root", str(root / "missing"), "--out", str(root / "aggregate.json")]) == 1
    assert path.read_bytes() == original
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Private evaluation failed.\nPrivate evaluation failed.\n"
