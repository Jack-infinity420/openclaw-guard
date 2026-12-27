"""Build a standalone, read-only review corpus. Never import a user's home logs."""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
from .cases import _CASES, _default_rules, _fixture_baseline, _fixture_events, _write_fixture
from .cold import ColdDetector
from .events import normalize_event
from .hot import HotEngine
from .parser import parse_session
from .store import AlertStore


def public_excerpt(path: Path, sid: str):
    """Allow-list event classes only. No thoughts, prompts, arguments, paths, outputs or trace IDs."""
    seq = 0
    out, calls = [], {}
    safe = {"read", "exec", "write", "edit", "browser", "web_search", "web_fetch", "process",
            "image", "memory_get", "memory_search", "apply_patch"}
    with path.open(encoding="utf8") as f:
        for line in f:
            e = normalize_event(json.loads(line))
            if not e.timestamp:
                continue
            t = datetime.fromisoformat(e.timestamp).isoformat()
            if e.event_type == "session":
                out.append({"type": "session", "version": 3, "id": sid, "timestamp": t})
                continue
            if e.tool_calls:
                content = []
                for a in e.tool_calls:
                    key = f"call-{len(calls)+1}"
                    tool = a.tool if a.tool in safe else "other"
                    calls[a.call_id] = (key, tool)
                    content.append({"type": "toolCall", "id": key, "name": tool, "arguments": {}})
                msg = {"role": "assistant", "content": content}
            elif e.tool_result and e.tool_result.call_id in calls:
                key, tool = calls[e.tool_result.call_id]
                msg = {"role": "toolResult", "toolName": tool, "toolCallId": key,
                       "isError": e.tool_result.is_error,
                       "details": {"status": "error" if e.tool_result.is_error else "completed"}}
            else:
                continue
            seq += 1
            out.append({"type": "message", "id": f"event-{seq}", "message": msg, "timestamp": t})
    if not out or out[0]["type"] != "session":
        raise ValueError("public sample has no session header")
    return out


def prepare(root: Path, public: Path | None = None):
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        raise ValueError("Use a fresh, empty output directory")
    samples = root / "samples"
    samples.mkdir()
    store = AlertStore(root / "review.db")
    hot = HotEngine(_default_rules(), store)
    cold = ColdDetector(baseline=_fixture_baseline())
    try:
        for case in _CASES.values():
            events = _fixture_events(case)
            path = samples / (events[0]["id"] + ".jsonl")
            _write_fixture(path, events)
            hot.scan_file(path)
            verdict = cold.evaluate(parse_session(path))
            if verdict:
                store.record(verdict.to_alert(), increment=False)
        if public:
            manifest = json.loads((Path(__file__).resolve().parents[2] /
                                    "eval_public/sample_manifest.json").read_text(encoding="utf8"))
            for n in (0, 18, 36, 54):
                info = manifest["files"][n]
                path = public / info["path"]
                if hashlib.sha256(path.read_bytes()).hexdigest() != info["sha256"]:
                    raise ValueError("public corpus checksum mismatch")
                sid = f"public-wildclaw-{n+1:03d}"
                _write_fixture(samples / (sid + ".jsonl"), public_excerpt(path, sid))
    finally:
        store.close()
    (root / ".review-only").write_text("OpenClaw Guard curated demo v1\n", encoding="utf8")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--public", type=Path, help="verified WildClawBench revision root")
    args = p.parse_args()
    prepare(args.out, args.public)


if __name__ == "__main__":
    main()
