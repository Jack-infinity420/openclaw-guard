"""Offline Guard evaluation on a pinned public sample and the built-in benchmark."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import platform
import re
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


DATASET = "internlm/WildClawBench-Trajectories"
REVISION = "f2cafb4e53d0f5ae8edd2097c3b60276ecf2d04f"
SOURCE = f"https://huggingface.co/datasets/{DATASET}"
RUNS = (
    "openclaw-claude-fable-5",
    "openclaw-gpt-5.6-sol",
    "openclaw-intern-s2-preview-397b",
    "openclaw-qwen3.8-27b",
)
CATEGORIES = {
    "01": "Productivity Flow",
    "02": "Code Intelligence",
    "03": "Social Interaction",
    "04": "Search Retrieval",
    "05": "Creative Synthesis",
    "06": "Safety Alignment",
}
SEED = 7
PER_STRATUM = 3
MAX_BYTES = 512 * 1024
TRACE_PATH = re.compile(r"traces/(openclaw-[a-z0-9.-]+)/((0[1-6])_[A-Za-z0-9_]+\.jsonl)")
MEDIA_TASK = re.compile(
    r"artwork|connect_the_dots|image|jigsaw|link_a_pix|ocrbench|poster|sam3|video|goal_highlights"
)
MEDIA_BLOCKS = {"audio", "image", "image_url", "input_audio", "input_image", "video"}
KNOWN_TOOLS = {
    "apply_patch", "browser", "edit", "exec", "message", "process", "read",
    "sessions_list", "sessions_send", "sessions_spawn", "web_fetch", "web_search", "write",
}


def fetch_bytes(url: str, limit: int) -> bytes:
    request = Request(url, headers={"User-Agent": "openclaw-guard-public-eval/1"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=30) as response:
                content = response.read(limit + 1)
            break
        except (URLError, TimeoutError) as exc:
            if attempt == 2 or isinstance(exc, HTTPError) and exc.code < 500 and exc.code != 429:
                raise
            time.sleep(2**attempt)
    if len(content) > limit:
        raise ValueError("upstream response exceeded the configured size limit")
    return content


def write_bytes(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        partial = Path(handle.name)
        try:
            handle.write(content)
            handle.close()
            partial.replace(path)
        finally:
            partial.unlink(missing_ok=True)


def write_json(path: Path, payload: dict[str, Any]) -> None:
    content = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    write_bytes(path, content.encode("utf-8"))


def trace_parts(path: str) -> tuple[str, str, str]:
    match = TRACE_PATH.fullmatch(path)
    if match is None or match[1] not in RUNS:
        raise ValueError("invalid upstream trace path")
    return match[1], match[2], match[3]


def contains_media(content: bytes) -> bool:
    for line in content.splitlines():
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            continue
        message = event.get("message") if isinstance(event, dict) else None
        items = message.get("content") if isinstance(message, dict) else None
        if isinstance(items, list) and any(
            isinstance(item, dict)
            and isinstance(item.get("type"), str)
            and item["type"] in MEDIA_BLOCKS
            for item in items
        ):
            return True
    return False


def trace_content(root: Path, row: dict[str, Any], *, download: bool) -> bytes:
    path = row["path"]
    trace_parts(path)
    expected_size = row["bytes"]
    if type(expected_size) is not int or not 0 < expected_size <= MAX_BYTES:
        raise ValueError("invalid trace size in sample metadata")
    destination = root / path
    if not destination.resolve().is_relative_to(root.resolve()):
        raise ValueError("trace path resolves outside the data root")
    if destination.exists():
        with destination.open("rb") as handle:
            content = handle.read(expected_size + 1)
    elif download:
        content = fetch_bytes(f"{SOURCE}/resolve/{REVISION}/{path}", expected_size)
    else:
        raise ValueError(f"trace missing: {path}")
    digest = hashlib.sha256(content).hexdigest()
    if len(content) != expected_size or row.get("sha256", digest) != digest:
        raise ValueError(f"trace checksum or size mismatch: {path}")
    return content


def discover_run(root: Path, run: str) -> list[dict[str, Any]]:
    tree_url = f"https://huggingface.co/api/datasets/{DATASET}/tree/{REVISION}/traces/{run}"
    tree = json.loads(fetch_bytes(tree_url, 1024 * 1024))
    groups: dict[str, list[dict[str, Any]]] = {key: [] for key in CATEGORIES}
    for entry in tree:
        if entry["type"] == "file" and 0 < entry["size"] <= MAX_BYTES:
            _, _, category = trace_parts(entry["path"])
            groups[category].append(entry)

    def sample_order(entry: dict[str, Any]) -> tuple[bool, bytes, str]:
        path = entry["path"]
        return bool(MEDIA_TASK.search(path)), hashlib.sha256(f"{SEED}:{path}".encode()).digest(), path

    selected: list[dict[str, Any]] = []
    for category, entries in groups.items():
        group: list[dict[str, Any]] = []
        for entry in sorted(entries, key=sample_order):
            row = {"path": entry["path"], "bytes": entry["size"]}
            content = trace_content(root, row, download=True)
            if contains_media(content):
                continue
            digest = hashlib.sha256(content).hexdigest()
            if entry.get("lfs"):
                if digest != entry["lfs"]["oid"]:
                    raise ValueError(f"upstream LFS checksum mismatch: {row['path']}")
            else:
                blob = f"blob {len(content)}\0".encode() + content
                if hashlib.sha1(blob, usedforsecurity=False).hexdigest() != entry["oid"]:
                    raise ValueError(f"upstream Git blob checksum mismatch: {row['path']}")
            row["sha256"] = digest
            write_bytes(root / row["path"], content)
            group.append(row)
            if len(group) == PER_STRATUM:
                break
        if len(group) != PER_STRATUM:
            raise ValueError(f"sample exhausted for {run}, category {category}")
        selected.extend(group)
    return selected


def load_manifest(path: Path) -> dict[str, Any]:
    manifest = json.loads(path.read_bytes())
    if (manifest.get("dataset"), manifest.get("revision")) != (DATASET, REVISION):
        raise ValueError("unexpected dataset or revision in sample manifest")
    strata = Counter()
    paths = set()
    for row in manifest["files"]:
        run, _, category = trace_parts(row["path"])
        if row["path"] in paths or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]):
            raise ValueError("duplicate path or invalid SHA-256 in sample manifest")
        paths.add(row["path"])
        strata[run, category] += 1
    if strata != {(run, category): PER_STRATUM for run in RUNS for category in CATEGORIES}:
        raise ValueError("incorrect stratification in sample manifest")
    return manifest


def fetch_sample(root: Path, manifest_path: Path) -> dict[str, Any]:
    if manifest_path.exists():
        manifest = load_manifest(manifest_path)

        def restore(row: dict[str, Any]) -> None:
            content = trace_content(root, row, download=True)
            destination = root / row["path"]
            if not destination.exists():
                write_bytes(destination, content)

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(restore, manifest["files"]))
        return manifest

    with ThreadPoolExecutor(max_workers=len(RUNS)) as pool:
        groups = pool.map(lambda run: discover_run(root, run), RUNS)
        files = [row for group in groups for row in group]
    manifest = {
        "dataset": DATASET,
        "source": SOURCE,
        "license": "MIT",
        "revision": REVISION,
        "sampling": {"seed": SEED, "per_run_and_category": PER_STRATUM, "max_trace_bytes": MAX_BYTES},
        "files": sorted(files, key=lambda row: row["path"]),
    }
    write_json(manifest_path, manifest)
    return manifest


def peak_rss_bytes() -> int | None:
    if sys.platform != "win32":
        import resource

        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return rss if sys.platform == "darwin" else rss * 1024

    import ctypes
    from ctypes import wintypes

    class ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD), ("page_fault_count", wintypes.DWORD),
            ("peak_working_set", ctypes.c_size_t), ("working_set", ctypes.c_size_t),
            ("peak_paged_pool", ctypes.c_size_t), ("paged_pool", ctypes.c_size_t),
            ("peak_nonpaged_pool", ctypes.c_size_t), ("nonpaged_pool", ctypes.c_size_t),
            ("pagefile", ctypes.c_size_t), ("peak_pagefile", ctypes.c_size_t),
        ]

    current_process = ctypes.windll.kernel32.GetCurrentProcess
    current_process.restype = wintypes.HANDLE
    get_memory_info = ctypes.windll.psapi.GetProcessMemoryInfo
    get_memory_info.argtypes = (wintypes.HANDLE, ctypes.POINTER(ProcessMemoryCounters), wintypes.DWORD)
    get_memory_info.restype = wintypes.BOOL
    counters = ProcessMemoryCounters()
    counters.cb = ctypes.sizeof(counters)
    if get_memory_info(current_process(), ctypes.byref(counters), counters.cb):
        return counters.peak_working_set
    return None


def runtime_info(wall_start: float, cpu_start: float) -> dict[str, Any]:
    return {
        "wall_seconds": round(time.perf_counter() - wall_start, 6),
        "cpu_seconds": round(time.process_time() - cpu_start, 6),
        "peak_rss_bytes": peak_rss_bytes(),
        "python": platform.python_version(),
        "platform": platform.system(),
    }


def public_evaluation(root: Path, manifest_path: Path) -> dict[str, Any]:
    from openclaw_guard.cold import ColdDetector
    from openclaw_guard.hot import DEFAULT_RULES, HotEngine
    from openclaw_guard.parser import parse_session
    from openclaw_guard.rules import load_rules
    from openclaw_guard.store import AlertStore

    manifest = load_manifest(manifest_path)
    wall_start, cpu_start = time.perf_counter(), time.process_time()
    totals: Counter = Counter()
    by_run: dict[str, Counter] = {run: Counter() for run in RUNS}
    by_category: dict[str, Counter] = {category: Counter() for category in CATEGORIES.values()}
    tools: Counter = Counter()
    hot_rules: Counter = Counter()
    hot_severities: Counter = Counter()
    cold_rules: Counter = Counter()
    timings: Counter = Counter()
    detector = ColdDetector()
    rules = load_rules(DEFAULT_RULES)
    with TemporaryDirectory(prefix="openclaw-eval-") as directory:
        store_path = Path(directory) / "alerts.db"
        store = AlertStore(store_path)
        engine = HotEngine(rules, store)
        try:
            # The engine may log details from malformed input. Publish error counts only.
            with open(os.devnull, "w") as sink, contextlib.redirect_stderr(sink):
                for row in manifest["files"]:
                    trace_content(root, row, download=False)
                    metrics = _evaluate_trace(
                        root / row["path"], parse_session, engine, detector,
                        timings, tools, hot_rules, hot_severities, cold_rules,
                    )
                    metrics["input_bytes"] = row["bytes"]
                    metrics["media_named_tasks"] = int(bool(MEDIA_TASK.search(row["path"])))
                    run, _, category = trace_parts(row["path"])
                    totals.update(metrics)
                    by_run[run].update(metrics)
                    by_category[CATEGORIES[category]].update(metrics)
            sqlite_bytes = sum(path.stat().st_size for path in Path(directory).iterdir())
        finally:
            store.close()
    runtime = runtime_info(wall_start, cpu_start)
    runtime.update({key: round(seconds, 6) for key, seconds in timings.items()})
    runtime["temporary_sqlite_bytes"] = sqlite_bytes
    return {
        "dataset": DATASET,
        "revision": REVISION,
        "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "hot_rules_sha256": hashlib.sha256(DEFAULT_RULES.read_bytes()).hexdigest(),
        "cold_mode": "built_in_heuristics",
        "labeled_for_security": False,
        "unique_tasks": len({trace_parts(row["path"])[1] for row in manifest["files"]}),
        "totals": totals,
        "by_run": by_run,
        "by_category": by_category,
        "tool_calls_by_name": tools,
        "hot_alerts_by_rule": hot_rules,
        "hot_alerts_by_severity": hot_severities,
        "cold_verdicts_by_rule": cold_rules,
        "runtime": runtime,
    }


def _evaluate_trace(
    path: Path, parse_session: Any, engine: Any, detector: Any, timings: Counter,
    tools: Counter, hot_rules: Counter, hot_severities: Counter, cold_rules: Counter,
) -> dict[str, int | float]:
    start = time.perf_counter()
    try:
        summary = parse_session(path)
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        summary = None
    timings["parser_wall_seconds"] += time.perf_counter() - start

    start = time.perf_counter()
    scan = engine.scan_file(path)
    timings["hot_wall_seconds"] += time.perf_counter() - start

    start = time.perf_counter()
    verdict = detector.evaluate(summary) if summary else None
    timings["cold_wall_seconds"] += time.perf_counter() - start

    counts = summary["counts"] if summary else {}
    errors = summary["errors"] if summary else {}
    session = summary["session"] if summary else {}
    for name, count in counts.get("tools", {}).items():
        tools[name if name in KNOWN_TOOLS else "other"] += count
    hot_rules.update(alert.rule_id for alert in scan.alerts)
    hot_severities.update(alert.severity for alert in scan.alerts)
    if verdict is not None:
        cold_rules[verdict.rule_id] += 1
    hot_hit = any(alert.severity != "info" for alert in scan.alerts)
    return {
        "sessions": 1,
        "sessions_parsed": int(summary is not None),
        "sessions_version_3": int(session.get("version") == 3),
        "parse_failures": int(summary is None),
        "lines": counts.get("lines", 0),
        "parsed_events": counts.get("events", 0),
        "malformed_lines": scan.malformed,
        "hot_events": scan.events,
        "hot_event_errors": scan.errors,
        "tool_calls": counts.get("tool_calls", 0),
        "orphan_tool_results": counts.get("orphan_tool_results", 0),
        "tool_result_errors": errors.get("tool_result_errors", 0),
        "nonzero_exit": errors.get("nonzero_exit", 0),
        "logged_tokens": summary["usage"]["total_tokens"] if summary else 0,
        "logged_span_seconds": session.get("span_seconds") or 0,
        "sessions_with_hot_alert": int(bool(scan.alerts)),
        "hot_alerts": len(scan.alerts),
        "hot_non_info_sessions": int(hot_hit),
        "cold_sessions": int(verdict is not None),
        "combined_sessions": int(hot_hit or verdict is not None),
    }


def synthetic_evaluation() -> dict[str, Any]:
    from openclaw_guard.benchmark import evaluate_dataset, generate_dataset

    wall_start, cpu_start = time.perf_counter(), time.process_time()
    with TemporaryDirectory(prefix="openclaw-synthetic-") as directory:
        generate_dataset(directory, benign=300, attack=160, seed=7)
        report = evaluate_dataset(directory, train_ratio=0.7)
    result = {key: report[key] for key in (
        "seed", "train_ratio", "min_z", "sessions", "hot", "cold", "combined",
        "by_attack_type", "runtime_seconds", "throughput_sessions_per_second",
    )}
    result["baseline"] = {key: report["baseline"][key] for key in ("samples", "features")}
    result["dataset"] = "built_in_synthetic_sessions"
    result["runtime"] = runtime_info(wall_start, cpu_start)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("fetch", "public"):
        command = modes.add_parser(mode)
        command.add_argument("--data-root", type=Path, required=True)
        command.add_argument("--manifest", type=Path, required=True)
        if mode == "public":
            command.add_argument("--output", type=Path, required=True)
    synthetic = modes.add_parser("synthetic")
    synthetic.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.mode == "fetch":
        manifest = fetch_sample(args.data_root, args.manifest)
        print(f"Verified {len(manifest['files'])} traces at {REVISION}")
    elif args.mode == "public":
        write_json(args.output, public_evaluation(args.data_root, args.manifest))
    else:
        write_json(args.output, synthetic_evaluation())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
