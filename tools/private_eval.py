"""Run an offline, aggregate-only evaluation of private OpenClaw session logs."""

from __future__ import annotations

import argparse
import contextlib
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import sys
import time
from typing import Any


# Support direct execution from a source checkout without installing the package.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openclaw_guard.cold import Baseline, ColdDetector, extract_features
from openclaw_guard.hot import DEFAULT_RULES, HotEngine
from openclaw_guard.monitor import CountOnly, is_session, publish
from openclaw_guard.parser import parse_session
from openclaw_guard.rules import load_rules


INPUT_ERRORS = (OSError, ValueError, TypeError, OverflowError, RecursionError)
MIN_Z = 6.0
RECORD_COUNTS = (
    "native_session_files", "symlinks_skipped_after_discovery", "session_start_mtime_fallback_files",
    "parser_success_files", "parser_failed_files", "parser_lines_in_success_files", "parser_records",
    "tool_calls", "tool_result_events", "linked_tool_result_events", "orphan_tool_result_events",
    "tool_calls_with_identified_result", "tool_calls_without_identified_result",
    "tool_result_error_events", "nonzero_tool_exit_events", "assistant_error_events", "prompt_error_events",
    "hot_scanned_files", "hot_scan_failed_files", "hot_records", "hot_malformed_records", "hot_event_errors",
    "hot_alerts_including_info", "hot_alerts_excluding_info", "hot_hit_files_including_info",
    "hot_hit_files_excluding_info", "cold_heuristic_evaluated_files", "cold_heuristic_failed_files",
    "cold_heuristic_hit_files", "joint_evaluated_files", "joint_hit_files_including_info",
    "joint_hit_files_excluding_info", "baseline_features_extracted_files", "baseline_feature_failed_files",
    "exploratory_baseline_evaluated_files", "exploratory_baseline_failed_files", "exploratory_baseline_hit_files",
    "exploratory_joint_evaluated_files", "exploratory_joint_hit_files_including_info",
    "exploratory_joint_hit_files_excluding_info",
)


@dataclass(frozen=True)
class SessionFile:
    path: Path
    session_id: str
    start_seconds: float
    uses_mtime: bool


def header_time(value: Any) -> float | None:
    try:
        if isinstance(value, str):
            stamp = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            return (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).timestamp()
        if type(value) in (int, float):
            seconds = value / 1000
            return seconds if math.isfinite(seconds) else None
    except (OSError, ValueError, OverflowError):
        return None
    return None


def discover(root: Path) -> tuple[list[SessionFile], Counter]:
    if root.is_symlink() or not root.is_dir():
        raise ValueError("invalid session root")

    inventory = Counter(dict.fromkeys((
        "jsonl_entries", "linked_jsonl_entries_skipped", "linked_directories_skipped",
        "other_jsonl_entries_skipped", "native_header_read_failures", "directory_read_failures",
    ), 0))
    records = []

    def unreadable_directory(_: OSError) -> None:
        inventory["directory_read_failures"] += 1

    for folder, directories, names in os.walk(root, followlinks=False, onerror=unreadable_directory):
        directory = Path(folder)
        regular_dirs = [name for name in directories if not (directory / name).is_symlink()]
        inventory["linked_directories_skipped"] += len(directories) - len(regular_dirs)
        directories[:] = regular_dirs
        for name in names:
            if not name.endswith(".jsonl"):
                continue
            inventory["jsonl_entries"] += 1
            path = directory / name
            if path.is_symlink():
                inventory["linked_jsonl_entries_skipped"] += 1
                continue
            if not is_session(path):
                inventory["other_jsonl_entries_skipped"] += 1
                continue
            try:
                with path.open("rb") as handle:
                    header = json.loads(handle.readline(65536))
                if not isinstance(header, dict) or header.get("type") != "session":
                    raise ValueError("session header changed")
                session_id = header.get("id")
                if not isinstance(session_id, str) or not session_id:
                    raise ValueError("session header changed")
                start = header_time(header.get("timestamp"))
                records.append(SessionFile(
                    path, session_id, start if start is not None else path.stat().st_mtime, start is None,
                ))
            except INPUT_ERRORS:
                inventory["native_header_read_failures"] += 1
    records.sort(key=lambda record: (record.start_seconds, record.path))
    inventory["native_session_files"] = len(records)
    return records, inventory


def id_counts(records: list[SessionFile], previously_seen: set[str]) -> dict[str, int]:
    counts = Counter(record.session_id for record in records)
    first = len(counts.keys() - previously_seen)
    return {
        "distinct_session_ids": len(counts),
        "distinct_session_ids_with_multiple_files_in_group": sum(count > 1 for count in counts.values()),
        "files_first_seen_session_id_in_chronological_order": first,
        "files_repeating_session_id_in_chronological_order": len(records) - first,
    }


def count_parser_summary(summary: dict[str, Any], counts: Counter) -> None:
    parsed, errors = summary["counts"], summary["errors"]
    results = parsed["roles"].get("toolResult", 0)
    orphan = parsed["orphan_tool_results"]
    identified = sum(call["result_event_id"] is not None for call in summary["tool_calls"])
    counts.update(
        parser_lines_in_success_files=parsed["lines"], parser_records=parsed["events"],
        tool_calls=parsed["tool_calls"], tool_result_events=results, linked_tool_result_events=results - orphan,
        orphan_tool_result_events=orphan, tool_calls_with_identified_result=identified,
        tool_calls_without_identified_result=parsed["tool_calls"] - identified,
        tool_result_error_events=errors["tool_result_errors"], nonzero_tool_exit_events=errors["nonzero_exit"],
        assistant_error_events=errors["assistant_errors"], prompt_error_events=errors["prompt_errors"],
    )


def run_group(
    records: list[SessionFile],
    engine: HotEngine,
    heuristic: ColdDetector,
    *,
    fit_features: list[dict[str, float]] | None = None,
    exploratory: ColdDetector | None = None,
) -> Counter:
    wall_start, cpu_start = time.perf_counter(), time.process_time()
    counts = Counter(dict.fromkeys(RECORD_COUNTS, 0))
    counts["native_session_files"] = len(records)
    counts["session_start_mtime_fallback_files"] = sum(record.uses_mtime for record in records)
    for record in records:
        if record.path.is_symlink():
            counts["symlinks_skipped_after_discovery"] += 1
            continue

        try:
            summary = parse_session(record.path)
        except INPUT_ERRORS:
            counts["parser_failed_files"] += 1
            summary = None
        else:
            counts["parser_success_files"] += 1
            count_parser_summary(summary, counts)

        try:
            scan = engine.scan_file(record.path)
        except INPUT_ERRORS:
            counts["hot_scan_failed_files"] += 1
            scan = None
        else:
            severe = sum(alert.severity != "info" for alert in scan.alerts)
            counts.update(
                hot_scanned_files=1, hot_records=scan.events,
                hot_malformed_records=scan.malformed, hot_event_errors=scan.errors,
                hot_alerts_including_info=len(scan.alerts), hot_alerts_excluding_info=severe,
                hot_hit_files_including_info=bool(scan.alerts), hot_hit_files_excluding_info=bool(severe),
            )
        finally:
            engine.forget_file(record.path)

        if summary is None:
            continue
        try:
            verdict = heuristic.evaluate(summary)
        except INPUT_ERRORS:
            counts["cold_heuristic_failed_files"] += 1
        else:
            cold_hit = verdict is not None
            counts.update(cold_heuristic_evaluated_files=1, cold_heuristic_hit_files=cold_hit)
            if scan is not None:
                counts.update(
                    joint_evaluated_files=1,
                    joint_hit_files_including_info=bool(scan.alerts) or cold_hit,
                    joint_hit_files_excluding_info=bool(severe) or cold_hit,
                )

        if fit_features is not None:
            try:
                features = extract_features(summary)
                if not all(math.isfinite(value) for value in features.values()):
                    raise ValueError("nonfinite baseline feature")
            except INPUT_ERRORS:
                counts["baseline_feature_failed_files"] += 1
            else:
                fit_features.append(features)
                counts["baseline_features_extracted_files"] += 1

        if exploratory is not None:
            try:
                verdict = exploratory.evaluate(summary)
            except INPUT_ERRORS:
                counts["exploratory_baseline_failed_files"] += 1
            else:
                exploratory_hit = verdict is not None
                counts.update(
                    exploratory_baseline_evaluated_files=1,
                    exploratory_baseline_hit_files=exploratory_hit,
                )
                if scan is not None:
                    counts.update(
                        exploratory_joint_evaluated_files=1,
                        exploratory_joint_hit_files_including_info=bool(scan.alerts) or exploratory_hit,
                        exploratory_joint_hit_files_excluding_info=bool(severe) or exploratory_hit,
                    )
    counts["scan_wall_seconds"] = round(time.perf_counter() - wall_start, 6)
    counts["scan_cpu_seconds"] = round(time.process_time() - cpu_start, 6)
    return counts


def peak_rss_bytes() -> int | None:
    try:
        import resource
    except ImportError:
        return None
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak if sys.platform == "darwin" else peak * 1024


def evaluate(root: Path) -> dict[str, Any]:
    wall_start, cpu_start = time.perf_counter(), time.process_time()
    # The normal engine logs unhandled event errors to stderr. A private run only reports counts.
    with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        records, inventory = discover(root)
        boundary = len(records) * 7 // 10
        early, late = records[:boundary], records[boundary:]
        detector = ColdDetector()
        engine = HotEngine(load_rules(DEFAULT_RULES), CountOnly())

        fit_features: list[dict[str, float]] = []
        early_counts = run_group(early, engine, detector, fit_features=fit_features)
        baseline = None
        fit_status = "no_usable_fit_files"
        if fit_features:
            try:
                baseline = Baseline.fit(fit_features)
            except INPUT_ERRORS:
                fit_status = "fit_failed"
            else:
                fit_status = "fit"
        exploratory = ColdDetector(baseline=baseline, min_z=MIN_Z) if baseline is not None else None
        late_counts = run_group(late, engine, detector, exploratory=exploratory)

    totals = early_counts.copy()
    totals.update(late_counts)
    totals["scan_wall_seconds"] = round(totals["scan_wall_seconds"], 6)
    totals["scan_cpu_seconds"] = round(totals["scan_cpu_seconds"], 6)
    early_ids = {record.session_id for record in early}
    shared_ids = early_ids.intersection(record.session_id for record in late)
    return {
        "schema_version": 1,
        "scope": "offline_read_only_native_openclaw_session_headers",
        "inventory": inventory,
        "groups": {
            "all_native_files": {**totals, **id_counts(records, set())},
            "chronological_fit_files": {**early_counts, **id_counts(early, set())},
            "chronological_holdout_files": {**late_counts, **id_counts(late, early_ids)},
        },
        "exploratory_baseline": {
            "status": fit_status,
            "fit_cohort_label": "unreviewed_benign_status_unknown",
            "security_ground_truth_available": False,
            "fit_fraction_target": 0.7,
            "split_order": "session_header_timestamp_then_path_with_mtime_fallback",
            "min_z": MIN_Z,
            "fit_cohort_files": len(early),
            "fit_feature_files": len(fit_features),
            "fit_samples": baseline.sample_count if baseline is not None else 0,
            "holdout_cohort_files": len(late),
            "holdout_evaluated_files": late_counts["exploratory_baseline_evaluated_files"],
            "session_ids_shared_by_fit_and_holdout_cohorts": len(shared_ids),
            "holdout_files_sharing_id_with_fit_cohort": sum(record.session_id in shared_ids for record in late),
        },
        "runtime": {
            "wall_seconds": round(time.perf_counter() - wall_start, 6),
            "cpu_seconds": round(time.process_time() - cpu_start, 6),
            "peak_rss_bytes": peak_rss_bytes(),
        },
    }


class PrivateArgs(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, "Invalid arguments. Use --help for usage.\n")


def main(argv: list[str] | None = None) -> int:
    parser = PrivateArgs(prog="private_eval.py", description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        output = args.out.resolve()
        if output.suffix == ".jsonl" and output.is_relative_to(args.root.resolve()):
            raise ValueError("output overlaps session logs")
        report = evaluate(args.root)
        publish(args.out, report)
    except Exception:
        # Exceptions from I/O, decoding and engine internals may contain private data.
        print("Private evaluation failed.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
