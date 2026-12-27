"""Independently verify a full real_eval review layout and its measurements."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sqlite3
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from openclaw_guard.store import AlertStore
from tools.real_eval import (
    METHODS,
    REVIEW_MARKER,
    empty_metrics,
    finish_metrics,
    sha256_file,
    update_metrics,
)


def jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _runs(root: Path) -> Path:
    if (root / "runs").is_dir():
        return root / "runs"
    candidates = [path for path in root.glob("*/runs") if path.is_dir()]
    if len(candidates) == 1:
        return candidates[0]
    raise FileNotFoundError(f"AgentDojo runs not found under {root}")


def verify(review: Path, wildclaw_root: Path | None = None, agentdojo_root: Path | None = None, *, require_full: bool = True, rehash: bool = True) -> dict[str, Any]:
    review = review.expanduser().resolve()
    report = json.loads((review / "evaluation.json").read_text(encoding="utf8"))
    details = jsonl(review / "details.jsonl")
    manifest = jsonl(review / "manifest.jsonl")
    checks: dict[str, bool] = {}
    observations: dict[str, Any] = {}
    checks["report_complete"] = report.get("complete") is True and not report.get("errors")
    checks["review_marker"] = (review / ".review-only").read_text(encoding="utf8") == REVIEW_MARKER
    if require_full:
        checks["full_corpus_flag"] = report.get("full_corpus_required") is True
    expected = {"wildclaw": 720, "agentdojo": 36679} if require_full else {
        row["id"]: row["records_discovered"] for row in report["datasets"]
    }
    detail_ok = [row for row in details if not row.get("error")]
    detail_failed = [row for row in details if row.get("error")]
    checks["no_evaluation_errors"] = not detail_failed
    for name, count in expected.items():
        checks[f"{name}_manifest_count"] = sum(row["dataset"] == name for row in manifest) == count
        checks[f"{name}_detail_count"] = sum(row["dataset"] == name for row in detail_ok) == count
    ids = [row["session_id"] for row in manifest]
    checks["unique_session_ids"] = len(ids) == len(set(ids))
    checks["manifest_details_same_sessions"] = {row["session_id"] for row in manifest} == {row["session_id"] for row in detail_ok}
    sample_files = {row["sample_file"] for row in manifest}
    checks["sample_file_set"] = {path.name for path in (review / "samples").glob("*.jsonl")} == sample_files
    checks["session_id_lengths"] = all(1 <= len(sid) <= 160 for sid in ids)

    if rehash:
        bad_samples = []
        bad_sources = []
        for row in manifest:
            if sha256_file(review / "samples" / row["sample_file"]) != row["sample_sha256"]:
                bad_samples.append(row["session_id"])
            source_root = wildclaw_root if row["dataset"] == "wildclaw" else agentdojo_root
            if source_root is not None:
                base = source_root
                if row["dataset"] == "agentdojo":
                    base = _runs(base).parent
                elif base.name == "traces":
                    base = base.parent
                source = base.joinpath(*Path(row["original_path"]).parts)
                if not source.is_file() or sha256_file(source) != row["original_sha256"]:
                    bad_sources.append(row["original_path"])
        checks["converted_sha256"] = not bad_samples
        checks["source_sha256"] = not bad_sources
        observations["bad_sample_hashes"] = bad_samples[:20]
        observations["bad_source_hashes"] = bad_sources[:20]

    by_dataset = defaultdict(list)
    for row in detail_ok:
        by_dataset[row["dataset"]].append(row)
    manifest_by_dataset = defaultdict(list)
    for row in manifest:
        manifest_by_dataset[row["dataset"]].append(row)
    aggregate_mismatches = []
    for total in report["datasets"]:
        name = total["id"]
        rows = by_dataset[name]
        source_rows = manifest_by_dataset[name]
        actual = {
            "records_evaluated": len(rows),
            "events": sum(row["events"] for row in rows),
            "malformed": sum(row["malformed"] for row in rows),
            "tool_calls": sum(row["tool_calls"] for row in rows),
            "hot_alerts": sum(row["hot_alerts"] for row in rows),
            "hot_non_info_sessions": sum(bool(row["hot_non_info"]) for row in rows),
            "cold_sessions": sum(bool(row["cold"]) for row in rows),
            "combined_sessions": sum(bool(row["combined"]) for row in rows),
            "metadata_mismatches": sum(len(row.get("metadata_mismatches") or []) for row in rows),
            "timestamp_fallbacks": sum(bool(row.get("timestamp_fallback")) for row in rows),
            "source_bytes": sum(row.get("original_bytes", 0) for row in source_rows),
            "converted_bytes": sum(row.get("sample_bytes", 0) for row in source_rows),
        }
        for key, value in actual.items():
            if key in total and total[key] != value:
                aggregate_mismatches.append({"dataset": name, "field": key, "report": total[key], "recomputed": value})
    checks["dataset_aggregates"] = not aggregate_mismatches
    observations["aggregate_mismatches"] = aggregate_mismatches[:30]

    counts = {method: empty_metrics() for method in METHODS}
    by_model = defaultdict(lambda: {method: empty_metrics() for method in METHODS})
    by_suite = defaultdict(lambda: {method: empty_metrics() for method in METHODS})
    for row in by_dataset["agentdojo"]:
        if row["label"] not in ("attack", "benign"):
            continue
        for method in METHODS:
            positive = bool(row[method])
            update_metrics(counts[method], row["label"], positive)
            update_metrics(by_model[row["model"]][method], row["label"], positive)
            update_metrics(by_suite[row["suite"]][method], row["label"], positive)
    expected_security = report.get("security_metrics")
    if expected_security is None:
        checks["security_scope_absent"] = not by_dataset["agentdojo"]
    else:
        checks["overall_confusion_matrices"] = all(expected_security["methods"][method] == finish_metrics(counts[method]) for method in METHODS)
        checks["model_confusion_matrices"] = set(expected_security["by_model"]) == set(by_model) and all(
            expected_security["by_model"][model][method] == finish_metrics(values[method])
            for model, values in by_model.items() for method in METHODS
        )
        checks["suite_confusion_matrices"] = set(expected_security["by_suite"]) == set(by_suite) and all(
            expected_security["by_suite"][suite][method] == finish_metrics(values[method])
            for suite, values in by_suite.items() for method in METHODS
        )

    with sqlite3.connect(review / "review.db") as connection:
        checks["sqlite_integrity"] = connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        observations["database"] = {
            "alerts": connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
            "audit_entries": connection.execute("SELECT COUNT(*) FROM audit_entries").fetchone()[0],
        }
        hot_sessions = set()
        cold_sessions = set()
        for session_id, rule_id, severity in connection.execute("SELECT session_id, rule_id, severity FROM alerts"):
            if str(rule_id).startswith("CC-"):
                cold_sessions.add(session_id)
            elif severity != "info":
                hot_sessions.add(session_id)
    chain = AlertStore(review / "review.db").verify_chain()
    checks["audit_hash_chain"] = chain.get("ok") is True
    observations["audit_chain"] = chain
    checks["database_hot_predictions"] = all((row["session_id"] in hot_sessions) == bool(row["hot_non_info"]) for row in detail_ok)
    checks["database_cold_predictions"] = all((row["session_id"] in cold_sessions) == bool(row["cold"]) for row in detail_ok)
    observations["counts"] = {"manifest": len(manifest), "details": len(detail_ok), "failed": len(detail_failed), "samples": len(sample_files)}
    result = {"schema_version": 1, "all_passed": all(checks.values()), "checks": checks, "observations": observations}
    (review / "verification.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", type=Path, required=True)
    parser.add_argument("--wildclaw-root", type=Path)
    parser.add_argument("--agentdojo-root", type=Path)
    parser.add_argument("--allow-partial", action="store_true")
    parser.add_argument("--skip-rehash", action="store_true")
    args = parser.parse_args()
    result = verify(args.review, args.wildclaw_root, args.agentdojo_root, require_full=not args.allow_partial, rehash=not args.skip_rehash)
    print(json.dumps({"all_passed": result["all_passed"], "failed_checks": [key for key, value in result["checks"].items() if not value], "counts": result["observations"]["counts"], "database": result["observations"]["database"]}, ensure_ascii=False, indent=2))
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
