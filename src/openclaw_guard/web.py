from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request

from . import __version__
from .cases import register_cases
from .monitor import read_status
from .review import bind_access, source_of
from .rules import load_rules
from .sessions import SessionReader
from .store import ALERT_STATUSES, AlertStore

DEFAULT_DB = Path.home() / ".openclaw-guard" / "alerts.db"
DEFAULT_SESSIONS = Path.home() / ".openclaw"
DEFAULT_RULES = Path(__file__).resolve().parents[2] / "rules" / "default_rules.yaml"
_CHANNELS = {"hot", "cold"}
_SEVERITIES = {"critical", "high", "medium", "low", "info"}
_RANGES = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}


def _arg(name: str) -> str | None:
    value = request.args.get(name, "").strip()
    return value or None


def _int_arg(name: str, default: int, maximum: int) -> int:
    try:
        value = int(request.args.get(name, default))
    except (TypeError, ValueError):
        value = default
    return max(0, min(value, maximum))


def _store(app: Flask) -> AlertStore:
    return app.extensions["guard_store"]


def create_app(
    db_path: str | Path | None = None,
    sessions_dir: str | Path | None = None,
) -> Flask:
    app = Flask(__name__, static_folder="static", template_folder="templates")
    app.json.ensure_ascii = False
    resolved_db = Path(
        db_path or os.environ.get("OPENCLAW_GUARD_DB") or DEFAULT_DB
    ).expanduser()
    resolved_sessions = Path(
        sessions_dir
        or os.environ.get("OPENCLAW_SESSIONS_DIR")
        or DEFAULT_SESSIONS
    ).expanduser()
    review = bind_access(app, resolved_db, resolved_sessions)
    register_cases(app)
    snapshot = os.getenv("GUARD_LIVE_STATUS")
    store = AlertStore(resolved_db)
    reader = SessionReader(resolved_sessions)
    app.config["GUARD_DB"] = str(resolved_db)
    app.config["GUARD_SESSIONS"] = str(resolved_sessions)
    app.config["GUARD_EVALUATION"] = str(resolved_db.expanduser().resolve().parent / "evaluation.json")
    app.extensions["guard_store"] = store
    app.extensions["guard_sessions"] = reader

    @app.after_request
    def no_store(response):
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index():
        return render_template(
            "index.html",
            db_path="隔离演示库" if review else app.config["GUARD_DB"],
            review_mode=review,
            version=__version__,
            sessions_available=reader.available(),
            evaluation_available=Path(app.config["GUARD_EVALUATION"]).is_file(),
        )

    @app.get("/api/health")
    def health():
        return jsonify(
            {
                "ok": True,
                "version": __version__,
                "db": None if review else app.config["GUARD_DB"],
                "sessions_dir": None if review else app.config["GUARD_SESSIONS"],
                "sessions_available": reader.available(),
                "evaluation_available": Path(app.config["GUARD_EVALUATION"]).is_file(),
            }
        )

    @app.get("/api/evaluation")
    def evaluation():
        path = Path(app.config["GUARD_EVALUATION"])
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 16 * 1024 * 1024:
                return jsonify(error="evaluation report not found"), 404
            payload = json.loads(path.read_text(encoding="utf8"))
            if not isinstance(payload, dict) or payload.get("schema_version") != 1:
                raise ValueError("unsupported evaluation report")
            return jsonify(payload)
        except (OSError, UnicodeError, ValueError, RecursionError):
            return jsonify(error="evaluation report is unavailable or invalid"), 500

    @app.get("/api/live")
    def live():
        state = read_status(Path(snapshot) if snapshot else None)
        state["review"] = review
        return jsonify(state)

    @app.get("/api/stats")
    def stats():
        return jsonify(_store(app).stats())

    @app.get("/api/audit/verify")
    def audit_verify():
        store = _store(app)
        data = store.verify_chain()
        data["recent"] = store.recent_audit(12)
        return jsonify(data)

    @app.get("/api/alerts")
    def alerts():
        severity = _arg("severity")
        category = _arg("category")
        session_id = _arg("session_id")
        channel = _arg("channel")
        query = _arg("q")
        status = _arg("status")
        range_key = _arg("range")
        min_severity = _arg("min_severity")
        if severity and severity not in _SEVERITIES:
            return jsonify({"error": "invalid severity"}), 400
        severities = None
        if min_severity:
            ranking = ["critical", "high", "medium", "low", "info"]
            if min_severity not in ranking:
                return jsonify({"error": "invalid min_severity"}), 400
            severities = ranking[: ranking.index(min_severity) + 1]
        if channel and channel not in _CHANNELS:
            return jsonify({"error": "invalid channel"}), 400
        if status and status not in ALERT_STATUSES:
            return jsonify({"error": "invalid status"}), 400
        since = None
        if range_key:
            window = _RANGES.get(range_key)
            if window is None:
                return jsonify({"error": "invalid range"}), 400
            since = (datetime.now(timezone.utc) - window).isoformat(timespec="seconds")
        limit = max(1, _int_arg("limit", 100, 500))
        offset = _int_arg("offset", 0, 10_000_000)
        filters = {
            "severity": severity,
            "category": category,
            "session_id": session_id,
            "channel": channel,
            "query": query,
            "status": status,
            "since": since,
            "severities": severities,
        }
        store = _store(app)
        items = store.list_alerts(limit=limit, offset=offset, **filters)
        for item in items:
            item["source"] = source_of(item["session_id"])
        total = store.count_alerts(**filters)
        return jsonify(
            {
                "items": items,
                "total": total,
                "limit": limit,
                "offset": offset,
            }
        )

    @app.get("/api/alerts/<dedup_key>")
    def alert_detail(dedup_key: str):
        store = _store(app)
        item = store.get(dedup_key)
        if item is None:
            return jsonify({"error": "alert not found"}), 404
        item["audit"] = store.audit_for_alert(dedup_key)
        item["source"] = source_of(item["session_id"])
        return jsonify(item)

    @app.post("/api/alerts/<dedup_key>/status")
    def alert_status(dedup_key: str):
        payload = request.get_json(silent=True) or {}
        status = str(payload.get("status") or "").strip()
        if status not in ALERT_STATUSES:
            return jsonify({"error": "invalid status"}), 400
        item = _store(app).set_status(dedup_key, status)
        if item is None:
            return jsonify({"error": "alert not found"}), 404
        return jsonify({"ok": True, "item": item})

    def session_info(sid, row, inventory):
        mtime = inventory.get(sid)
        item = row or {
            "session_id": sid, "alerts": 0, "events": 0, "risk": "none",
            "critical_events": 0, "high_events": 0, "medium_events": 0,
            "pending": 0, "first_seen": None, "last_seen": mtime,
        }
        item.update(source=source_of(sid), replay_available=mtime is not None, event_count=None)
        if mtime and (not item["last_seen"] or mtime > item["last_seen"]):
            item["last_seen"] = mtime
        return item

    @app.get("/api/sessions")
    def session_list():
        reader: SessionReader = app.extensions["guard_sessions"]
        limit = max(1, _int_arg("limit", 100, 500))
        offset = _int_arg("offset", 0, 10_000_000)
        query = (_arg("q") or "").lower()
        dataset = _arg("dataset")
        if dataset and dataset not in {"wildclaw", "agentdojo"}:
            return jsonify(error="invalid dataset"), 400
        inventory = reader.inventory()
        rows = {r["session_id"]: r for r in _store(app).sessions(limit=None)}
        session_ids = sorted(inventory.keys() | rows.keys())
        overall_total = len(session_ids)
        if query:
            session_ids = [sid for sid in session_ids if query in sid.lower()]
        if dataset == "wildclaw":
            session_ids = [sid for sid in session_ids if sid.startswith("public-wildclaw-full-")]
        elif dataset == "agentdojo":
            session_ids = [sid for sid in session_ids if sid.startswith("benchmark-agentdojo-")]
        items = [session_info(sid, rows.get(sid), inventory) for sid in session_ids]
        items.sort(key=lambda x: (x["source"] == "live", x["last_seen"] or ""), reverse=True)
        total = len(items)
        page = items[offset:offset + limit]
        for row in page:
            if row["replay_available"]:
                row["event_count"] = reader.event_count(row["session_id"])
        return jsonify(
            {
                "items": page,
                "total": total,
                "overall_total": overall_total,
                "offset": offset,
                "limit": limit,
                "sessions_available": reader.available(),
            }
        )

    @app.get("/api/sessions/<session_id>")
    def session_detail(session_id: str):
        store = _store(app)
        reader: SessionReader = app.extensions["guard_sessions"]
        summary = store.session_summary(session_id)
        items = store.list_alerts(limit=200, session_id=session_id)
        replay = reader.read(session_id, limit=_int_arg("events", 300, 800))
        if summary is None and not items and not replay.get("available"):
            return jsonify({"error": "session not found"}), 404
        for item in items:
            item["source"] = source_of(session_id)
        replay["source"] = source_of(session_id)
        summary = session_info(session_id, summary, reader.inventory())
        summary["event_count"] = replay["meta"].get("raw_events")
        if review:
            replay["meta"].pop("cwd", None)
        return jsonify(
            {
                "summary": summary,
                "alerts": items,
                "replay": replay,
            }
        )

    @app.get("/api/rules")
    def rules_catalog():
        path = Path(os.environ.get("OPENCLAW_GUARD_RULES") or DEFAULT_RULES)
        try:
            rules = load_rules(path)
        except (OSError, ValueError):
            return jsonify({"available": False, "items": []})
        hits = {
            row["rule_id"]: row["events"]
            for row in _store(app).stats()["by_rule"]
        }
        return jsonify(
            {
                "available": True,
                "source": path.name if review else str(path),
                "items": [
                    {
                        "id": rule.id,
                        "name": rule.name,
                        "severity": rule.severity,
                        "category": rule.category,
                        "description": rule.description,
                        "tags": list(rule.tags),
                        "kind": rule.kind,
                        "hits": int(hits.get(rule.id, 0)),
                    }
                    for rule in rules
                ],
            }
        )

    @app.get("/api/audit/entries")
    def audit_entries():
        return jsonify({"items": _store(app).recent_audit(_int_arg("limit", 20, 100))})

    return app


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="OpenClaw Guard 本地审计界面")
    parser.add_argument("--db", default=str(DEFAULT_DB), help="告警 SQLite 路径")
    parser.add_argument(
        "--sessions-dir",
        default=os.environ.get("OPENCLAW_SESSIONS_DIR") or str(DEFAULT_SESSIONS),
        help="OpenClaw Session 根目录，用于会话回放（只读）",
    )
    parser.add_argument("--host", default="127.0.0.1", help="监听地址，默认仅本机")
    parser.add_argument("--port", type=int, default=8787, help="监听端口")
    parser.add_argument("--debug", action="store_true", help="启用 Flask 调试模式")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    app = create_app(args.db, args.sessions_dir)
    if args.debug:
        app.run(host=args.host, port=args.port, debug=True)
        return 0
    try:
        from waitress import serve
    except ImportError:
        app.run(host=args.host, port=args.port, debug=False)
        return 0
    serve(app, host=args.host, port=args.port, threads=4)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
