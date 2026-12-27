from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .rules import Alert

_GENESIS_HASH = "0" * 64
ALERT_STATUSES = ("new", "ack", "resolved", "false_positive")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_key TEXT NOT NULL UNIQUE,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    session_id TEXT NOT NULL,
    first_event_id TEXT,
    last_event_id TEXT,
    first_timestamp TEXT,
    last_timestamp TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    tool TEXT,
    command TEXT,
    path TEXT,
    evidence TEXT,
    last_evidence TEXT,
    tags TEXT NOT NULL DEFAULT '[]',
    count INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'new',
    status_updated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_session ON alerts(session_id);
CREATE INDEX IF NOT EXISTS idx_alerts_category ON alerts(category);
CREATE TABLE IF NOT EXISTS audit_entries (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_dedup_key TEXT NOT NULL,
    action TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_entries_alert ON audit_entries(alert_dedup_key);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AlertStore:
    """SQLite 告警存储，按 dedup_key 合并重复告警并累计次数。"""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        parent = Path(self.path).expanduser().resolve().parent
        parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._connect() as conn:
            conn.executescript(_SCHEMA)
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(alerts)")}
            if "status" not in columns:
                conn.execute(
                    "ALTER TABLE alerts ADD COLUMN status TEXT NOT NULL DEFAULT 'new'"
                )
            if "status_updated_at" not in columns:
                conn.execute("ALTER TABLE alerts ADD COLUMN status_updated_at TEXT")

    @contextmanager
    def _connect(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=10000")
            if immediate:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def record(self, alert: Alert, *, increment: bool = True) -> Alert:
        now = _utc_now()
        first_timestamp = alert.timestamp or now
        tags = json.dumps(list(alert.tags), ensure_ascii=False)
        with self._lock, self._connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT count FROM alerts WHERE dedup_key = ?",
                (alert.dedup_key,),
            ).fetchone()
            if row is None:
                conn.execute(
                    """
                    INSERT INTO alerts (
                        dedup_key, rule_id, rule_name, severity, category, session_id,
                        first_event_id, last_event_id, first_timestamp, last_timestamp,
                        first_seen, last_seen, tool, command, path, evidence,
                        last_evidence, tags, count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    """,
                    (
                        alert.dedup_key,
                        alert.rule_id,
                        alert.rule_name,
                        alert.severity,
                        alert.category,
                        alert.session_id,
                        alert.event_id,
                        alert.event_id,
                        first_timestamp,
                        first_timestamp,
                        now,
                        now,
                        alert.tool,
                        alert.command,
                        alert.path,
                        alert.evidence,
                        alert.evidence,
                        tags,
                    ),
                )
                alert.count = 1
                alert.is_new = True
                self._append_audit(conn, alert, "insert", now)
            else:
                if increment:
                    conn.execute(
                        """
                        UPDATE alerts
                        SET count = count + 1,
                            last_seen = ?,
                            last_event_id = ?,
                            last_timestamp = ?,
                            last_evidence = ?
                        WHERE dedup_key = ?
                        """,
                        (
                            now,
                            alert.event_id,
                            first_timestamp,
                            alert.evidence,
                            alert.dedup_key,
                        ),
                    )
                    alert.count = int(row["count"]) + 1
                    self._append_audit(conn, alert, "update", now)
                else:
                    alert.count = int(row["count"])
                alert.is_new = False
        return alert

    @staticmethod
    def _append_audit(
        conn: sqlite3.Connection,
        alert: Alert,
        action: str,
        recorded_at: str,
    ) -> None:
        row = conn.execute(
            "SELECT record_hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = row["record_hash"] if row else _GENESIS_HASH
        payload = json.dumps(
            {
                "action": action,
                "dedup_key": alert.dedup_key,
                "rule_id": alert.rule_id,
                "rule_name": alert.rule_name,
                "severity": alert.severity,
                "category": alert.category,
                "session_id": alert.session_id,
                "event_id": alert.event_id,
                "timestamp": alert.timestamp,
                "tool": alert.tool,
                "command": alert.command,
                "path": alert.path,
                "evidence": alert.evidence,
                "tags": list(alert.tags),
                "count": alert.count,
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        record_hash = hashlib.sha256(
            f"{prev_hash}\n{payload}".encode("utf-8")
        ).hexdigest()
        conn.execute(
            """
            INSERT INTO audit_entries (
                alert_dedup_key, action, recorded_at, payload, prev_hash, record_hash
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (alert.dedup_key, action, recorded_at, payload, prev_hash, record_hash),
        )

    @staticmethod
    def _filters(
        *,
        severity: str | None = None,
        category: str | None = None,
        session_id: str | None = None,
        channel: str | None = None,
        query: str | None = None,
        status: str | None = None,
        since: str | None = None,
        severities: list[str] | None = None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if severities:
            placeholders = ", ".join("?" for _ in severities)
            clauses.append(f"severity IN ({placeholders})")
            params.extend(severities)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if since:
            clauses.append("last_seen >= ?")
            params.append(since)
        if category:
            clauses.append("category = ?")
            params.append(category)
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if channel == "cold":
            clauses.append("rule_id LIKE 'CC-%'")
        elif channel == "hot":
            clauses.append("rule_id NOT LIKE 'CC-%'")
        if query:
            like = f"%{query.strip()}%"
            clauses.append(
                "(rule_id LIKE ? OR rule_name LIKE ? OR session_id LIKE ? "
                "OR tool LIKE ? OR command LIKE ? OR path LIKE ? "
                "OR evidence LIKE ? OR last_evidence LIKE ?)"
            )
            params.extend([like] * 8)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where, params

    def list_alerts(
        self,
        limit: int = 100,
        *,
        severity: str | None = None,
        category: str | None = None,
        session_id: str | None = None,
        channel: str | None = None,
        query: str | None = None,
        status: str | None = None,
        since: str | None = None,
        severities: list[str] | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        where, params = self._filters(
            severity=severity,
            category=category,
            session_id=session_id,
            channel=channel,
            query=query,
            status=status,
            since=since,
            severities=severities,
        )
        sql = (
            f"SELECT * FROM alerts {where} "
            "ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def count_alerts(
        self,
        *,
        severity: str | None = None,
        category: str | None = None,
        session_id: str | None = None,
        channel: str | None = None,
        query: str | None = None,
        status: str | None = None,
        since: str | None = None,
        severities: list[str] | None = None,
    ) -> int:
        where, params = self._filters(
            severity=severity,
            category=category,
            session_id=session_id,
            channel=channel,
            query=query,
            status=status,
            since=since,
            severities=severities,
        )
        with self._connect() as conn:
            row = conn.execute(f"SELECT COUNT(*) FROM alerts {where}", params).fetchone()
        return int(row[0]) if row else 0

    def get(self, dedup_key: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM alerts WHERE dedup_key = ?", (dedup_key,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def set_status(self, dedup_key: str, status: str) -> dict[str, Any] | None:
        if status not in ALERT_STATUSES:
            raise ValueError(f"invalid status: {status}")
        now = _utc_now()
        with self._lock, self._connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT * FROM alerts WHERE dedup_key = ?", (dedup_key,)
            ).fetchone()
            if row is None:
                return None
            current = row["status"] or "new"
            if current == status:
                return self._row_to_dict(row)
            conn.execute(
                "UPDATE alerts SET status = ?, status_updated_at = ? WHERE dedup_key = ?",
                (status, now, dedup_key),
            )
            updated = conn.execute(
                "SELECT * FROM alerts WHERE dedup_key = ?", (dedup_key,)
            ).fetchone()
            self._append_status_audit(conn, updated, current, status, now)
        return self._row_to_dict(updated)

    @staticmethod
    def _append_status_audit(
        conn: sqlite3.Connection,
        row: sqlite3.Row,
        previous: str,
        status: str,
        recorded_at: str,
    ) -> None:
        last = conn.execute(
            "SELECT record_hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = last["record_hash"] if last else _GENESIS_HASH
        payload = json.dumps(
            {
                "action": "status",
                "dedup_key": row["dedup_key"],
                "rule_id": row["rule_id"],
                "rule_name": row["rule_name"],
                "severity": row["severity"],
                "category": row["category"],
                "session_id": row["session_id"],
                "previous_status": previous,
                "status": status,
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        record_hash = hashlib.sha256(
            f"{prev_hash}\n{payload}".encode("utf-8")
        ).hexdigest()
        conn.execute(
            """
            INSERT INTO audit_entries (
                alert_dedup_key, action, recorded_at, payload, prev_hash, record_hash
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (row["dedup_key"], "status", recorded_at, payload, prev_hash, record_hash),
        )

    def recent_audit(self, limit: int = 10) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 100))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT seq, alert_dedup_key, action, recorded_at, prev_hash, record_hash
                FROM audit_entries ORDER BY seq DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def audit_for_alert(self, dedup_key: str, limit: int = 5) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 50))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT seq, action, recorded_at, prev_hash, record_hash
                FROM audit_entries WHERE alert_dedup_key = ?
                ORDER BY seq DESC LIMIT ?
                """,
                (dedup_key, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def sessions(self, limit: int | None = 100) -> list[dict[str, Any]]:
        # The merged inventory must include every alert group before pagination.
        limit = -1 if limit is None else max(1, min(int(limit), 500))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT session_id,
                       COUNT(*) AS alerts,
                       COALESCE(SUM(count), 0) AS events,
                       MIN(first_seen) AS first_seen,
                       MAX(last_seen) AS last_seen,
                       SUM(CASE WHEN severity = 'critical' THEN count ELSE 0 END) AS critical_events,
                       SUM(CASE WHEN severity = 'high' THEN count ELSE 0 END) AS high_events,
                       SUM(CASE WHEN severity = 'medium' THEN count ELSE 0 END) AS medium_events,
                       SUM(CASE WHEN status = 'new' THEN 1 ELSE 0 END) AS pending
                FROM alerts GROUP BY session_id
                ORDER BY critical_events DESC, high_events DESC, events DESC, last_seen DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            data = dict(row)
            if data["critical_events"]:
                risk = "critical"
            elif data["high_events"]:
                risk = "high"
            elif data["medium_events"]:
                risk = "medium"
            else:
                risk = "low"
            data.update(
                {
                    "session_id": data["session_id"],
                    "alerts": int(data["alerts"]),
                    "events": int(data["events"]),
                    "critical_events": int(data["critical_events"]),
                    "high_events": int(data["high_events"]),
                    "medium_events": int(data["medium_events"]),
                    "pending": int(data["pending"]),
                    "risk": risk,
                }
            )
            items.append(data)
        return items

    def session_summary(self, session_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT session_id, COUNT(*) AS alerts, COALESCE(SUM(count), 0) AS events,
                       MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen,
                       SUM(CASE WHEN severity = 'critical' THEN count ELSE 0 END) AS critical_events,
                       SUM(CASE WHEN severity = 'high' THEN count ELSE 0 END) AS high_events,
                       SUM(CASE WHEN severity = 'medium' THEN count ELSE 0 END) AS medium_events,
                       SUM(CASE WHEN status = 'new' THEN 1 ELSE 0 END) AS pending
                FROM alerts WHERE session_id = ?
                """,
                (session_id,),
            ).fetchone()
        if row is None or not row["session_id"]:
            return None
        data = dict(row)
        if data["critical_events"]:
            risk = "critical"
        elif data["high_events"]:
            risk = "high"
        elif data["medium_events"]:
            risk = "medium"
        else:
            risk = "low"
        data["risk"] = risk
        return data

    def verify_chain(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT seq, payload, prev_hash, record_hash FROM audit_entries ORDER BY seq"
            ).fetchall()
        prev_hash = _GENESIS_HASH
        broken_at: int | None = None
        reason: str | None = None
        for row in rows:
            if row["prev_hash"] != prev_hash:
                broken_at = int(row["seq"])
                reason = "prev_hash mismatch"
                break
            expected = hashlib.sha256(
                f"{prev_hash}\n{row['payload']}".encode("utf-8")
            ).hexdigest()
            if expected != row["record_hash"]:
                broken_at = int(row["seq"])
                reason = "record_hash mismatch"
                break
            prev_hash = row["record_hash"]
        return {
            "ok": broken_at is None,
            "entries": len(rows),
            "head": prev_hash,
            "broken_at": broken_at,
            "reason": reason,
        }

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total_rows = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            total_events = conn.execute("SELECT COALESCE(SUM(count), 0) FROM alerts").fetchone()[0]
            audit_entries = conn.execute("SELECT COUNT(*) FROM audit_entries").fetchone()[0]
            sessions = conn.execute(
                "SELECT COUNT(DISTINCT session_id) FROM alerts"
            ).fetchone()[0]
            by_severity = {
                row["severity"]: row["events"]
                for row in conn.execute(
                    "SELECT severity, SUM(count) AS events FROM alerts GROUP BY severity"
                )
            }
            by_category = {
                row["category"]: row["events"]
                for row in conn.execute(
                    "SELECT category, SUM(count) AS events FROM alerts GROUP BY category"
                )
            }
            by_status = {
                row["status"]: row["alerts"]
                for row in conn.execute(
                    "SELECT status, COUNT(*) AS alerts FROM alerts GROUP BY status"
                )
            }
            by_channel = {
                "hot": 0,
                "cold": 0,
            }
            for row in conn.execute(
                """
                SELECT CASE WHEN rule_id LIKE 'CC-%' THEN 'cold' ELSE 'hot' END AS channel,
                       SUM(count) AS events
                FROM alerts GROUP BY channel
                """
            ):
                by_channel[row["channel"]] = int(row["events"])
            by_rule = [
                {
                    "rule_id": row["rule_id"],
                    "rule_name": row["rule_name"],
                    "alerts": int(row["alerts"]),
                    "events": int(row["events"]),
                }
                for row in conn.execute(
                    """
                    SELECT rule_id, rule_name, COUNT(*) AS alerts, SUM(count) AS events
                    FROM alerts GROUP BY rule_id, rule_name
                    ORDER BY events DESC, alerts DESC LIMIT 8
                    """
                )
            ]
            by_session = [
                {
                    "session_id": row["session_id"],
                    "alerts": int(row["alerts"]),
                    "events": int(row["events"]),
                    "last_seen": row["last_seen"],
                }
                for row in conn.execute(
                    """
                    SELECT session_id, COUNT(*) AS alerts, SUM(count) AS events,
                           MAX(last_seen) AS last_seen
                    FROM alerts GROUP BY session_id
                    ORDER BY events DESC, last_seen DESC LIMIT 8
                    """
                )
            ]
            timeline = [
                {"date": row["day"], "events": int(row["events"])}
                for row in conn.execute(
                    """
                    SELECT substr(COALESCE(last_timestamp, last_seen), 1, 10) AS day,
                           SUM(count) AS events
                    FROM alerts GROUP BY day ORDER BY day DESC LIMIT 14
                    """
                )
            ]
            timeline.reverse()
        return {
            "total_alerts": int(total_rows),
            "total_events": int(total_events),
            "audit_entries": int(audit_entries),
            "sessions": int(sessions),
            "by_severity": by_severity,
            "by_category": by_category,
            "by_status": by_status,
            "by_channel": by_channel,
            "by_rule": by_rule,
            "by_session": by_session,
            "timeline": timeline,
        }

    def close(self) -> None:
        return None

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        try:
            data["tags"] = json.loads(data.get("tags") or "[]")
        except (TypeError, json.JSONDecodeError):
            data["tags"] = []
        data["channel"] = "cold" if str(data.get("rule_id", "")).startswith("CC-") else "hot"
        return data
