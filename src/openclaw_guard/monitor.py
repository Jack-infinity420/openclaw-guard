"""Read-only OpenClaw collector. Only aggregates leave its private workspace."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import http.client
import json
import os
from pathlib import Path
import re
import tempfile
import time
from typing import Any

from .hot import DEFAULT_RULES, HotEngine
from .rules import load_rules

# Filename filter ported from Sabrimjd/openclaw-session-audit, watcher.ts
# 6a6383236bfb330a09d62d1a65dc3d19af317421, MIT, see docs/LICENSE.openclaw-session-audit.
# Non-UUID exports still pass through the header check for offline use.
NATIVE_NAME = re.compile(r"[a-f0-9-]{36}(-topic-\d+)?\.jsonl")


def utc(seconds=None):
    return datetime.fromtimestamp(seconds if seconds is not None else time.time(),
                                  timezone.utc).isoformat(timespec="seconds")


def probe(port: int) -> dict:
    """Check both endpoints on loopback only. Do not forward gateway responses."""
    values = {"live": None, "ready": None}
    for key, path, flag in (("live", "/healthz", "ok"), ("ready", "/readyz", "ready")):
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=1.2)
        try:
            client.request("GET", path, headers={"Accept": "application/json"})
            response = client.getresponse()
            body = response.read(8192)
            if response.status == 503:
                values[key] = False
                continue
            data = json.loads(body)
            if isinstance(data, dict) and type(data.get(flag)) is bool:
                values[key] = response.status == 200 and data[flag]
        except ConnectionRefusedError:
            values[key] = False
        except (OSError, ValueError, http.client.HTTPException):
            pass
        finally:
            client.close()
    return values


def is_session(path: Path) -> bool:
    """Ignore diagnostic sidecars, truncated headers, links and non-session data."""
    if path.is_symlink() or not path.is_file():
        return False
    try:
        with path.open("rb") as f:
            header = json.loads(f.readline(65536))
        return (isinstance(header, dict) and header.get("type") == "session"
                and isinstance(header.get("id"), str) and bool(header["id"]))
    except (OSError, ValueError, RecursionError):
        return False


def publish(path: Path, doc: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf8") as f:
        json.dump(doc, f, ensure_ascii=False, allow_nan=False)
    os.replace(f.name, path)


class Observer:
    """Use the existing rule engine without retaining private evidence on disk."""

    def __init__(self, root: Path, engine: HotEngine, *, native_names=False):
        self.root, self.engine = root, engine
        self.native_names = native_names
        self._known = {}
        self._session = set()
        self.counts = Counter(events=0, matches=0, tool_calls=0)
        self.levels = Counter()

    def poll(self) -> dict:
        if not self.root.is_dir():
            raise FileNotFoundError("session root unavailable")
        current = {}
        now = time.time()
        timestamps = []
        failed = 0
        for path in self.root.glob("*.jsonl"):
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                st = path.stat()
                signature = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
                if self._known.get(path) != signature:
                    candidate = not self.native_names or NATIVE_NAME.fullmatch(path.name)
                    if candidate and is_session(path):
                        self._session.add(path)
                        result = self.engine.poll_file(path)
                        self.levels.update(a.severity for a in result.alerts)
                        self.counts.update(events=result.events, tool_calls=result.tool_calls, malformed=result.malformed,
                                           errors=result.errors, matches=len(result.alerts))
                    else:
                        if path in self._session:
                            self._session.discard(path)
                            self.engine.forget_file(path)
                current[path] = signature
                if path in self._session:
                    timestamps.append(st.st_mtime)
            except (ValueError, OSError, RecursionError):
                failed += 1
        for path in self._known.keys() - current.keys():
            self._session.discard(path)
            self.engine.forget_file(path)
        self._known = current
        n = len(timestamps)
        last = max(timestamps, default=None)
        local = timezone(timedelta(hours=8))
        daily = Counter(datetime.fromtimestamp(t, local).date().isoformat() for t in timestamps)
        return {
            "collector": {"state": "unknown" if failed else (
                "watching" if last is not None and 0 <= now - last < 300 else "idle"),
                "last_seen": utc(), "read_errors": failed, "by_severity": dict(self.levels), **self.counts},
            "sessions": {"total": n, "other_files": len(current) - n,
                         "activity": [{"date": date, "events": daily[date]} for date in sorted(daily)[-14:]],
                         "updated_24h": sum(now - 86400 <= x <= now for x in timestamps),
                         "latest_at": utc(last) if last else None},
        }


class CountOnly:
    """No plaintext private prompts, commands or identifiers go to an alerts DB."""
    def record(self, alert):
        return None


def read_status(path: Path | None, now=None) -> dict[str, Any]:
    unavailable = {
        "mode": "live" if path else "offline",
        "gateway": {"live": None, "ready": None, "version": None},
        "collector": {"state": "unknown" if path else "offline", "last_seen": None},
        "sessions": {"total": None, "updated_24h": None, "latest_at": None},
        "checked_at": None,
    }
    if path is None:
        return unavailable
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return unavailable
        age = (time.time() if now is None else now) - datetime.fromisoformat(data["checked_at"]).timestamp()
        if not -5 <= age <= 15:
            return unavailable
        out = {"mode": "live", "checked_at": data["checked_at"]}
        for section, keys in {
            "gateway": ("live", "ready", "version"),
            "collector": ("state", "last_seen", "events", "matches", "malformed", "errors", "read_errors", "tool_calls", "by_severity"),
            "sessions": ("total", "other_files", "updated_24h", "latest_at", "activity"),
        }.items():
            out[section] = {k: data[section].get(k) for k in keys}
        return out
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return unavailable


def main():
    parser = argparse.ArgumentParser(description="只读监控本机 OpenClaw，只发布汇总结果")
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--status", required=True, type=Path)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--version")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--native-names", action="store_true", help="仅跟踪原生 UUID / 话题文件")
    args = parser.parse_args()
    if not (1 <= args.port <= 65535):
        parser.error("invalid gateway port")
    observer = Observer(args.root, HotEngine(load_rules(DEFAULT_RULES), CountOnly()),
                        native_names=args.native_names)
    while True:
        doc = observer.poll()
        doc["gateway"] = {**probe(args.port), "version": args.version}
        doc["checked_at"] = utc()
        publish(args.status, doc)
        if args.once:
            return
        time.sleep(2)


if __name__ == "__main__":
    main()
