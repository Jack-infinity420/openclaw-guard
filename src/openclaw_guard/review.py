"""Access boundary of the optional, isolated, presentation instance."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
from threading import BoundedSemaphore
from urllib.parse import urlsplit

from flask import Flask, Response, g, jsonify, request


def source_of(session_id: str) -> str:
    if session_id.startswith("benchmark-agentdojo-"):
        return "benchmark"
    if session_id.startswith("fixture-") or session_id.startswith("public-"):
        return "sample"
    return "live" if session_id.startswith("demo-live-") else "local"


def bind_access(app: Flask, db: Path, sessions: Path) -> bool:
    review = os.getenv("GUARD_REVIEW") == "1"
    username = os.getenv("GUARD_REVIEW_USERNAME", "review")
    token_hash = os.getenv("GUARD_REVIEW_SHA256", "")
    credentials: dict[str, str] = {}
    if review:
        if not username:
            raise ValueError("Review mode requires a non-empty username")
        if not re.fullmatch(r"[0-9a-f]{64}", token_hash):
            raise ValueError("Review mode requires a SHA-256 digest of a random access key")
        credentials[username] = token_hash
        extra_raw = os.getenv("GUARD_REVIEW_EXTRA_USERS_JSON", "")
        if extra_raw:
            try:
                extra = json.loads(extra_raw)
            except json.JSONDecodeError as exc:
                raise ValueError("Review extra users must be a JSON object") from exc
            if not isinstance(extra, dict) or not 1 <= len(extra) <= 16:
                raise ValueError("Review extra users must contain between 1 and 16 accounts")
            for extra_username, digest in extra.items():
                if not isinstance(extra_username, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", extra_username):
                    raise ValueError("Review extra usernames must use 1-64 safe characters")
                if extra_username in credentials or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                    raise ValueError("Review extra users contain a duplicate name or invalid SHA-256 digest")
                credentials[extra_username] = digest
        # Require the complete, designated layout before AlertStore can create a DB.
        try:
            root = sessions.resolve().parent
            prepared = (
                not sessions.is_symlink() and not db.is_symlink()
                and sessions.is_dir() and db.is_file()
                and sessions.resolve() == root / "samples"
                and db.resolve() == root / "review.db"
                and (root / ".review-only").read_text(encoding="utf8") in {
                    "OpenClaw Guard curated demo v1\n",
                    "OpenClaw Guard public evaluation v2\n",
                }
            )
        except OSError:
            prepared = False
        if not prepared:
            raise ValueError("Use an isolated review directory created by prepare_demo")
    workers = BoundedSemaphore(2)

    @app.before_request
    def restrict():
        if review:
            auth = request.authorization
            expected_hash = credentials.get(auth.username) if auth else None
            if not (auth and auth.type == "basic" and expected_hash
                    and auth.password and hmac.compare_digest(
                        hashlib.sha256(auth.password.encode()).hexdigest(), expected_hash)):
                return Response("演示平台需要登录", 401,
                                {"WWW-Authenticate": 'Basic realm="OpenClaw Guard", charset="UTF-8"'})
            if request.method not in ("GET", "HEAD", "OPTIONS") and request.endpoint != "run_replay_case":
                return jsonify(error="review is read-only"), 403
        if request.method == "POST":
            origin = request.headers.get("Origin")
            # No cross-site browser POSTs, including anonymous local dashboards.
            if request.headers.get("Sec-Fetch-Site") == "cross-site" or (
                    origin and urlsplit(origin).netloc.lower() != request.host.lower()):
                return jsonify(error="foreign origin"), 403
            if request.endpoint == "run_replay_case":
                if not workers.acquire(blocking=False):
                    return jsonify(error="检测任务繁忙，请稍后再试"), 429
                g.running_case = True

    @app.teardown_request
    def release(_error):
        if g.pop("running_case", False):
            workers.release()

    @app.after_request
    def headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'")
        if review:
            response.headers["Cache-Control"] = "private, no-store"
        return response

    return review
