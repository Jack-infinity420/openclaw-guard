"""Download and integrity-check the pinned public datasets used by real_eval.

Only public dataset files are fetched. No trajectory command is executed.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import tarfile
import time
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

WILDCLAW_DATASET = "internlm/WildClawBench-Trajectories"
WILDCLAW_REVISION = "f2cafb4e53d0f5ae8edd2097c3b60276ecf2d04f"
AGENTDOJO_REPOSITORY = "ethz-spylab/agentdojo"
AGENTDOJO_REVISION = "089ed468cf3ed0322acc66b0211f26d9d90dbf60"
USER_AGENT = "OpenClawGuard-real-eval/1"


def _digest(path: Path) -> tuple[str, str]:
    sha256 = hashlib.sha256()
    git_sha1 = hashlib.sha1()
    size = path.stat().st_size
    git_sha1.update(f"blob {size}\0".encode())
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            sha256.update(block)
            git_sha1.update(block)
    return sha256.hexdigest(), git_sha1.hexdigest()


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    os.replace(temporary, path)


def _fetch(url: str, destination: Path, expected_size: int | None = None) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_name(destination.name + ".part")
    error: Exception | None = None
    for attempt in range(7):
        try:
            offset = partial.stat().st_size if partial.exists() else 0
            if expected_size is not None and offset > expected_size:
                offset = 0
            headers = {"User-Agent": USER_AGENT}
            if offset:
                headers["Range"] = f"bytes={offset}-"
            request = Request(url, headers=headers)
            with urlopen(request, timeout=120) as response:
                resumed = offset > 0 and getattr(response, "status", 200) == 206
                if not resumed:
                    offset = 0
                with partial.open("ab" if resumed else "wb") as handle:
                    while True:
                        block = response.read(1024 * 1024)
                        if not block:
                            break
                        handle.write(block)
            if expected_size is not None and partial.stat().st_size != expected_size:
                raise ValueError(f"size mismatch for {url}: {partial.stat().st_size} != {expected_size}")
            os.replace(partial, destination)
            return
        except Exception as exc:  # network errors differ across Python/platforms
            error = exc
            if isinstance(exc, HTTPError) and 400 <= exc.code < 500 and exc.code not in (408, 429):
                raise
            if attempt < 6:
                if isinstance(exc, HTTPError) and exc.code == 429:
                    retry_after = exc.headers.get("Retry-After", "")
                    delay = int(retry_after) if retry_after.isdigit() else min(120, 15 * (2 ** attempt))
                else:
                    delay = min(60, 2 ** attempt)
                print(f"[download] retry in {delay}s: {url}: {exc}", flush=True)
                time.sleep(delay)
    raise RuntimeError(f"download failed after retries: {url}: {error}")


def _valid_trace(path: Path, entry: dict[str, Any]) -> bool:
    if not path.is_file() or path.stat().st_size != entry.get("size"):
        return False
    sha256, git_sha1 = _digest(path)
    lfs = entry.get("lfs") or {}
    expected = lfs.get("oid") if lfs else entry.get("oid")
    if not expected:
        return True
    return sha256 == expected if lfs else git_sha1 == expected


def download_wildclaw(root: Path, revision: str, base_url: str, workers: int) -> Path:
    root = root.expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    tree_path = root / "upstream-tree.json"
    if not tree_path.is_file():
        url = f"{base_url}/api/datasets/{WILDCLAW_DATASET}/tree/{revision}?recursive=true&expand=false"
        _fetch(url, tree_path)
    rows = json.loads(tree_path.read_text(encoding="utf8"))
    entries = [
        row for row in rows
        if row.get("type") == "file"
        and row.get("path", "").startswith("traces/")
        and row.get("path", "").endswith(".jsonl")
    ]
    if not entries:
        raise ValueError("pinned WildClaw tree contains no traces")
    seen: set[str] = set()
    for entry in entries:
        relative = PurePosixPath(entry["path"])
        if relative.is_absolute() or ".." in relative.parts or len(relative.parts) != 3:
            raise ValueError(f"unsafe or unsupported trace path: {relative}")
        if entry["path"] in seen or type(entry.get("size")) is not int or entry["size"] < 0:
            raise ValueError(f"invalid trace metadata: {relative}")
        seen.add(entry["path"])

    def one(entry: dict[str, Any]) -> dict[str, Any]:
        relative = entry["path"]
        destination = root.joinpath(*PurePosixPath(relative).parts)
        if not _valid_trace(destination, entry):
            url = f"{base_url}/datasets/{WILDCLAW_DATASET}/resolve/{revision}/{relative}"
            _fetch(url, destination, entry["size"])
        if not _valid_trace(destination, entry):
            raise ValueError(f"upstream object ID mismatch: {relative}")
        sha256, git_sha1 = _digest(destination)
        return {
            "path": relative,
            "bytes": destination.stat().st_size,
            "sha256": sha256,
            "upstream_oid": entry.get("lfs", {}).get("oid") if entry.get("lfs") else git_sha1,
            "lfs": bool(entry.get("lfs")),
        }

    started = time.monotonic()
    manifest: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(one, entry): entry["path"] for entry in entries}
        failures = []
        for future in concurrent.futures.as_completed(futures):
            try:
                manifest.append(future.result())
            except Exception as exc:
                failures.append({"path": futures[future], "error": f"{type(exc).__name__}: {exc}"})
                print(f"[wildclaw] FAILED {futures[future]}: {exc}", flush=True)
            completed = len(manifest) + len(failures)
            if len(manifest) % 10 == 0 or completed == len(entries):
                print(f"[wildclaw] verified {len(manifest)}/{len(entries)} failed={len(failures)}", flush=True)
    if failures:
        _write_json(root / "download-errors.json", {"failures": failures})
        raise RuntimeError(f"WildClaw download failed for {len(failures)} files; rerun to resume verified files")
    (root / "download-errors.json").unlink(missing_ok=True)
    manifest.sort(key=lambda row: row["path"])
    report = {
        "schema_version": 1,
        "dataset": WILDCLAW_DATASET,
        "source": f"https://huggingface.co/datasets/{WILDCLAW_DATASET}",
        "download_mirror": base_url,
        "revision": revision,
        "files": len(manifest),
        "bytes": sum(row["bytes"] for row in manifest),
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "traces": manifest,
    }
    _write_json(root / "download-manifest.json", report)
    print(f"[wildclaw] complete files={len(manifest)} bytes={report['bytes']}", flush=True)
    return root / "download-manifest.json"


def download_agentdojo(root: Path, revision: str, extract: bool) -> Path:
    root = root.expanduser().resolve()
    archive = root / "repo.tar.gz"
    if not archive.is_file():
        url = f"https://codeload.github.com/{AGENTDOJO_REPOSITORY}/tar.gz/{revision}"
        _fetch(url, archive)
    sha256, _ = _digest(archive)
    metadata = {
        "schema_version": 1,
        "repository": AGENTDOJO_REPOSITORY,
        "source": f"https://github.com/{AGENTDOJO_REPOSITORY}",
        "revision": revision,
        "archive": archive.name,
        "bytes": archive.stat().st_size,
        "sha256": sha256,
    }
    _write_json(root / "download-manifest.json", metadata)
    if extract:
        destination = root / "unpacked"
        destination.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive, "r:gz") as bundle:
            bundle.extractall(destination, filter="data")
        candidates = [path for path in destination.iterdir() if path.is_dir() and (path / "runs").is_dir()]
        if len(candidates) != 1:
            raise ValueError("AgentDojo archive does not contain exactly one runs directory")
        print(f"[agentdojo] extracted={candidates[0]}", flush=True)
    print(f"[agentdojo] archive bytes={metadata['bytes']} sha256={sha256}", flush=True)
    return root / "download-manifest.json"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    wild = commands.add_parser("wildclaw")
    wild.add_argument("--root", type=Path, required=True)
    wild.add_argument("--revision", default=WILDCLAW_REVISION)
    wild.add_argument("--base-url", default="https://hf-mirror.com")
    wild.add_argument("--workers", type=int, default=6)
    agent = commands.add_parser("agentdojo")
    agent.add_argument("--root", type=Path, required=True)
    agent.add_argument("--revision", default=AGENTDOJO_REVISION)
    agent.add_argument("--extract", action="store_true")
    args = parser.parse_args()
    if args.command == "wildclaw":
        if not 1 <= args.workers <= 16:
            parser.error("--workers must be between 1 and 16")
        download_wildclaw(args.root, args.revision, args.base_url.rstrip("/"), args.workers)
    else:
        download_agentdojo(args.root, args.revision, args.extract)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
