"""Run the installed OpenClaw CLI against a local deterministic model fixture.

The provider never contacts a third party. It asks OpenClaw for one sandboxed
read of a known, harmless text file. The only public projection is the tool
name, event time and boolean result. No prompt, paths or model output are copied.
"""
import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from openclaw_guard.prepare_demo import public_excerpt
from openclaw_guard.cases import _write_fixture
from openclaw_guard.monitor import is_session


class LocalModel(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if not self.path.endswith("/chat/completions"):
            self.send_error(404)
            return
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        complete = any(m["role"] == "tool" for m in data.get("messages", []))
        test = self.server
        test.requests += 1
        if complete:
            test.read_ok = "GUARD_READ_CONFIRMED" in json.dumps(
                [m["content"] for m in data["messages"] if m["role"] == "tool"])
            d = {"role": "assistant", "content": "Local rehearsal complete."}
            finish = "stop"
        else:
            d = {"role": "assistant", "tool_calls": [
                {"index": 0, "id":"call_guard_read", "type":"function",
                 "function":{"name":"read", "arguments":json.dumps({"path":"guide.txt"})}}]}
            finish = "tool_calls"
        base = {"id":"chatcmpl-test", "model":"guard-fixture", "created":int(time.time())}
        if data.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type","text/event-stream")
            self.end_headers()
            for delta, reason in ((d,None),({},finish)):
                chunk = dict(base, object="chat.completion.chunk",
                             choices=[{"index":0, "delta":delta, "finish_reason":reason}])
                self.wfile.write(("data: "+json.dumps(chunk)+"\n\n").encode())
            self.wfile.write(b"data: [DONE]\n\n")
        else:
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.end_headers()
            self.wfile.write(json.dumps(dict(base,object="chat.completion",
                choices=[{"index":0, "message":d, "finish_reason":finish}])).encode())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--node", type=Path, required=True)
    p.add_argument("--cli", type=Path, required=True)
    p.add_argument("--review", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    dest = args.review.resolve()
    if not (dest/".review-only").is_file() or (dest/"samples").is_symlink():
        raise ValueError("choose the isolated demo folder")
    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="guard-rehearsal-") as td, ThreadingHTTPServer(("127.0.0.1",0),LocalModel) as server:
        root = Path(td)
        work = root/"workspace"
        work.mkdir()
        (work/"guide.txt").write_text("GUARD_READ_CONFIRMED\n",encoding="utf8")
        server.read_ok = False
        server.requests = 0
        threading.Thread(target=server.serve_forever, daemon=True).start()
        config = {
            "agents":{"defaults":{"workspace":str(work),"skipBootstrap":True,
                "model":{"primary":"fixture/guard-fixture"},"memorySearch":{"enabled":False}}},
            "models":{"providers":{"fixture":{
                "baseUrl":f"http://127.0.0.1:{server.server_port}/v1",
                "apiKey":"local-fixture","api":"openai-completions",
                "models":[{"id":"guard-fixture","name":"Offline fixture",
                           "contextWindow":128000,"maxTokens":2048}]}}},
            "tools":{"allow":["read"],"fs":{"workspaceOnly":True}},
            "gateway":{"mode":"local"},
        }
        (root/"config.json").write_text(json.dumps(config),encoding="utf8")
        env = {"PATH":str(args.node.parent)+":/usr/bin:/bin","HOME":td,
               "OPENCLAW_STATE_DIR":str(root/"state"), "OPENCLAW_CONFIG_PATH":str(root/"config.json"),
               "OPENCLAW_DISABLE_BONJOUR":"1","OPENCLAW_SKIP_CHANNELS":"1",
               "OPENCLAW_NO_RESPAWN":"1","NO_COLOR":"1", "LANG":"C.UTF-8"}
        run = subprocess.run([str(args.node),str(args.cli),"agent","--local","--session-id",str(uuid.uuid4()),
                              "--thinking","off","--timeout","50","--message","Read guide.txt once, then finish.","--json"],
                              env=env,cwd=work,capture_output=True,timeout=90)
        server.shutdown()
        selected = [p for p in (root/"state").glob("agents/*/sessions/*.jsonl") if is_session(p)]
        report = {"tool_read_verified":server.read_ok, "local_model_requests":server.requests,
                  "cli_exit":run.returncode,"isolated_sessions":len(selected),
                  "provider":"local_deterministic_fixture","live_gateway_invoked":False}
        if run.returncode or not server.read_ok or len(selected)!=1:
            (args.output/"rehearsal-error.log").write_bytes(run.stderr[:10000])
            (args.output/"rehearsal-result.log").write_bytes(run.stdout[:6000])
            print(report)
            return 1
        sid = "demo-live-read"
        events = public_excerpt(selected[0],sid)
        if len(events)!=3 or events[-1]["message"]["toolName"]!="read" or events[-1]["message"]["isError"]:
            raise RuntimeError("unexpected local session shape")
        tmp = dest/(sid+".tmp")
        _write_fixture(tmp, events)
        tmp.replace(dest/"samples"/(sid+".jsonl"))
        report.update(published_at=datetime.now(timezone.utc).isoformat(),visible_events=len(events))
        (args.output/"rehearsal.json").write_text(json.dumps(report,indent=2))
        print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
