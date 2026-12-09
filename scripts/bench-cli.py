#!/usr/bin/env python3
"""Process-level timings for the vyane binary against local fixtures only.

Every case runs inside a disposable directory with its own VYANE_DATA_DIR and
config file, and model calls go to a scripted loopback HTTP server, so no
account, network or vendor CLI is needed. Compare two builds by running the
script once per binary:

    uv run --no-project python scripts/bench-cli.py --binary target/release/vyane
"""

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    connections = 0
    lock = threading.Lock()

    def setup(self):
        super().setup()
        with FixtureHandler.lock:
            FixtureHandler.connections += 1

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        payload = json.dumps({
            "id": "fixture",
            "object": "chat.completion",
            "model": request["model"],
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args):
        pass


def summarize(samples):
    ordered = sorted(samples)
    return {
        "n": len(ordered),
        "min_ms": round(ordered[0], 3),
        "median_ms": round(statistics.median(ordered), 3),
        "mean_ms": round(statistics.fmean(ordered), 3),
    }


def time_process(binary, args, env, runs, warmup):
    samples = []
    for index in range(warmup + runs):
        started = time.perf_counter()
        result = subprocess.run([str(binary), *args], env=env, capture_output=True)
        elapsed = (time.perf_counter() - started) * 1000
        if result.returncode != 0:
            sys.exit(f"{args[0]} failed: {result.stderr.decode(errors='replace')[:400]}")
        if index >= warmup:
            samples.append(elapsed)
    return summarize(samples)


def seed_history(binary, env, config, records):
    """Write `records` copies of one real dispatch record into the ledger."""
    subprocess.run([str(binary), "--config", str(config), "dispatch", "seed", "--target",
                    "fixture_chat"], env=env, capture_output=True, check=True)
    ledger = Path(env["VYANE_DATA_DIR"]) / "ledger.jsonl"
    template = json.loads(ledger.read_text().splitlines()[-1])
    with ledger.open("a", encoding="utf-8") as handle:
        for index in range(records):
            template["run_id"] = f"seed-{index:08d}"
            handle.write(json.dumps(template) + "\n")


class McpSession:
    def __init__(self, binary, config, env):
        self.process = subprocess.Popen(
            [str(binary), "--config", str(config), "mcp"], env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.next_id = 0
        self.request("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "bench", "version": "0"}})
        self.notify("notifications/initialized")

    def notify(self, method):
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}).encode() + b"\n")
        self.process.stdin.flush()

    def request(self, method, params):
        self.next_id += 1
        message = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()
        while True:
            line = self.process.stdout.readline()
            if not line:
                sys.exit("mcp server closed stdout")
            reply = json.loads(line)
            if reply.get("id") == self.next_id:
                if "error" in reply:
                    sys.exit(f"mcp error: {reply['error']}")
                return reply["result"]

    def call(self, name, arguments):
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        text = result.get("content", [{}])[0].get("text", "")
        if result.get("isError") or '"status":"error"' in text.replace(" ", ""):
            sys.exit(f"{name} returned an error: {text[:300]}")
        return result

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=10)


def time_mcp(binary, config, env, runs, warmup):
    session = McpSession(binary, config, env)
    results = {}
    cases = [
        ("mcp_route_call", "vyane_route", {"task": "fix a typo in the readme"}),
        ("mcp_history_call", "vyane_history", {"limit": 20}),
        ("mcp_dispatch_call", "vyane_dispatch", {"task": "hello", "target": "fixture_chat"}),
    ]
    try:
        for label, tool, arguments in cases:
            before = FixtureHandler.connections
            samples = []
            for index in range(warmup + runs):
                started = time.perf_counter()
                session.call(tool, arguments)
                elapsed = (time.perf_counter() - started) * 1000
                if index >= warmup:
                    samples.append(elapsed)
            results[label] = summarize(samples)
            if tool == "vyane_dispatch":
                results[label]["fixture_connections"] = FixtureHandler.connections - before
    finally:
        session.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=40)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--history-records", type=int, default=2000)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    repo = Path(__file__).resolve().parent.parent
    offline = repo / "docs" / "examples" / "offline.toml"

    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    temporary_root = Path(tempfile.gettempdir()).resolve()
    try:
        with tempfile.TemporaryDirectory(prefix="vyane-bench-", dir=temporary_root) as temp:
            root = Path(temp)
            config = root / "config.toml"
            port = server.server_address[1]
            config.write_text(f'''[providers.fixture]
base_url = "http://127.0.0.1:{port}/v1"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "chat-model"
[profiles.fixture_chat]
provider = "fixture"
harness = "none"
model = "chat-model"
''')
            env = os.environ.copy()
            env["VYANE_DATA_DIR"] = str(root / "data")
            env.pop("RUST_LOG", None)
            seed_history(binary, env, config, args.history_records)
            runs, warmup = args.runs, args.warmup
            results = {
                "version": time_process(binary, ["--version"], env, runs, warmup),
                "check": time_process(binary, ["--config", str(offline), "check"], env,
                                      runs, warmup),
                "route": time_process(binary, ["--config", str(offline), "route",
                                               "fix a typo in the readme"], env, runs, warmup),
                "history_20": time_process(binary, ["history", "--limit", "20"], env,
                                           runs, warmup),
                "dispatch_fixture": time_process(
                    binary, ["--config", str(config), "dispatch", "hello", "--target",
                             "fixture_chat"], env, runs, warmup),
            }
            results.update(time_mcp(binary, config, env, runs, warmup))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    json.dump(results, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
