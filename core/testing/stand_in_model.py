"""A local stand-in for an OpenAI-compatible model, for tests of real commands.

It answers every request with the smallest JSON that fits the requested
schema, reporting a NULL dereference. ``mode`` can be changed at any time:
``ok``, ``http`` (server error), ``key`` (rejected API key), ``junk``
(answers that fit no schema), or ``junk:<text>`` for such answers only to
requests that contain the text.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import threading

REPO = Path(__file__).resolve().parents[2]


def answer(schema, name="", root=None):
    """A minimal value for *schema*."""
    root = root or schema
    if "$ref" in schema:
        kind, key = schema["$ref"].split("/")[1:]
        schema = root[kind][key]
    if "anyOf" in schema:
        return answer(next(item for item in schema["anyOf"] if item.get("type") != "null"),
                      name, root)
    if "enum" in schema:
        return "suspicious" if "suspicious" in schema["enum"] else schema["enum"][0]
    kind = schema.get("type")
    kind = kind[0] if isinstance(kind, list) else kind
    if "properties" in schema:
        return {key: answer(value, key, root) for key, value in schema["properties"].items()}
    if kind == "array":
        return [answer(schema["items"], name, root)] if schema.get("items") else []
    if kind in ("integer", "number"):
        return 1
    if kind == "boolean":
        return True
    if "cwe" in name:
        return "CWE-476"
    return "suspicious" if name == "status" else (
        "The pointer p is dereferenced after the null check failed in read_value, "
        "a NULL pointer dereference (CWE-476) at line 4.")


class StandInModel:
    """Serve on a loopback port for as long as the context is open."""

    def __init__(self, mode="ok"):
        self.mode, self.requests = mode, 0
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def send(self, body, status=200):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self.send({"object": "list", "data": []})

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"])).decode()
                owner.requests += 1
                mode = owner.mode
                if mode == "key":
                    return self.send({"error": {"message": "invalid key", "type":
                                                "invalid_request_error", "code": "invalid_api_key"}}, 401)
                if mode == "http":
                    return self.send({"error": {"message": "stand-in failure"}}, 400)
                request = json.loads(raw)
                if mode.startswith("junk:"):
                    mode = "junk" if mode[5:] in raw else "ok"
                schema = ((request.get("response_format") or {}).get("json_schema") or {}).get("schema")
                value = {"unusable": True} if mode == "junk" else answer(schema) if schema else None
                message = {"role": "assistant", "content": json.dumps(value) if value else "Suspicious."}
                if request.get("tools"):
                    function = request["tools"][0]["function"]
                    message = {"role": "assistant", "content": None, "tool_calls": [{
                        "id": "c1", "type": "function", "function": {
                            "name": function["name"], "arguments": json.dumps(
                                value or answer(function["parameters"]))}}]}
                return self.send({
                    "id": "x", "object": "chat.completion", "created": 1, "model": request["model"],
                    "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150}})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_port}/v1"

    def __enter__(self):
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_error):
        self._server.shutdown()
        self._server.server_close()


def audit_command(root: Path, model: StandInModel, *arguments: str, timeout=900):
    """Run the real ``raptor-audit`` with private data, only this model, and no model CLI."""
    for name in ("home", "data", "config", "bin"):
        (root / name).mkdir(mode=0o700, exist_ok=True)
    config = root / "config" / "models.json"
    config.write_text(json.dumps({"models": [{
        "provider": "openai", "model": "gpt-4.1-mini", "api_key": "dummy", "api_base": model.url}]}))
    config.chmod(0o600)
    python = root / "bin" / "python3"
    python.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n')
    python.chmod(0o700)
    return subprocess.run(
        [sys.executable, str(REPO / "libexec" / "raptor-audit"), *arguments],
        env={"PATH": f"{python.parent}:/usr/bin:/bin", "HOME": str(root / "home"),
             "XDG_DATA_HOME": str(root / "data"), "RAPTOR_DIR": str(REPO),
             "RAPTOR_CONFIG": str(config), "OLLAMA_HOST": "http://127.0.0.1:9",
             "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "_RAPTOR_TRUSTED": "1"},
        cwd=os.fspath(REPO), stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=timeout)
