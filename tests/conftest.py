import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

os.environ["LOGSIFT_DB"] = ":memory:"
os.environ["LOGSIFT_LLM"] = "none"

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


class FakeModel(BaseHTTPRequestHandler):
    """Speaks just enough of the Ollama and OpenAI chat APIs."""
    reply: dict = {}
    calls: list = []
    mode = "ok"  # ok | garbage | error

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/tags":
            return self._send(200, {"models": [{"name": "mistral:latest"}]})
        self._send(404, {})

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeModel.calls.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": req})
        if FakeModel.mode == "error":
            return self._send(500, {"error": "boom"})
        content = "this is not json at all" if FakeModel.mode == "garbage" else "```json\n" + json.dumps(FakeModel.reply) + "\n```"
        if self.path == "/api/chat":
            return self._send(200, {"message": {"role": "assistant", "content": content}})
        if self.path.endswith("/chat/completions"):
            return self._send(200, {"choices": [{"message": {"role": "assistant", "content": content}}]})
        self._send(404, {})


@pytest.fixture
def fake_model():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    FakeModel.calls, FakeModel.mode = [], "ok"
    yield FakeModel, f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def sample():
    return lambda name: (SAMPLES / name).read_text()
