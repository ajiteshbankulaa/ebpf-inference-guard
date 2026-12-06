from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import urllib.request

ROLE = os.environ.get("ROLE", "provider")
PORT = int(os.environ.get("PORT", "8081" if ROLE == "provider" else "8082"))
ORCHESTRATOR_URL = os.environ.get("ORCHESTRATOR_URL", "http://127.0.0.1:8090")


class AgentHandler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: dict):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self._send(200 if self.path == "/healthz" else 404, {"status": "ok", "role": ROLE})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        data = json.loads(raw or b"{}")
        if ROLE == "provider" and self.path == "/infer":
            if "FAIL" in str(data.get("prompt", "")):
                return self._send(500, {"error": "simulated provider failure"})
            return self._send(200, {"output": f"inference({data.get('model', 'llama3')}): ok"})
        if ROLE == "buyer" and self.path == "/buy":
            req = urllib.request.Request(f"{ORCHESTRATOR_URL}/v1/escrow/run", data=raw, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                return self._send(resp.status, json.loads(resp.read()))
        self._send(404, {"error": "not found"})


if __name__ == "__main__":
    print(f"Mock {ROLE} agent listening on :{PORT}")
    HTTPServer(("0.0.0.0", PORT), AgentHandler).serve_forever()
