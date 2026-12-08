"""Localhost test & analysis server for the IE-475 CEP. Stdlib only (Python 3.9+).
Run:  python server.py   ->  http://localhost:8475
The Groq key is read from .env / environment and never sent to the browser."""
import json, os, sys, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sim

ROOT = Path(__file__).parent
for line in (ROOT / ".env").read_text().splitlines() if (ROOT / ".env").exists() else []:
    if "=" in line and not line.strip().startswith("#"):
        k, v = line.split("=", 1); os.environ.setdefault(k.strip(), v.strip().strip('"'))
MODEL = os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile")
SYSTEM = ("You are a technical reviewer for an undergraduate Complex Engineering Problem (IE-475, IIEE PCSIR Karachi): an Intelligent Emergency "
          "Vehicle Routing & Traffic Signal Preemption System. Targets: >=25% travel-time reduction, >=40% fewer stops, ETA MAE<=45 s and "
          "MAPE<=12%, preemption success>=95%, cross-traffic delay<=20%, throughput>=90%, zero conflicting greens, 100% spoof rejection, "
          "P95 decision latency<=300 ms. Baselines: B0 static+pre-timed, B1 dynamic routing+reactive stop-line preemption. Be concrete, cite the "
          "numbers given, say which subsystem explains each gain or failure, and note that the data come from a simplified analytic simulator, "
          "not SUMO. Never invent numbers that are not in the data. Keep answers under 350 words.")


def groq(question, context):
    key = os.environ.get("GROQ_API_KEY")
    if not key: return {"error": "GROQ_API_KEY missing. Add it to .env and restart."}
    body = {"model": MODEL, "temperature": 0.2, "max_tokens": 900,
            "messages": [{"role": "system", "content": SYSTEM},
                         {"role": "user", "content": f"DATA (JSON):\n{json.dumps(context)[:9000]}\n\nQUESTION: {question}"}]}
    req = urllib.request.Request("https://api.groq.com/openai/v1/chat/completions", json.dumps(body).encode(),
                                 {"Authorization": f"Bearer {key}", "Content-Type": "application/json", "User-Agent": "ie475-harness/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            d = json.load(r); return {"text": d["choices"][0]["message"]["content"], "model": MODEL, "tokens": d.get("usage", {}).get("total_tokens")}
    except urllib.error.HTTPError as e:
        return {"error": f"Groq HTTP {e.code}: {e.read().decode()[:300]}"}
    except Exception as e:
        return {"error": f"Groq request failed: {e}"}


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj, ctype="application/json"):
        b = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def do_GET(self):
        if self.path in ("/", "/index.html"): self._send(200, (ROOT / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif self.path == "/api/health": self._send(200, {"ok": True, "groq_configured": bool(os.environ.get("GROQ_API_KEY")), "model": MODEL})
        else: self._send(404, {"error": "not found"})

    def do_POST(self):
        try:
            d = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            if self.path == "/api/run":
                self._send(200, sim.scenario_detail(d.get("cat", "S1"), int(d.get("idx", 0)), int(d.get("seed", 0)), d.get("params")))
            elif self.path == "/api/benchmark":
                self._send(200, sim.benchmark(max(1, min(30, int(d.get("seeds", 5)))), d.get("params")))
            elif self.path == "/api/analyze":
                self._send(200, groq(d.get("question", ""), d.get("context", {})))
            else: self._send(404, {"error": "not found"})
        except Exception as e:
            self._send(500, {"error": f"{type(e).__name__}: {e}"})

    def log_message(self, *a): pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8475))
    print(f"IE-475 harness on http://localhost:{port}  (Groq key {'loaded' if os.environ.get('GROQ_API_KEY') else 'MISSING'})")
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
