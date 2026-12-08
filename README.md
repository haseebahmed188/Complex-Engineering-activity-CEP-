# IE-475 Preemption Test Bench (localhost)

Test and analyse the Emergency Vehicle Routing & Signal Preemption CEP in the browser.

## Run
    python server.py          # Python 3.9+, no pip installs needed
    open http://localhost:8475

Windows: double-click `run.bat`. The Groq key lives in `.env` (git-ignored); `.env.example` shows the format.

## What it does
- **Run scenario**: pick S1-S5, scenario number, seed, lead time, hold window, lambda_r. Compares B0, B1 and FULL
  (plus an optional ablation config) on a 10x10 signalised grid (100 junctions) with map replay, KPI panel and JSON trace.
- **Benchmark**: all 50 scenarios (15/12/10/8/5) x N seeds x configs; mean +/- 95% CI, paired reduction vs B0,
  Wilcoxon FULL vs B1, pass/fail against the Table 3 targets, chart by category.
- **AI analyst (Groq)**: explains a run, checks the benchmark against targets, suggests next ablations.

## Files
- `sim.py`: time-dependent Dijkstra/A*, signal model, predictive preemption, priority arbitration with reservations,
  HMAC-signed requests with replay/expiry/position checks, hash-chained audit log, benchmark and statistics.
- `server.py`: stdlib HTTP server; `/api/run`, `/api/benchmark`, `/api/analyze`. The key never reaches the browser.
- `index.html`: dashboard.

## Limits (say this in your report)
This is a simplified analytic digital twin, not SUMO. Cross-traffic delay and throughput are modelled proxies,
and decision latency is the Python decision time only. Use it for fast exploration; the final numbers and the
>=10,000 intersection-hour safety claim should come from SUMO/TraCI runs. Rotate the Groq key after submission.
