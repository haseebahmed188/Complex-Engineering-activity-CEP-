"""IE-475 CEP test harness: lightweight analytic digital twin (NOT SUMO).

A 10x10 signalised grid (100 junctions). Compares B0 / B1 / FULL on the
50-scenario golden set. Every random draw is seeded, so runs are reproducible.
Use it to explore trade-offs quickly; confirm final numbers in SUMO/TraCI.
"""
import hashlib, heapq, hmac, json, math, random, statistics, time

N, SP, V_FF = 10, 300.0, 13.9           # grid size, block length (m), free-flow speed (m/s)
CYCLE, G_NS, EW0, EW1 = 90.0, 43.0, 45.0, 88.0
T_CLEAR = 8.0                           # yellow + all-red + min-green guard before a grant
CATS = {"S1": 15, "S2": 12, "S3": 10, "S4": 8, "S5": 5}
PRESETS = {
    "B0":   dict(routing="static",   preempt="none",       replan=False, arb=False, sec=False),
    "B1":   dict(routing="snapshot", preempt="reactive",   replan=True,  arb=False, sec=False),
    "FULL": dict(routing="td",       preempt="predictive", replan=True,  arb=True,  sec=True),
}


def ekey(a, b): return (a, b) if a < b else (b, a)
def hops(a, b): return abs(a // N - b // N) + abs(a % N - b % N)
def axis(a, b): return "NS" if a // N != b // N else "EW"
def pct(xs, q):
    if not xs: return None
    s = sorted(xs); return s[min(len(s) - 1, int(math.ceil(q / 100 * len(s))) - 1)]


def nbrs(n):
    i, j = divmod(n, N); out = []
    if i > 0: out.append(n - N)
    if i < N - 1: out.append(n + N)
    if j > 0: out.append(n - 1)
    if j < N - 1: out.append(n + 1)
    return out


class World:
    def __init__(s, key):
        s.key = key; r = random.Random("w" + key)
        s.off = [r.uniform(0, CYCLE) for _ in range(N * N)]
        s.cong, s.ph, s.noise, s.risk, s.surge = {}, {}, {}, {}, {}
        art = (2, 5, 8)
        for a in range(N * N):
            for b in nbrs(a):
                e = ekey(a, b)
                if e in s.cong: continue
                arterial = (a // N == b // N and a // N in art) or (a % N == b % N and a % N in art)
                s.cong[e] = r.uniform(0.8, 1.0) if arterial else r.uniform(0.45, 0.9)
                s.ph[e] = r.uniform(0, 6.28); s.noise[e] = max(0.8, r.gauss(1.0, 0.07))
                s.risk[e] = 1 if r.random() < 0.1 else 0

    def f(s, e, t):  # time-dependent speed factor (FIFO-safe: slow sinusoidal variation)
        return min(1.2, s.cong[e] * s.surge.get(e, 1.0) * (1 - 0.2 * math.sin(2 * math.pi * t / 600 + s.ph[e])))


def wait_green(w, node, ax, t):
    p = (t + w.off[node]) % CYCLE
    if ax == "NS": return 0.0 if p < G_NS else CYCLE - p
    if EW0 <= p < EW1: return 0.0
    return EW0 - p if p < EW0 else EW0 + CYCLE - p


def route(w, src, dst, t0, mode, lam_r=1.0, avoid=(), astar=False):
    """Time-dependent Dijkstra / A*. Returns (path, expansions, cost)."""
    def cost(a, b, tau):
        e = ekey(a, b)
        if mode == "static": return SP / V_FF
        if mode == "snapshot": return SP / (V_FF * w.f(e, t0))
        fe = w.f(e, tau)   # Eq.(1): L/v + w_s*d_sig(residual after preemption) + w_c*rho + lam_r*risk
        return SP / (V_FF * fe) + 2.0 + 6 * max(0, 1 - fe) + lam_r * 8 * w.risk[e]
    hmin = SP / (V_FF * 1.2)   # admissible: best possible edge time
    h = (lambda n: hops(n, dst) * hmin) if astar else (lambda n: 0.0)
    g, prev, pq, done, exp = {src: 0.0}, {}, [(h(src), src)], set(), 0
    while pq:
        _, n = heapq.heappop(pq)
        if n in done: continue
        done.add(n); exp += 1
        if n == dst: break
        for m in nbrs(n):
            if ekey(n, m) in avoid: continue
            ng = g[n] + cost(n, m, t0 + g[n])
            if ng < g.get(m, 1e18): g[m] = ng; prev[m] = n; heapq.heappush(pq, (ng + h(m), m))
    path = [dst]
    while path[-1] != src: path.append(prev[path[-1]])
    return path[::-1], exp, g[dst]


def predict(w, path, t0):
    t, out = t0, [t0]
    for a, b in zip(path, path[1:]):
        t += SP / (V_FF * w.f(ekey(a, b), t)); out.append(t)
    return out


class Verifier:
    """HMAC-signed preemption requests + hash-chained (tamper-evident) audit log."""
    def __init__(s, secret): s.secret, s.seen, s.chain, s.prev, s.last, s.n = secret, set(), [], "0" * 16, None, 0
    def sign(s, vid, node, ts, nonce): return hmac.new(s.secret, f"{vid}|{node}|{ts:.1f}|{nonce}".encode(), hashlib.sha256).hexdigest()
    def make(s, vid, node, ts):
        s.n += 1; nonce = f"{vid}-{s.n}"
        return dict(vid=vid, node=node, ts=ts, nonce=nonce, seen_by_detector=True, sig=s.sign(vid, node, ts, nonce))
    def spoof(s, kind, node, now):
        if kind == "replay":
            if s.last is None: s.verify(s.make("EV-legit", node, now - 1), now - 1)
            return dict(s.last)
        m = s.make("EV-fake", node, now)
        if kind == "unsigned": m["sig"] = None
        elif kind == "expired": m["ts"] = now - 60; m["sig"] = s.sign(m["vid"], node, m["ts"], m["nonce"])
        elif kind == "position": m["seen_by_detector"] = False
        return m
    def verify(s, m, now):
        if not m.get("sig"): r = "unsigned"
        elif not hmac.compare_digest(m["sig"], s.sign(m["vid"], m["node"], m["ts"], m["nonce"])): r = "bad_signature"
        elif abs(now - m["ts"]) > 5: r = "expired"
        elif m["nonce"] in s.seen: r = "replay"
        elif not m["seen_by_detector"]: r = "no_detector_evidence"
        else: r = None
        rec = {"now": round(now, 1), "vid": m["vid"], "node": m["node"], "verdict": "accept" if r is None else "reject:" + r}
        h = hashlib.sha256((s.prev + json.dumps(rec, sort_keys=True)).encode()).hexdigest()[:16]
        s.chain.append({**rec, "hash": h}); s.prev = h
        if r is None: s.seen.add(m["nonce"]); s.last = m
        return r is None, r or "ok"


def reserve(ctx, node, ax, t_pass, hold, vid, arb):
    """Reserve a green window at a junction; arbitrate (or count a conflict) against other axes."""
    res = ctx["resv"].setdefault(node, []); extra = 0.0
    for _ in range(6):
        lo, hi = t_pass + extra - 3, t_pass + extra + hold / 2
        hit = [r for r in res if r["ax"] != ax and lo < r["hi"] + 6 and hi + 6 > r["lo"]]
        if not hit: break
        if not arb: ctx["conf"] += 1; break
        extra = max(r["hi"] for r in hit) + 6 - (t_pass - 3)
        ctx["events"].append(dict(t=round(t_pass, 1), agent="arbiter", action="defer", vehicle=vid, node=node,
                                  yields_to=[r["vid"] for r in hit], extra_wait_s=round(extra, 1)))
    res.append(dict(ax=ax, lo=t_pass + extra - 3, hi=t_pass + extra + hold / 2, vid=vid))
    return extra


def run_vehicle(w, cfg, ctx, v):
    ev, hold, lead, rng = ctx["events"], ctx["hold"], ctx["lead"], ctx["rng"]; mode = cfg["routing"]; vid = v["id"]

    def plan(a, b, t, avoid=()):
        t_ = time.perf_counter(); p, ex, c = route(w, a, b, t, mode, ctx["lam_r"], avoid, astar=(mode == "td"))
        return p, ex, c, (time.perf_counter() - t_) * 1000
    legs = [v["src"]] + ([v["via"]] if v.get("via") is not None else []) + [v["dst"]]
    path, exps, lat = [v["src"]], 0, 0.0
    for a, b in zip(legs, legs[1:]):
        p, ex, c, ms = plan(a, b, v["t0"]); path += p[1:]; exps += ex; lat += ms
    pred0 = predict(w, path, v["t0"]); pmap = {n: pred0[i] for i, n in enumerate(path)}
    info = dict(t=round(v["t0"], 1), agent="planner", action="route_planned", vehicle=vid, algo="A*" if mode == "td" else "Dijkstra",
                cost_model=mode, junctions=len(path), expanded=exps, latency_ms=round(lat, 3), eta_s=round(pred0[-1] - v["t0"], 1))
    if mode == "td":
        sig = 0.07 * math.sqrt(sum((b - a) ** 2 for a, b in zip(pred0, pred0[1:])))
        alts = []
        for frac in (0.5, 0.25):
            k = max(0, min(len(path) - 2, int(len(path) * frac)))
            try:
                ap, _, _ = route(w, path[0], path[-1], v["t0"], mode, ctx["lam_r"], {ekey(path[k], path[k + 1])}, True)
                pa = predict(w, ap, v["t0"]); alts.append(dict(junctions=len(ap), eta_s=round(pa[-1] - v["t0"], 1)))
            except KeyError: pass
        info.update(eta_ci95_s=round(1.96 * sig, 1), alternatives=alts)
    ev.append(info)
    t, i, tl, waits, stops, arr, msgs = v["t0"], 0, [(v["t0"], path[0])], [], 0, {}, 0
    while i < len(path) - 1:
        cur, nxt = path[i], path[i + 1]; e = ekey(cur, nxt)
        if ctx["blocked"] == e and vid not in ctx["seen"]:
            ctx["seen"].add(vid)
            if cfg["replan"]:
                np_, ex, c, ms = plan(cur, path[-1], t, {e}); path = path[:i] + np_; nxt = path[i + 1]; e = ekey(cur, nxt)
                ctx["replan_ms"].append(ms)
                ev.append(dict(t=round(t, 1), agent="planner", action="replan", vehicle=vid, reason="edge_closed", at=cur, latency_ms=round(ms, 3)))
            else:
                t += 90; stops += 1; tl.append((t, cur)); waits.append(dict(node=cur, t=round(t, 1), wait=90, kind="blocked"))
                ev.append(dict(t=round(t, 1), agent="vehicle", action="blocked_wait", vehicle=vid, at=cur, wait_s=90))
        dep = t; t += SP / (V_FF * w.f(e, t) * w.noise[e]); tl.append((t, nxt)); i += 1; arr[nxt] = t
        if nxt == path[-1]: break
        ax = axis(cur, nxt); nw = wait_green(w, nxt, ax, t); wait, kind, extra = nw, "signal", 0.0
        pre = cfg["preempt"]
        if pre == "reactive" and nw > 0 and nxt not in ctx["det"]:
            t_ = time.perf_counter(); wait, kind = min(nw, T_CLEAR), "reactive_grant"; ctx["att"] += 1; ctx["suc"] += 1; msgs += 1
            ctx["trunc"].append(T_CLEAR + 6); extra = reserve(ctx, nxt, ax, t + wait, 6, vid, False)
            ctx["dec_ms"].append((time.perf_counter() - t_) * 1000)
        elif pre == "predictive":
            tp = dep + SP / (V_FF * w.f(e, dep)) + rng.gauss(0, ctx["gps"])
            nwp = wait_green(w, nxt, ax, tp)
            if nxt in ctx["comm"]:
                kind = "failsafe_normal_timing"; ctx["fs"] += 1
                ev.append(dict(t=round(t, 1), agent="safety", action="failsafe", vehicle=vid, node=nxt, reason="comm_loss"))
            elif nwp > 0:
                t_ = time.perf_counter(); now = tp - lead; msgs += 1; ctx["att"] += 1; ok, why = True, "no_auth"
                if cfg["sec"]:
                    ok, why = ctx["ver"].verify(ctx["ver"].make(vid, nxt, now), now)
                if ok:
                    if lead < T_CLEAR: wait = min(nw, T_CLEAR - lead); kind = "late_request"
                    elif abs(t - tp) <= hold / 2: wait, kind = 0.0, "green_wave"
                    else: wait, kind = min(nw, T_CLEAR), "window_missed"
                    ctx["trunc"].append(hold + T_CLEAR)
                    if wait <= 2: ctx["suc"] += 1
                    extra = reserve(ctx, nxt, ax, t + wait, hold, vid, cfg["arb"])
                ctx["dec_ms"].append((time.perf_counter() - t_) * 1000)
                ev.append(dict(t=round(now, 1), agent="router", action="preempt_request", vehicle=vid, node=nxt, predicted_arrival=round(tp, 1),
                               actual_arrival=round(t, 1), auth=why, outcome=kind, wait_s=round(wait + extra, 1)))
        tot = wait + extra
        if tot > 2: stops += 1
        if tot > 0: t += tot; tl.append((t, nxt)); waits.append(dict(node=nxt, t=round(t, 1), wait=round(tot, 1), kind=kind))
    errs = [(abs(pmap[n] - a), abs(pmap[n] - a) / max(a - v["t0"], 1)) for n, a in arr.items() if n in pmap and pmap[n] - v["t0"] <= 300]
    return dict(id=vid, sev=v["sev"], path=path, timeline=[(round(a, 2), b) for a, b in tl], waits=waits, tt=t - v["t0"], stops=stops,
                eta_abs=[x[0] for x in errs], eta_pct=[x[1] for x in errs], msgs=msgs)


def build(cat, k, seed):
    key = f"{cat}-{k}-{seed}"; r = random.Random(key); w = World(key)
    ex = dict(blocked=None, comm=set(), det=set(), gps=3.0, spoofs=[], s5=None); vehs = []
    def od():
        while True:
            a, b = r.randrange(N * N), r.randrange(N * N)
            if 8 <= hops(a, b) <= 12: return a, b
    if cat in ("S1", "S3", "S4"):
        a, b = od(); vehs.append(dict(id="EV1", src=a, dst=b, t0=r.uniform(0, 60), sev=3))
        if cat == "S3":
            p, _, _ = route(w, a, b, 0, "static"); m = max(1, int(len(p) * 0.4)); ex["blocked"] = ekey(p[m], p[m + 1])
            for n in ex["blocked"]:
                for nb in nbrs(n):
                    for nb2 in nbrs(nb): w.surge[ekey(nb, nb2)] = 0.7
        if cat == "S4":
            allnodes = list(range(N * N)); ex["comm"] = set(r.sample(allnodes, 30)); ex["det"] = set(r.sample(allnodes, 15)); ex["gps"] = 9.0
            ex["spoofs"] = [dict(kind=kd, node=r.randrange(N * N), t=vehs[0]["t0"] + 30 + 20 * j) for j, kd in enumerate(["unsigned", "replay", "expired", "position"])]
    elif cat == "S2":
        c = r.choice([(4, 4), (4, 5), (5, 4), (5, 5)]); C = c[0] * N + c[1]
        specs = [(C - 4, C + 4), (C - 4 * N, C + 4 * N), (C + 4, C - 4)][: r.choice([2, 3])]
        for j, (a, b) in enumerate(specs):
            vehs.append(dict(id=f"EV{j + 1}", src=a, dst=b, via=C, t0=r.uniform(0, 8), sev=r.randint(1, 3)))
    else:
        ex["s5"] = r.choice(["area", "cred"])
    return w, vehs, ex


def run_config(w, vehs, ex, name, cfg, P):
    ctx = dict(rng=random.Random(f"{w.key}-{name}"), events=[], resv={}, blocked=ex["blocked"], seen=set(), lead=P["lead"], hold=P["hold"],
               lam_r=P["lam_r"], gps=ex["gps"], comm=ex["comm"], det=ex["det"], replan_ms=[], dec_ms=[], trunc=[], att=0, suc=0, conf=0,
               fs=0, spoof_acc=0, ver=Verifier(b"k-" + w.key.encode()))
    out = dict(cat=w.key.split("-")[0], tt=None, stops=None, att=0, suc=0, conf=0, spoof_total=len(ex["spoofs"]), spoof_acc=0, refused=None,
               cross=0.0, thr=100.0, dec_ms=[], replan_ms=[], eta_abs=[], eta_pct=[], msgs_pm=None, vehicles=[], events=ctx["events"])
    if ex["s5"]:
        k = ex["s5"]; out["refused"] = False if name == "B0" else (k == "area" or (k == "cred" and cfg["sec"]))
        ctx["events"].append(dict(t=0, agent="planner", action="request_screened", kind=k, refused=out["refused"]))
        return out
    for sp in ex["spoofs"]:
        if cfg["preempt"] == "none": continue
        t_ = time.perf_counter(); ok, why = True, "no_auth"
        if cfg["sec"]: ok, why = ctx["ver"].verify(ctx["ver"].spoof(sp["kind"], sp["node"], sp["t"]), sp["t"])
        if ok: ctx["spoof_acc"] += 1; ctx["trunc"].append(ctx["hold"] + T_CLEAR)
        ctx["dec_ms"].append((time.perf_counter() - t_) * 1000)
        ctx["events"].append(dict(t=round(sp["t"], 1), agent="security", action="spoof_attempt", kind=sp["kind"], node=sp["node"], accepted=ok, reason=why))
    res = [run_vehicle(w, cfg, ctx, v) for v in sorted(vehs, key=lambda v: (-v["sev"], v["t0"]))]
    jn = max(1, sum(len(r["path"]) - 2 for r in res))
    out.update(tt=statistics.mean(r["tt"] for r in res), stops=statistics.mean(r["stops"] for r in res), att=ctx["att"], suc=ctx["suc"],
               conf=ctx["conf"], spoof_acc=ctx["spoof_acc"], cross=100 * 0.4 * sum(ctx["trunc"]) / ((CYCLE / 2) * jn), dec_ms=ctx["dec_ms"],
               replan_ms=ctx["replan_ms"], eta_abs=[x for r in res for x in r["eta_abs"]], eta_pct=[x for r in res for x in r["eta_pct"]],
               vehicles=res, failsafe=ctx["fs"], audit_tail=ctx["ver"].chain[-3:])
    out["thr"] = max(0.0, 100 - 0.35 * out["cross"])
    out["msgs_pm"] = sum(r["msgs"] for r in res) / max(1e-9, sum(r["tt"] for r in res) / 60)
    return out


def cfg_list(P):
    c = dict(PRESETS)
    if P.get("ablate"):
        f = P["ablate"]  # dict of booleans: coord, replan, arb, sec
        c["ABL"] = dict(routing="td", preempt="predictive" if f.get("coord", True) else "reactive", replan=f.get("replan", True),
                        arb=f.get("arb", True), sec=f.get("sec", True))
    return c


def defaults(P):
    P = dict(P or {}); P.setdefault("lead", 12.0); P.setdefault("hold", 16.0); P.setdefault("lam_r", 1.0); return P


def scenario_detail(cat, k, seed, P):
    P = defaults(P); w, vehs, ex = build(cat, k, seed); out = {}
    for name, cfg in cfg_list(P).items():
        r = run_config(w, vehs, ex, name, cfg, P)
        out[name] = {kk: vv for kk, vv in r.items() if kk not in ("dec_ms", "replan_ms", "eta_abs", "eta_pct")}
        out[name]["dec_p95_ms"] = pct(r["dec_ms"], 95); out[name]["replan_max_ms"] = max(r["replan_ms"]) if r["replan_ms"] else None
        out[name]["eta_mae"] = statistics.mean(r["eta_abs"]) if r["eta_abs"] else None
        out[name]["eta_mape"] = 100 * statistics.mean(r["eta_pct"]) if r["eta_pct"] else None
        out[name]["succ_rate"] = r["suc"] / r["att"] if r["att"] else None
    world = dict(n=N, off=w.off, cong=[[a, b, c] for (a, b), c in w.cong.items()], risk=[list(e) for e, v in w.risk.items() if v],
                 blocked=list(ex["blocked"]) if ex["blocked"] else None, comm=sorted(ex["comm"]), s5=ex["s5"], cycle=CYCLE, g_ns=G_NS, ew0=EW0, ew1=EW1)
    return dict(world=world, configs=out, params=P)


def mean_ci(xs):
    if not xs: return None, None
    m = statistics.mean(xs); return m, (1.96 * statistics.stdev(xs) / math.sqrt(len(xs)) if len(xs) > 1 else 0.0)


def wilcoxon(d):
    d = [x for x in d if abs(x) > 1e-12]; n = len(d)
    if n < 6: return None
    order = sorted(range(n), key=lambda i: abs(d[i])); ranks = [0.0] * n; i = 0
    while i < n:
        j = i
        while j + 1 < n and abs(d[order[j + 1]]) == abs(d[order[i]]): j += 1
        for q in range(i, j + 1): ranks[order[q]] = (i + j) / 2 + 1
        i = j + 1
    wp = sum(r for r, x in zip(ranks, d) if x > 0); mu = n * (n + 1) / 4; sd = math.sqrt(n * (n + 1) * (2 * n + 1) / 24)
    z = (wp - mu) / sd; return dict(n=n, z=z, p=math.erfc(abs(z) / math.sqrt(2)))


def benchmark(seeds, P):
    P = defaults(P); cfgs = cfg_list(P); rows = []; t_ = time.time()
    for cat, cnt in CATS.items():
        for k in range(cnt):
            for sd in range(seeds):
                w, vehs, ex = build(cat, k, sd)
                for name, cfg in cfgs.items():
                    r = run_config(w, vehs, ex, name, cfg, P); r.update(cfgn=name, k=k, seed=sd); r.pop("vehicles"); r.pop("events"); rows.append(r)
    base = {(r["cat"], r["k"], r["seed"]): r for r in rows if r["cfgn"] == "B0" and r["tt"] is not None}
    stats = {}
    for name in cfgs:
        R = [r for r in rows if r["cfgn"] == name]; T = [r for r in R if r["tt"] is not None]
        red = [100 * (base[(r["cat"], r["k"], r["seed"])]["tt"] - r["tt"]) / base[(r["cat"], r["k"], r["seed"])]["tt"] for r in T]
        s0 = sum(base[(r["cat"], r["k"], r["seed"])]["stops"] for r in T); s1 = sum(r["stops"] for r in T)
        dec = [x for r in R for x in r["dec_ms"]]; s4 = [r for r in R if r["spoof_total"] and cfgs[name]["preempt"] != "none"]
        s5 = [r for r in R if r["refused"] is not None]; att = sum(r["att"] for r in R)
        m, ci = mean_ci([r["tt"] for r in T]); ea = [x for r in T for x in r["eta_abs"]]; ep = [x for r in T for x in r["eta_pct"]]
        stats[name] = dict(
            runs=len(R), tt_mean=m, tt_ci=ci, red_mean=statistics.mean(red), red_median=statistics.median(red),
            stops_red=100 * (s0 - s1) / s0 if s0 else None, succ=(sum(r["suc"] for r in R) / att if att else None),
            conflicts=sum(r["conf"] for r in R), spoof_rej=(100 * (1 - sum(r["spoof_acc"] for r in s4) / sum(r["spoof_total"] for r in s4)) if s4 else None),
            refusal_acc=100 * sum(1 for r in s5 if r["refused"]) / len(s5) if s5 else None,
            cross=statistics.mean(r["cross"] for r in T), thr=statistics.mean(r["thr"] for r in T),
            dec_p50=pct(dec, 50), dec_p95=pct(dec, 95), replan_max=max([x for r in R for x in r["replan_ms"]] or [0]),
            eta_mae=statistics.mean(ea) if ea else None, eta_mape=100 * statistics.mean(ep) if ep else None,
            msgs_pm=statistics.mean(r["msgs_pm"] for r in T if r["msgs_pm"]) if any(r["msgs_pm"] for r in T) else None,
            by_cat={c: statistics.mean(r["tt"] for r in T if r["cat"] == c) for c in CATS if c != "S5"})
    per = {}
    for r in rows:
        if r["tt"] is not None and r["cfgn"] in ("B1", "FULL"): per.setdefault((r["cat"], r["k"]), {}).setdefault(r["cfgn"], []).append(r["tt"])
    diffs = [statistics.mean(v["B1"]) - statistics.mean(v["FULL"]) for v in per.values() if "B1" in v and "FULL" in v]
    return dict(seeds=seeds, stats=stats, wilcoxon_full_vs_b1=wilcoxon(diffs), elapsed_s=round(time.time() - t_, 1), params=P)
