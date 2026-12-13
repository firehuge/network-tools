"""Pure scheduling helpers (no DB): working-day math, cycle prevention and critical path (CPM) for finish-to-start links."""
import datetime as dt

def _d(s): return dt.date.fromisoformat(str(s)[:10])
def is_work(d): return d.weekday() < 5
def add_workdays(d, n):
    d = _d(d) if not isinstance(d, dt.date) else d
    step = 1 if n >= 0 else -1; n = abs(int(round(n)))
    while not is_work(d): d += dt.timedelta(days=1)
    while n:
        d += dt.timedelta(days=step)
        if is_work(d): n -= 1
    return d
def workdays_between(a, b):
    """Signed working days from a to b (0 when equal)."""
    a, b = _d(a), _d(b)
    if a == b: return 0
    s = 1 if b > a else -1; n = 0; d = a
    while d != b:
        d += dt.timedelta(days=s)
        if is_work(d): n += s
    return n
def duration(t):
    """Working-day duration (start..finish inclusive); milestones / gates = 0."""
    if (t.get("type") or "task") in ("milestone", "gate") or not (t.get("start") and t.get("finish")): return 0
    return max(workdays_between(t["start"], t["finish"]) + 1, 1)

def would_cycle(edges, pred, succ):
    """Return the loop path [succ ... pred, succ] if adding pred->succ creates a cycle (or a self link), else None."""
    if pred == succ: return [pred, succ]
    adj = {}
    for a, b in edges: adj.setdefault(a, []).append(b)
    stack, seen = [(succ, [succ])], set()
    while stack:
        n, path = stack.pop()
        if n == pred: return [pred] + path
        if n in seen: continue
        seen.add(n)
        for m in adj.get(n, []): stack.append((m, path + [m]))
    return None

def topo(ids, deps):
    ind = {i: 0 for i in ids}; adj = {i: [] for i in ids}
    for a, b, _l in deps:
        if a in ind and b in ind: adj[a].append(b); ind[b] += 1
    out = [i for i in ids if ind[i] == 0]; k = 0
    while k < len(out):
        for m in adj[out[k]]:
            ind[m] -= 1
            if ind[m] == 0: out.append(m)
        k += 1
    if len(out) != len(ids): raise ValueError("dependency cycle")
    return out

def schedule(tasks, deps):
    """CPM over leaf tasks. Dates stay authoritative: a task's own start is a start-no-earlier-than constraint.
    -> {task_id: {es, ef, ls, lf, float, critical, waiting}} in working-day offsets from the earliest start."""
    ts = {t["id"]: t for t in tasks if t.get("start")}
    if not ts: return {}
    deps = [(a, b, l or 0) for a, b, l in deps if a in ts and b in ts]
    p0 = min(_d(t["start"]) for t in ts.values())
    dur = {i: duration(t) for i, t in ts.items()}
    order = topo(list(ts), deps)
    preds = {i: [] for i in ts}; succs = {i: [] for i in ts}
    for a, b, l in deps: preds[b].append((a, l)); succs[a].append((b, l))
    es, ef = {}, {}
    for i in order:
        own = workdays_between(p0, ts[i]["start"])
        es[i] = max([own] + [ef[a] + l for a, l in preds[i]]); ef[i] = es[i] + dur[i]
    end = max(ef.values()); ls, lf = {}, {}
    for i in reversed(order):
        lf[i] = min([end] + [ls[b] - l for b, l in succs[i]]); ls[i] = lf[i] - dur[i]
    out = {}
    for i in ts:
        fl = ls[i] - es[i]
        waiting = any((tasks_by(tasks, a).get("status") or "") != "Done" for a, _l in preds[i])
        out[i] = {"es": es[i], "ef": ef[i], "ls": ls[i], "lf": lf[i], "float": fl, "critical": fl <= 0, "waiting": waiting}
    return out
def tasks_by(tasks, i): return next((t for t in tasks if t["id"] == i), {})

def reschedule(tasks, deps):
    """Shift successors so each starts after its predecessors finish (+ lag), keeping durations. -> {id: (start, finish)} changed only."""
    ts = {t["id"]: dict(t) for t in tasks if t.get("start") and t.get("finish")}
    deps = [(a, b, l or 0) for a, b, l in deps if a in ts and b in ts]
    moved = {}
    for i in topo(list(ts), deps):
        t = ts[i]; need = None
        for a, b, l in deps:
            if b == i:
                cand = add_workdays(ts[a]["finish"], 1 + l) if (ts[a].get("type") or "task") not in ("milestone", "gate") else add_workdays(ts[a]["finish"], l)
                need = cand if need is None or cand > need else need
        if need and need > _d(t["start"]):
            d = duration(t); t["start"] = need.isoformat(); t["finish"] = (add_workdays(need, d - 1) if d else need).isoformat(); moved[i] = (t["start"], t["finish"])
    return moved
