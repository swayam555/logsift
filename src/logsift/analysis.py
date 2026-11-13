"""Deterministic analysis: everything here is computed, nothing is guessed.

The result ("digest") is what the LLM gets to explain. Keeping the evidence in
code means the summary can cite cluster IDs that the UI can link to, and the
report still works with no model at all.
"""
from __future__ import annotations

import math
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from .parsing import Event, SEVERITY, parse
from .templates import Clusterer

TIMEOUT_RX = re.compile(r"time(?:d)?\s?out|deadline exceeded|ETIMEDOUT|read timed out", re.I)
CONN_RX = re.compile(r"connection (?:refused|reset|closed|lost)|ECONNREFUSED|ECONNRESET|broken pipe|no route to host|unreachable", re.I)
OOM_RX = re.compile(r"out of memory|OutOfMemoryError|OOMKilled|oom-kill|Killed process|heap space|cannot allocate memory", re.I)
DISK_RX = re.compile(r"disk (?:usage|full|space)|no space left|ENOSPC|filesystem .* full|inode", re.I)
AUTH_RX = re.compile(r"unauthori[sz]ed|forbidden|permission denied|access denied|invalid (?:token|credentials|password)|authentication failed|-> 40[13]$|\b(?:HTTP|status|code)[ =:]*40[13]\b", re.I)
DB_RX = re.compile(r"deadlock|lock wait timeout|too many connections|connection pool|SQLSTATE|duplicate key|database|psql|mysql|mongo|redis", re.I)
RETRY_RX = re.compile(r"retry|retrying|reconnect(?:ing)?|backoff|attempt \d+", re.I)
DURATION_RX = re.compile(r"(\d+(?:\.\d+)?)\s?(ms|s|sec|seconds)\b")

SIGNALS = [
    ("timeouts", "Timeouts", TIMEOUT_RX), ("connectivity", "Connection failures", CONN_RX), ("memory", "Memory pressure", OOM_RX),
    ("disk", "Disk pressure", DISK_RX), ("auth", "Auth / permission failures", AUTH_RX), ("database", "Database trouble", DB_RX),
    ("retries", "Retries and reconnects", RETRY_RX),
]


def analyze_text(text: str, *, filename: str = "pasted.log") -> dict:
    return analyze_lines(text.splitlines(), filename=filename, size=len(text.encode("utf-8", "ignore")))


def analyze_lines(lines, *, filename: str = "log", size: int = 0) -> dict:
    clus = Clusterer()
    levels: Counter = Counter()
    formats: Counter = Counter()
    sources: Counter = Counter()
    per_minute: dict[str, Counter] = defaultdict(Counter)
    signals: dict[str, dict] = {k: {"key": k, "label": label, "count": 0, "clusters": Counter(), "firstLine": None} for k, label, _ in SIGNALS}
    http = {"status": Counter(), "paths5xx": Counter(), "slow": [], "total": 0}
    slow_ops: list[dict] = []
    events: list[dict] = []
    first_ts: datetime | None = None
    last_ts: datetime | None = None
    first_error: dict | None = None
    traces = 0
    n = 0

    for ev in parse(lines):
        n += 1
        c = clus.add(ev)
        levels[ev.level] += 1
        formats[ev.fmt] += 1
        if ev.source:
            sources[ev.source] += 1
        if ev.ts:
            first_ts = ev.ts if first_ts is None or ev.ts < first_ts else first_ts
            last_ts = ev.ts if last_ts is None or ev.ts > last_ts else last_ts
            per_minute[ev.ts.strftime("%Y-%m-%dT%H:%M")][ev.level] += 1
        if ev.has_trace:
            traces += 1
        if SEVERITY[ev.level] >= 4 and first_error is None:
            first_error = {"line": ev.line_no, "ts": ev.ts.isoformat() if ev.ts else None, "message": ev.message[:300], "cluster": c.id}
        text_all = ev.message + ("\n" + "\n".join(ev.extra_lines[:5]) if ev.extra_lines else "")
        if SEVERITY[ev.level] >= 3 or ev.fmt == "access":
            for key, _, rx in SIGNALS:
                if rx.search(text_all):
                    s = signals[key]
                    s["count"] += 1
                    s["clusters"][c.id] += 1
                    s["firstLine"] = s["firstLine"] or ev.line_no
        if ev.fmt == "access":
            http["total"] += 1
            st = ev.fields.get("status")
            http["status"][f"{st // 100}xx"] += 1
            if st >= 500:
                http["paths5xx"][f'{ev.fields["method"]} {ev.fields["path"]}'] += 1
            if ev.fields.get("rt") and ev.fields["rt"] >= 1.0:
                http["slow"].append({"line": ev.line_no, "path": ev.fields["path"], "seconds": ev.fields["rt"]})
        else:
            m = DURATION_RX.search(ev.message)
            if m:
                secs = float(m.group(1)) / (1000 if m.group(2) == "ms" else 1)
                if secs >= 1.0:
                    slow_ops.append({"line": ev.line_no, "seconds": round(secs, 3), "message": ev.message[:200], "cluster": c.id})
        ev_dict = ev.to_dict()
        ev_dict["cluster"] = c.id
        events.append(ev_dict)

    ranked = clus.ranked()
    timeline = _timeline(per_minute, first_ts, last_ts)
    spikes = _spikes(timeline)
    errors = levels["ERROR"] + levels["FATAL"]
    sig_list = []
    for s in signals.values():
        if s["count"]:
            s["clusters"] = [cid for cid, _ in s["clusters"].most_common(5)]
            sig_list.append(s)
    sig_list.sort(key=lambda s: -s["count"])

    digest = {
        "file": {"name": filename, "bytes": size, "lines": max((e["line"] for e in events), default=0), "events": n, "formats": dict(formats)},
        "window": {"start": first_ts.isoformat() if first_ts else None, "end": last_ts.isoformat() if last_ts else None,
                   "seconds": int((last_ts - first_ts).total_seconds()) if first_ts and last_ts else None},
        "levels": {k: levels.get(k, 0) for k in ("FATAL", "ERROR", "WARN", "INFO", "DEBUG", "TRACE")},
        "errorRate": round(errors / n, 4) if n else 0,
        "health": _health(levels, n, spikes),
        "firstError": first_error,
        "clusters": [c.to_dict() for c in ranked],
        "signals": sig_list,
        "spikes": spikes,
        "timeline": timeline,
        "sources": [{"name": k, "count": v} for k, v in sources.most_common(12)],
        "stackTraces": traces,
        "slowOps": _slowest_per_cluster(slow_ops),
        "http": None if not http["total"] else {
            "total": http["total"], "status": dict(sorted(http["status"].items())),
            "top5xx": [{"route": k, "count": v} for k, v in http["paths5xx"].most_common(8)],
            "slow": sorted(http["slow"], key=lambda x: -x["seconds"])[:10],
        },
    }
    digest["findings"] = rule_findings(digest)
    return {"digest": digest, "events": events}


def _timeline(per_minute: dict[str, Counter], start: datetime | None, end: datetime | None) -> dict:
    if not per_minute or not start or not end:
        return {"bucket": None, "points": []}
    span = (end - start).total_seconds()
    # pick a bucket so the chart has at most ~120 bars
    bucket_min = max(1, math.ceil(span / 60 / 120))
    agg: dict[str, Counter] = defaultdict(Counter)
    for minute, c in per_minute.items():
        t = datetime.fromisoformat(minute)
        b = t - timedelta(minutes=(t.minute + t.hour * 60) % bucket_min)
        agg[b.strftime("%Y-%m-%dT%H:%M")].update(c)
    cur = datetime.fromisoformat(min(agg)); last = datetime.fromisoformat(max(agg))
    points = []
    while cur <= last and len(points) < 2000:
        k = cur.strftime("%Y-%m-%dT%H:%M")
        c = agg.get(k, Counter())
        points.append({"t": k, "error": c["ERROR"] + c["FATAL"], "warn": c["WARN"], "info": c["INFO"] + c["DEBUG"] + c["TRACE"]})
        cur += timedelta(minutes=bucket_min)
    return {"bucket": bucket_min, "points": points}


def _slowest_per_cluster(ops: list[dict], limit: int = 10) -> list[dict]:
    """One row per message group (its slowest occurrence), with how often it was slow."""
    best: dict[str, dict] = {}
    for o in ops:
        b = best.get(o["cluster"])
        if b is None:
            best[o["cluster"]] = {**o, "occurrences": 1}
        else:
            b["occurrences"] += 1
            if o["seconds"] > b["seconds"]:
                b.update(line=o["line"], seconds=o["seconds"], message=o["message"])
    return sorted(best.values(), key=lambda x: -x["seconds"])[:limit]


def _spikes(timeline: dict, window: int = 10) -> list[dict]:
    """Error bursts. Each bucket is compared with the buckets *before* it (rolling
    baseline), so both a short burst and a step change ("errors start at 09:17 and
    never stop") are caught at their onset. Consecutive flagged buckets become one
    episode with a start, an end and a peak."""
    pts = timeline.get("points") or []
    if len(pts) < 4:
        return []
    episodes: list[dict] = []
    prev_flag = False
    for i, p in enumerate(pts):
        e = p["error"]
        prior = [q["error"] for q in pts[max(0, i - window):i]]
        flag = False
        if len(prior) >= 3 and e >= 3:
            mean = statistics.fmean(prior)
            sd = max(statistics.pstdev(prior), 1.0)
            z = (e - mean) / sd
            flag = z >= 3 and e >= 2 * mean
        if flag and prev_flag and episodes:
            ep = episodes[-1]
            ep["until"] = p["t"]
            if e > ep["errors"]:
                ep["errors"], ep["peak"] = e, p["t"]
        elif flag:
            episodes.append({"t": p["t"], "until": p["t"], "peak": p["t"], "errors": e, "z": round(z, 1), "baseline": round(mean, 2)})
        prev_flag = flag
    episodes.sort(key=lambda x: -x["z"])
    return sorted(episodes[:10], key=lambda x: x["t"])


def _health(levels: Counter, n: int, spikes: list) -> str:
    if not n:
        return "empty"
    errors = levels["ERROR"] + levels["FATAL"]
    # A ratio alone is noise for tiny logs (1 error in 4 lines is 25%): ask for a handful of errors too.
    if levels["FATAL"] or (errors >= 5 and errors / n > 0.15) or len(spikes) >= 2:
        return "critical"
    if errors or levels["WARN"] / n > 0.1:
        return "degraded"
    return "healthy"


def rule_findings(d: dict) -> list[dict]:
    """Plain, verifiable observations. Used as-is without an LLM, and given to the LLM as facts."""
    out: list[dict] = []
    lv = d["levels"]
    errs = lv["ERROR"] + lv["FATAL"]
    top_err = [c for c in d["clusters"] if c["level"] in ("ERROR", "FATAL")][:3]
    if lv["FATAL"]:
        c = next(c for c in d["clusters"] if c["levels"].get("FATAL"))
        out.append({"severity": "critical", "title": f"{lv['FATAL']} fatal event(s)", "detail": c["template"], "clusters": [c["id"]], "line": c["firstLine"]})
    if top_err:
        c = top_err[0]
        share = round(100 * c["count"] / max(1, errs))
        out.append({"severity": "high", "title": f"Most frequent error: {c['count']}× ({share}% of errors)", "detail": c["template"], "clusters": [c["id"]], "line": c["firstLine"]})
    for s in d["signals"][:4]:
        sev = "high" if s["key"] in ("memory", "disk", "connectivity") else "medium"
        out.append({"severity": sev, "title": f"{s['label']}: {s['count']} event(s)", "detail": f"first at line {s['firstLine']}", "clusters": s["clusters"], "line": s["firstLine"]})
    for sp in d["spikes"][:2]:
        out.append({"severity": "high", "title": f"Error spike at {sp['t'].replace('T', ' ')}", "detail": f"{sp['errors']} errors vs a baseline of {sp['baseline']} per bucket", "clusters": [], "line": None})
    if d["firstError"]:
        fe = d["firstError"]
        out.append({"severity": "info", "title": "First error", "detail": fe["message"], "clusters": [fe["cluster"]], "line": fe["line"]})
    if d["http"] and d["http"]["top5xx"]:
        r = d["http"]["top5xx"][0]
        out.append({"severity": "high", "title": f"{r['route']} returned 5xx {r['count']}×", "detail": "most failing route in the access log", "clusters": [], "line": None})
    if d["slowOps"]:
        s = d["slowOps"][0]
        out.append({"severity": "medium", "title": f"Slowest operation took {s['seconds']}s", "detail": s["message"], "clusters": [s["cluster"]], "line": s["line"]})
    if not errs and not lv["WARN"]:
        out.append({"severity": "info", "title": "No warnings or errors", "detail": "Everything in this log is INFO or below.", "clusters": [], "line": None})
    return out


def digest_for_llm(d: dict, max_clusters: int = 25) -> dict:
    """A compact copy of the digest that fits comfortably in a small model's context."""
    keep = [c for c in d["clusters"] if c["level"] in ("FATAL", "ERROR", "WARN")][:max_clusters]
    if len(keep) < 8:
        keep += [c for c in d["clusters"] if c not in keep][: 8 - len(keep)]
    return {
        "file": d["file"], "window": d["window"], "levels": d["levels"], "health": d["health"], "firstError": d["firstError"],
        "signals": [{k: s[k] for k in ("label", "count", "clusters", "firstLine")} for s in d["signals"]],
        "spikes": d["spikes"], "http": d["http"], "slowOps": d["slowOps"][:5], "sources": d["sources"][:8],
        "clusters": [{"id": c["id"], "level": c["level"], "count": c["count"], "template": c["template"][:240], "sources": list(c["sources"])[:3],
                      "firstLine": c["firstLine"], "firstSeen": c["firstSeen"], "lastSeen": c["lastSeen"], "sample": c["samples"][0]["message"][:240] if c["samples"] else None,
                      "trace": (c["trace"] or [])[:6]} for c in keep],
        "facts": [{k: f[k] for k in ("severity", "title", "detail")} for f in d["findings"]],
    }
