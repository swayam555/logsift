"""Explain a digest in plain language.

Providers:
  ollama  — local model over http://localhost:11434 (nothing leaves the machine)
  openai  — any OpenAI-compatible endpoint (Groq, OpenAI, vLLM, LM Studio…)
  none    — deterministic narrative built from the rule findings

The model only sees the digest (templates, counts, a few samples), never the
whole file, and it must cite cluster IDs. Unknown IDs are dropped, so every
root cause in the UI links to real evidence.
"""
from __future__ import annotations

import json
import os
import re
import time

import httpx

from .analysis import digest_for_llm

SYSTEM = """You are an SRE reading a pre-processed log digest. Explain what happened.
Rules:
- Use only facts in the digest. If evidence is thin, say so and lower confidence.
- Every root cause must cite one or more cluster ids from the digest (8-char ids).
- Prefer causal chains: e.g. disk filling -> write failures -> request timeouts.
- Be concrete: name services, routes, error types, counts, times.
Reply with JSON only, no prose around it:
{"summary": "2-4 sentences",
 "rootCauses": [{"title": "...", "explanation": "...", "clusters": ["id"], "confidence": "high|medium|low"}],
 "warnings": ["..."],
 "recommendations": ["concrete next step", "..."]}"""


def config() -> dict:
    provider = os.getenv("LOGSIFT_LLM", "auto").lower()
    if provider == "auto":
        provider = "openai" if os.getenv("LOGSIFT_API_KEY") or os.getenv("GROQ_API_KEY") else "ollama"
    return {
        "provider": provider,
        "ollama_url": os.getenv("OLLAMA_URL", "http://localhost:11434"),
        "ollama_model": os.getenv("OLLAMA_MODEL", "mistral"),
        "base_url": os.getenv("LOGSIFT_BASE_URL", "https://api.groq.com/openai/v1"),
        "api_key": os.getenv("LOGSIFT_API_KEY") or os.getenv("GROQ_API_KEY"),
        "model": os.getenv("LOGSIFT_MODEL", "llama-3.3-70b-versatile"),
        "timeout": float(os.getenv("LOGSIFT_LLM_TIMEOUT", "90")),
    }


def status() -> dict:
    c = config()
    if c["provider"] == "none":
        return {"provider": "none", "available": False, "model": None}
    if c["provider"] == "ollama":
        try:
            r = httpx.get(f"{c['ollama_url']}/api/tags", timeout=2)
            models = [m["name"] for m in r.json().get("models", [])]
            ok = any(m.split(":")[0] == c["ollama_model"].split(":")[0] for m in models)
            return {"provider": "ollama", "available": ok, "model": c["ollama_model"], "installed": models, "hint": None if ok else f"ollama pull {c['ollama_model']}"}
        except Exception:
            return {"provider": "ollama", "available": False, "model": c["ollama_model"], "hint": "Start Ollama (ollama serve) or set LOGSIFT_LLM=openai with LOGSIFT_API_KEY"}
    return {"provider": "openai", "available": bool(c["api_key"]), "model": c["model"], "baseUrl": c["base_url"], "hint": None if c["api_key"] else "Set LOGSIFT_API_KEY (e.g. a Groq key)"}


def _extract_json(text: str) -> dict:
    text = text.strip()
    text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.M).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.S)
        if m:
            return json.loads(m.group(0))
        raise


def _call(c: dict, digest: dict) -> tuple[str, str]:
    user = "Log digest:\n" + json.dumps(digest, ensure_ascii=False, default=str)
    if c["provider"] == "ollama":
        r = httpx.post(f"{c['ollama_url']}/api/chat", timeout=c["timeout"], json={
            "model": c["ollama_model"], "stream": False, "format": "json", "options": {"temperature": 0.2},
            "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}],
        })
        r.raise_for_status()
        return r.json()["message"]["content"], c["ollama_model"]
    r = httpx.post(f"{c['base_url'].rstrip('/')}/chat/completions", timeout=c["timeout"],
                   headers={"Authorization": f"Bearer {c['api_key']}"},
                   json={"model": c["model"], "temperature": 0.2, "response_format": {"type": "json_object"},
                         "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]})
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"], c["model"]


def explain(digest: dict) -> dict:
    c = config()
    st = status()
    compact = digest_for_llm(digest)
    known = {cl["id"] for cl in digest["clusters"]}
    if st["available"]:
        t0 = time.monotonic()
        try:
            raw, model = _call(c, compact)
            out = _extract_json(raw)
            causes = []
            for rc in out.get("rootCauses") or []:
                ids = [i for i in (rc.get("clusters") or []) if i in known]
                causes.append({"title": str(rc.get("title", ""))[:200], "explanation": str(rc.get("explanation", ""))[:1200],
                               "clusters": ids, "confidence": rc.get("confidence") if rc.get("confidence") in ("high", "medium", "low") else "low",
                               "grounded": bool(ids)})
            return {
                "source": "llm", "provider": c["provider"], "model": model, "latencyMs": int((time.monotonic() - t0) * 1000),
                "summary": str(out.get("summary", "")).strip()[:2000],
                "rootCauses": causes[:6],
                "warnings": [str(w)[:400] for w in (out.get("warnings") or [])][:8],
                "recommendations": [str(w)[:400] for w in (out.get("recommendations") or [])][:8],
            }
        except Exception as e:  # model down, bad JSON, timeout: fall back, but say why
            fb = narrative(digest)
            fb["note"] = f"LLM call failed ({type(e).__name__}: {str(e)[:160]}). Showing the rule-based summary."
            return fb
    fb = narrative(digest)
    fb["note"] = f"No model available ({st.get('hint') or st['provider']}). Showing the rule-based summary."
    return fb


def narrative(d: dict) -> dict:
    """Deterministic explanation from the digest alone."""
    lv = d["levels"]
    n = d["file"]["events"]
    errs = lv["ERROR"] + lv["FATAL"]
    win = d["window"]
    span = f" over {_human_secs(win['seconds'])}" if win.get("seconds") else ""
    parts = [f"{_n(n, 'event')}{span}: {_n(errs, 'error')}, {_n(lv['WARN'], 'warning')}."]
    top = [c for c in d["clusters"] if c["level"] in ("ERROR", "FATAL")][:2]
    if top:
        parts.append("Most errors look like “" + top[0]["template"][:140] + f"” ({top[0]['count']}×).")
    if d["signals"]:
        parts.append("Signals: " + ", ".join(f"{s['label'].lower()} ({s['count']})" for s in d["signals"][:3]) + ".")
    if d["spikes"]:
        parts.append(f"Errors spiked at {d['spikes'][0]['t'].replace('T', ' ')}.")
    causes = []
    for s in d["signals"][:3]:
        causes.append({"title": s["label"], "explanation": (f"{s['count']} warnings or errors match this pattern" if s['count'] != 1 else "1 warning or error matches this pattern") + f", starting at line {s['firstLine']}.",
                       "clusters": s["clusters"][:3], "confidence": "medium" if s["count"] >= 3 else "low", "grounded": True})
    if not causes and top:
        causes.append({"title": "Recurring error", "explanation": top[0]["template"], "clusters": [top[0]["id"]], "confidence": "low", "grounded": True})
    recs = []
    keys = {s["key"] for s in d["signals"]}
    if "disk" in keys: recs.append("Free disk space or add log rotation; check which volume is filling.")
    if "memory" in keys: recs.append("Look at heap/RSS around the first memory error and the container memory limit.")
    if "timeouts" in keys: recs.append("Find which dependency is slow: compare timeout timestamps with that service's latency.")
    if "connectivity" in keys: recs.append("Check the target service's health and connection pool limits at the time of the first refusal.")
    if "database" in keys: recs.append("Inspect DB connections, locks and slow queries for the error window.")
    if "auth" in keys: recs.append("Check for expired credentials or tokens, and for clients hitting endpoints without auth.")
    if top and not recs: recs.append(f"Start at line {top[0]['firstLine']}, the first occurrence of the most frequent error.")
    return {"source": "rules", "provider": "none", "model": None, "latencyMs": 0, "summary": " ".join(parts),
            "rootCauses": causes, "warnings": [], "recommendations": recs}


def _n(k: int, word: str) -> str:
    return f"{k} {word}" if k == 1 else f"{k} {word}s"


def _human_secs(s: int) -> str:
    if s < 120: return f"{s}s"
    if s < 7200: return f"{s // 60} minutes"
    if s < 172800: return f"{s // 3600} hours"
    return f"{s // 86400} days"
