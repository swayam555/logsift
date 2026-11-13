"""HTTP API (FastAPI). Serves the built web UI from web/dist when present."""
from __future__ import annotations

import gzip
import io
import os
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from . import llm
from .analysis import analyze_lines
from .report import to_markdown
from .store import Store

MAX_BYTES = int(os.getenv("LOGSIFT_MAX_MB", "50")) * 1024 * 1024

app = FastAPI(title="Logsift", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:5173").split(","), allow_methods=["*"], allow_headers=["*"])
store = Store()


def _decode(raw: bytes, name: str) -> list[str]:
    if name.endswith(".gz") or raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except OSError as e:
            raise HTTPException(400, f"Could not decompress {name}: {e}") from e
    if len(raw) > MAX_BYTES:
        raise HTTPException(413, f"Log is larger than {MAX_BYTES // 1024 // 1024} MB after decompression")
    if b"\x00" in raw[:4096] and not raw[:4096].decode("utf-16", "ignore").isprintable():
        raise HTTPException(415, "This looks like a binary file, not a text log")
    return io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8", errors="replace").read().splitlines()


@app.get("/api/health")
def health():
    return {"status": "ok", "llm": llm.status(), "maxMb": MAX_BYTES // 1024 // 1024}


@app.post("/api/analyze", status_code=201)
async def analyze(file: UploadFile | None = File(None), text: str | None = Form(None), name: str | None = Form(None), explain: bool = Form(True)):
    if file is None and not (text and text.strip()):
        raise HTTPException(400, "Upload a log file or paste some log text")
    if file is not None:
        raw = await file.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise HTTPException(413, f"File is larger than {MAX_BYTES // 1024 // 1024} MB")
        if not raw.strip():
            raise HTTPException(400, "The file is empty")
        filename = name or file.filename or "upload.log"
        lines = _decode(raw, filename)
        size = len(raw)
    else:
        filename = name or "pasted.log"
        lines = text.splitlines()
        size = len(text.encode())
    result = await run_in_threadpool(analyze_lines, lines, filename=filename, size=size)
    if result["digest"]["file"]["events"] == 0:
        raise HTTPException(400, "No log lines found")
    explanation = await run_in_threadpool(llm.explain, result["digest"]) if explain else llm.narrative(result["digest"])
    aid = await run_in_threadpool(store.save, filename, size, result, explanation)
    return store.get(aid)


@app.post("/analyze-log")
async def analyze_log(file: UploadFile = File(...)):
    """First-version endpoint: one uploaded log in, a plain-language summary out.

    Runs the same pipeline as /api/analyze (and saves to history), then flattens the result
    into a numbered summary, so scripts that only read "summary" keep working.
    """
    a = await analyze(file=file, text=None, name=None, explain=True)
    x = a.get("explanation") or {}
    points = [rc["title"] + (f": {rc['explanation']}" if rc.get("explanation") else "") for rc in x.get("rootCauses") or []]
    points += list(x.get("warnings") or [])
    summary = (x.get("summary") or "").strip()
    if points:
        summary = (summary + "\n\n" if summary else "") + "\n".join(f"{i}. {p}" for i, p in enumerate(points, 1))
    return {"summary": summary or "No problems found in this log.", "analysisId": a["id"], "report": f"/api/analyses/{a['id']}/report.md"}


SAMPLES = Path(os.getenv("LOGSIFT_SAMPLES", Path(__file__).resolve().parents[2] / "samples"))
SAMPLE_INFO = {
    "checkout-incident.log": "Java checkout service: disk fills, DB writes fail, requests time out",
    "nginx-502.log": "nginx access + error log: upstream refuses connections, 502 burst",
    "worker-oom.jsonl": "JSON-lines worker that runs out of heap and restarts",
}


@app.get("/api/samples")
def samples():
    return [{"name": n, "description": d, "bytes": (SAMPLES / n).stat().st_size} for n, d in SAMPLE_INFO.items() if (SAMPLES / n).is_file()]


@app.post("/api/samples/{name}/analyze", status_code=201)
async def analyze_sample(name: str):
    if name not in SAMPLE_INFO or not (SAMPLES / name).is_file():
        raise HTTPException(404, "No such sample")
    raw = (SAMPLES / name).read_bytes()
    result = await run_in_threadpool(analyze_lines, raw.decode().splitlines(), filename=name, size=len(raw))
    explanation = await run_in_threadpool(llm.explain, result["digest"])
    aid = await run_in_threadpool(store.save, name, len(raw), result, explanation)
    return store.get(aid)


@app.get("/api/analyses")
def list_analyses(limit: int = Query(50, le=200)):
    return store.list(limit)


@app.get("/api/analyses/{aid}")
def get_analysis(aid: str):
    a = store.get(aid)
    if not a:
        raise HTTPException(404, "Analysis not found")
    return a


@app.post("/api/analyses/{aid}/explain")
async def re_explain(aid: str):
    a = store.get(aid)
    if not a:
        raise HTTPException(404, "Analysis not found")
    x = await run_in_threadpool(llm.explain, a["digest"])
    store.set_explanation(aid, x)
    return x


@app.get("/api/analyses/{aid}/events")
def events(aid: str, level: str | None = None, cluster: str | None = None, q: str | None = None, offset: int = Query(0, ge=0), limit: int = Query(200, ge=1, le=1000)):
    if not store.get(aid):
        raise HTTPException(404, "Analysis not found")
    return store.events(aid, level=level, cluster=cluster, q=q, offset=offset, limit=limit)


@app.get("/api/analyses/{aid}/report.md", response_class=PlainTextResponse)
def report(aid: str):
    a = store.get(aid)
    if not a:
        raise HTTPException(404, "Analysis not found")
    return PlainTextResponse(to_markdown(a), headers={"Content-Disposition": f'attachment; filename="{Path(a["name"]).stem}-analysis.md"'})


@app.delete("/api/analyses/{aid}")
def delete(aid: str):
    if not store.delete(aid):
        raise HTTPException(404, "Analysis not found")
    return {"deleted": aid}


_dist = Path(__file__).resolve().parents[2] / "web" / "dist"
if (_dist / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=_dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404, "Not found")
        f = _dist / path
        return FileResponse(f if path and f.is_file() else _dist / "index.html")


def main():
    import uvicorn
    uvicorn.run("logsift.api:app", host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "8044")))
