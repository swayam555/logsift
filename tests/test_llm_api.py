import gzip

import pytest
from fastapi.testclient import TestClient

from logsift import llm
from logsift.analysis import analyze_text
from logsift.api import app

client = TestClient(app)


@pytest.fixture
def digest(sample):
    return analyze_text(sample("checkout-incident.log"))["digest"]


def test_rule_narrative(digest):
    x = llm.narrative(digest)
    assert x["source"] == "rules"
    assert "1800 events" in x["summary"] and "disk pressure" in x["summary"]
    assert x["rootCauses"][0]["title"] == "Disk pressure"
    known = {c["id"] for c in digest["clusters"]}
    assert all(set(rc["clusters"]) <= known for rc in x["rootCauses"])


def test_ollama_path_drops_unknown_cluster_ids(fake_model, digest, monkeypatch):
    fm, url = fake_model
    real = digest["clusters"][0]["id"]
    fm.reply = {"summary": "Disk filled, writes failed.", "rootCauses": [
        {"title": "Postgres volume full", "explanation": "ENOSPC", "clusters": [real, "deadbeef"], "confidence": "high"},
        {"title": "Made up", "clusters": ["zzzzzzzz"], "confidence": "very"}],
        "warnings": ["w"], "recommendations": ["grow the volume"]}
    monkeypatch.setenv("LOGSIFT_LLM", "ollama")
    monkeypatch.setenv("OLLAMA_URL", url)
    x = llm.explain(digest)
    assert x["source"] == "llm" and x["provider"] == "ollama" and x["model"] == "mistral"
    assert x["rootCauses"][0]["clusters"] == [real] and x["rootCauses"][0]["grounded"]
    assert x["rootCauses"][1]["clusters"] == [] and not x["rootCauses"][1]["grounded"]
    assert x["rootCauses"][1]["confidence"] == "low"
    sent = fm.calls[0]["body"]
    assert sent["format"] == "json" and "Log digest" in sent["messages"][1]["content"]
    # the model gets the compact digest, not the raw file
    assert len(sent["messages"][1]["content"]) < 20000


def test_openai_path_sends_key(fake_model, digest, monkeypatch):
    fm, url = fake_model
    fm.reply = {"summary": "ok", "rootCauses": [], "recommendations": []}
    monkeypatch.setenv("LOGSIFT_LLM", "auto")
    monkeypatch.setenv("LOGSIFT_API_KEY", "sk-test")
    monkeypatch.setenv("LOGSIFT_BASE_URL", url + "/v1")
    monkeypatch.setenv("LOGSIFT_MODEL", "test-model")
    x = llm.explain(digest)
    assert x["provider"] == "openai" and x["model"] == "test-model"
    assert fm.calls[0]["path"] == "/v1/chat/completions" and fm.calls[0]["auth"] == "Bearer sk-test"


@pytest.mark.parametrize("mode", ["garbage", "error"])
def test_model_failure_falls_back(fake_model, digest, monkeypatch, mode):
    fm, url = fake_model
    fm.mode = mode
    monkeypatch.setenv("LOGSIFT_LLM", "ollama")
    monkeypatch.setenv("OLLAMA_URL", url)
    x = llm.explain(digest)
    assert x["source"] == "rules" and "LLM call failed" in x["note"]


def test_ollama_down_reports_hint(monkeypatch, digest):
    monkeypatch.setenv("LOGSIFT_LLM", "ollama")
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:9")
    assert llm.status()["available"] is False
    assert "No model available" in llm.explain(digest)["note"]


def test_api_full_flow(sample):
    assert client.get("/api/health").json()["llm"]["provider"] == "none"
    r = client.post("/api/analyze", files={"file": ("checkout.log", sample("checkout-incident.log").encode(), "text/plain")})
    assert r.status_code == 201, r.text
    a = r.json()
    aid = a["id"]
    assert a["name"] == "checkout.log" and a["health"] == "critical" and a["explanation"]["source"] == "rules"
    assert any(h["id"] == aid for h in client.get("/api/analyses").json())

    ev = client.get(f"/api/analyses/{aid}/events", params={"level": "error,fatal", "limit": 5}).json()
    assert ev["total"] == 355 and len(ev["events"]) == 5 and all(e["level"] == "ERROR" for e in ev["events"])
    top = a["digest"]["clusters"][0]["id"]
    ev = client.get(f"/api/analyses/{aid}/events", params={"cluster": top}).json()
    assert ev["total"] == a["digest"]["clusters"][0]["count"]
    assert ev["events"][0]["trace"], "stack trace lines travel with the event"
    ev = client.get(f"/api/analyses/{aid}/events", params={"q": "HikariPool"}).json()
    assert ev["total"] > 0 and all("HikariPool" in e["message"] for e in ev["events"])

    md = client.get(f"/api/analyses/{aid}/report.md")
    assert md.status_code == 200 and md.text.startswith("# Log analysis: checkout.log")
    assert "attachment" in md.headers["content-disposition"]

    assert client.delete(f"/api/analyses/{aid}").status_code == 200
    assert client.get(f"/api/analyses/{aid}").status_code == 404
    assert client.get(f"/api/analyses/{aid}/events").status_code == 404


def test_api_paste_and_gzip(sample):
    r = client.post("/api/analyze", data={"text": "2026-01-01 10:00:00 ERROR boom\n2026-01-01 10:00:01 INFO ok"})
    assert r.status_code == 201 and r.json()["name"] == "pasted.log" and r.json()["errors"] == 1
    gz = gzip.compress(sample("worker-oom.jsonl").encode())
    r = client.post("/api/analyze", files={"file": ("worker.jsonl.gz", gz, "application/gzip")})
    assert r.status_code == 201 and r.json()["digest"]["levels"]["FATAL"] == 3


def test_api_rejects_bad_input():
    assert client.post("/api/analyze").status_code == 400
    assert client.post("/api/analyze", data={"text": "   "}).status_code == 400
    assert client.post("/api/analyze", files={"file": ("e.log", b"", "text/plain")}).status_code == 400
    assert client.post("/api/analyze", files={"file": ("b.bin", bytes(range(256)) * 20, "application/octet-stream")}).status_code == 415
    assert client.post("/api/analyze", files={"file": ("x.gz", b"\x1f\x8bnot-gzip", "application/gzip")}).status_code == 400
    assert client.get("/api/analyses/nope").status_code == 404


def test_api_reexplain_with_model(fake_model, sample, monkeypatch):
    a = client.post("/api/analyze", data={"text": sample("nginx-502.log"), "name": "edge.log"}).json()
    fm, url = fake_model
    cid = a["digest"]["clusters"][0]["id"]
    fm.reply = {"summary": "Upstream 10.0.20.5 refused connections.", "rootCauses": [{"title": "Upstream down", "clusters": [cid], "confidence": "high"}]}
    monkeypatch.setenv("LOGSIFT_LLM", "ollama")
    monkeypatch.setenv("OLLAMA_URL", url)
    x = client.post(f"/api/analyses/{a['id']}/explain").json()
    assert x["source"] == "llm" and x["rootCauses"][0]["clusters"] == [cid]
    assert client.get(f"/api/analyses/{a['id']}").json()["explanation"]["summary"].startswith("Upstream")


def test_samples_endpoint():
    names = [s["name"] for s in client.get("/api/samples").json()]
    assert names == ["checkout-incident.log", "nginx-502.log", "worker-oom.jsonl"]
    r = client.post("/api/samples/nginx-502.log/analyze")
    assert r.status_code == 201 and r.json()["digest"]["http"]["status"]["5xx"] == 146
    assert client.post("/api/samples/..%2Fpyproject.toml/analyze").status_code in (404, 405)
    assert client.post("/api/samples/README.md/analyze").status_code == 404
    assert client.get("/api/nope").status_code == 404


def test_first_version_endpoint(sample):
    r = client.post("/analyze-log", files={"file": ("checkout.log", sample("checkout-incident.log").encode(), "text/plain")})
    assert r.status_code == 200
    body = r.json()
    assert body["summary"].strip() and "1." in body["summary"]
    assert client.get(body["report"]).status_code == 200
    assert client.post("/analyze-log", files={"file": ("empty.log", b"   ", "text/plain")}).status_code == 400
