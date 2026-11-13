"""SQLite storage for past analyses (digest + explanation + parsed events)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL, bytes INTEGER NOT NULL,
  events INTEGER NOT NULL, errors INTEGER NOT NULL, warnings INTEGER NOT NULL, health TEXT NOT NULL,
  digest TEXT NOT NULL, explanation TEXT
);
CREATE TABLE IF NOT EXISTS events (
  analysis_id TEXT NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
  line INTEGER NOT NULL, level TEXT NOT NULL, ts TEXT, source TEXT, cluster TEXT, message TEXT NOT NULL, body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_a ON events(analysis_id, line);
CREATE INDEX IF NOT EXISTS idx_events_cluster ON events(analysis_id, cluster);
"""


class Store:
    def __init__(self, path: str | None = None):
        self.path = path or os.getenv("LOGSIFT_DB", str(Path("data") / "logsift.db"))
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock:
            self.db.executescript("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;" + SCHEMA)

    def save(self, name: str, size: int, result: dict, explanation: dict | None) -> str:
        d = result["digest"]
        aid = uuid.uuid4().hex[:12]
        with self.lock, self.db:
            self.db.execute(
                "INSERT INTO analyses VALUES (?,?,?,?,?,?,?,?,?,?)",
                (aid, name, datetime.now(timezone.utc).isoformat(), size, d["file"]["events"],
                 d["levels"]["ERROR"] + d["levels"]["FATAL"], d["levels"]["WARN"], d["health"],
                 json.dumps(d), json.dumps(explanation) if explanation else None),
            )
            self.db.executemany(
                "INSERT INTO events VALUES (?,?,?,?,?,?,?,?)",
                [(aid, e["line"], e["level"], e["ts"], e["source"], e["cluster"], e["message"][:2000], json.dumps(e)) for e in result["events"]],
            )
        return aid

    def set_explanation(self, aid: str, explanation: dict) -> None:
        with self.lock, self.db:
            self.db.execute("UPDATE analyses SET explanation = ? WHERE id = ?", (json.dumps(explanation), aid))

    def list(self, limit: int = 50) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT id, name, created_at, bytes, events, errors, warnings, health FROM analyses ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def get(self, aid: str) -> dict | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM analyses WHERE id = ?", (aid,)).fetchone()
        if not r:
            return None
        out = dict(r)
        out["digest"] = json.loads(out["digest"])
        out["explanation"] = json.loads(out["explanation"]) if out["explanation"] else None
        return out

    def events(self, aid: str, *, level: str | None = None, cluster: str | None = None, q: str | None = None, offset: int = 0, limit: int = 200) -> dict:
        where, args = ["analysis_id = ?"], [aid]
        if level:
            lv = [x.strip().upper() for x in level.split(",") if x.strip()]
            where.append(f"level IN ({','.join('?' * len(lv))})"); args += lv
        if cluster:
            where.append("cluster = ?"); args.append(cluster)
        if q:
            where.append("message LIKE ?"); args.append(f"%{q}%")
        sql = " AND ".join(where)
        with self.lock:
            total = self.db.execute(f"SELECT COUNT(*) FROM events WHERE {sql}", args).fetchone()[0]
            rows = self.db.execute(f"SELECT body FROM events WHERE {sql} ORDER BY line LIMIT ? OFFSET ?", [*args, limit, offset]).fetchall()
        return {"total": total, "offset": offset, "events": [json.loads(r[0]) for r in rows]}

    def delete(self, aid: str) -> bool:
        with self.lock, self.db:
            return self.db.execute("DELETE FROM analyses WHERE id = ?", (aid,)).rowcount > 0
