# Logsift

Drop in a log file and get back what happened: errors grouped into a handful of message templates, a timeline with error spikes marked, the stack traces, and a plain-language explanation of the likely cause, written by a local or hosted LLM, or by rules when no model is around.

```
checkout-incident.log: 1800 events · health critical · 355 errors, 302 warnings

1800 events over 25 minutes: 355 errors, 302 warnings. Most errors look like
"c.s.checkout.OrderRepository - Failed to persist order <NUM>" (206×).
Signals: disk pressure (330), timeouts (235), database trouble (206). Errors spiked at 09:17.

Likely causes:
  - Disk pressure [medium] 5fece32d 51a0f937
  - Timeouts [medium] 0fe6a3d4 2b9d41eb
```

## How it works

1. **Parse.** Each line becomes an event with a timestamp, level, source and message. Formats are detected per line, so mixed files work: JSON lines, nginx/Apache access logs, nginx error logs, `timestamp LEVEL message` app logs (Java, Python, Node), syslog, logfmt and Android logcat. Stack traces (Java `at …`, `Caused by:`, Python tracebacks) are folded into the event that threw them. Timestamps written without an offset take the offset used elsewhere in the same file.
2. **Group.** Variable parts are masked (numbers, IDs, UUIDs, IPs, paths, URLs, durations, sizes, quoted strings, `key=value` values), and similar messages are merged into templates with `<*>` in the positions that differ. A 10,000-line log usually comes down to a few dozen groups. Different levels never merge, and access-log lines keep their status code, so `GET <PATH> -> 200` and `-> 502` stay apart.
3. **Measure.** The analysis computes level counts, error rate and health, plus a per-minute timeline. Error spikes are found against a rolling baseline, so a sudden step change is caught at its onset, not just a single bad minute. It also picks up signals (timeouts, connection failures, memory, disk, auth, database, retries), slow operations, the HTTP status mix and the routes that fail most, plus the first error.
4. **Explain.** Only that compact digest goes to the model (templates, counts, a few samples, signals, spikes), never the whole file. The model has to cite group IDs for each root cause. IDs that don't exist are dropped, and a cause left with no evidence is labelled as a guess. If the model is down, slow or returns junk, you get the rule-based summary along with a note saying why.

## Run it

```bash
uv sync
uv run logsift serve            # http://127.0.0.1:8044  (API + web UI)
```

The web UI is in `web/` (React + TypeScript + Vite). Build it once so the server can serve it:

```bash
cd web && npm install && npm run build
```

For UI development, run `npm run dev` in `web/` (it serves on :5173 and proxies `/api` to :8044).

### Docker

```bash
docker compose up -d --build                  # http://localhost:8044
docker compose --profile ollama up -d         # also start a local Ollama
docker compose exec ollama ollama pull mistral
```

### CLI

```bash
uv run logsift analyze samples/checkout-incident.log          # summary in the terminal
uv run logsift analyze app.log.gz --md > incident.md          # Markdown report
uv run logsift analyze - --json < app.log                     # full digest as JSON
uv run logsift analyze app.log --no-llm                       # skip the model
uv run logsift status                                         # which model would be used
```

## Choosing the model

| `LOGSIFT_LLM` | What it does |
|---|---|
| `auto` (default) | `openai` if `LOGSIFT_API_KEY` or `GROQ_API_KEY` is set, otherwise `ollama` |
| `ollama` | Local Ollama at `OLLAMA_URL`, model `OLLAMA_MODEL` (default `mistral`). Nothing leaves the machine. |
| `openai` | Any OpenAI-compatible API: `LOGSIFT_BASE_URL` (defaults to Groq), `LOGSIFT_API_KEY`, `LOGSIFT_MODEL` (default `llama-3.3-70b-versatile`) |
| `none` | Rule-based summary only |

All settings are listed in `.env.example`.

## API

| Method | Path | |
|---|---|---|
| `POST` | `/api/analyze` | multipart: `file` (plain or `.gz`) **or** `text`; optional `name`, `explain=false` |
| `GET` | `/api/analyses` | history, newest first |
| `GET` | `/api/analyses/{id}` | digest + explanation |
| `GET` | `/api/analyses/{id}/events` | `level=ERROR,WARN`, `cluster=<id>`, `q=<text>`, `offset`, `limit` |
| `POST` | `/api/analyses/{id}/explain` | ask the model again |
| `GET` | `/api/analyses/{id}/report.md` | Markdown report download |
| `DELETE` | `/api/analyses/{id}` | |
| `GET` | `/api/samples`, `POST /api/samples/{name}/analyze` | bundled sample logs |
| `GET` | `/api/health` | status, plus which model is configured and whether it's reachable |
| `POST` | `/analyze-log` | first-version endpoint: multipart `file` in, `{summary, analysisId, report}` out (also saved to history) |

History is stored in SQLite (`LOGSIFT_DB`, default `data/logsift.db`). Uploads are capped at `LOGSIFT_MAX_MB` (default 50 MB, checked after decompression). Binary files are rejected.

## Tests

```bash
uv run pytest -q
```

The tests cover format detection, trace folding, masking and clustering, spikes and timezone handling, and the three sample incidents. They also exercise the full API, plus the Ollama and OpenAI paths against an in-process fake model server, including bad JSON, HTTP errors and invented cluster IDs.

`samples/make_samples.py` regenerates the sample logs deterministically.

## License

MIT
