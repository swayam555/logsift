# Feature map

This file lists every feature of the reference design Logsift was built to cover: an AI log analyzer with a FastAPI backend, a local Mistral model through Ollama and a React upload page. For each feature it shows where Logsift implements it and how it was tested.

Tests are marked:
- **T**: pytest (`uv run pytest`);
- **B**: checked by hand in the browser;
- **A**: checked by hand against the live API or CLI.

## Reference features

| Reference feature | In Logsift | Tested |
|---|---|---|
| Upload a `.log` file and get an AI summary (`POST /analyze-log`, returns `{"summary"}`) | Same endpoint kept for scripts. It runs the full pipeline and returns `summary`, plus `analysisId` and a report link. The main API is `POST /api/analyze` | T, A |
| Summary covers errors, warnings, root causes and tips | Explanation with a summary, root causes (each citing the message groups behind it, with a confidence), warnings and next steps | T, B |
| Local LLM: Mistral through Ollama, fully offline | `LOGSIFT_LLM=ollama` (the default when no key is set), model `OLLAMA_MODEL=mistral`. Logsift calls the Ollama HTTP API rather than shelling out to `ollama run` | T (fake Ollama server) |
| No data sent to cloud APIs | With Ollama nothing leaves the machine. A hosted model (Groq or any OpenAI-compatible API) is opt-in, and only a compact digest is sent, never the file | T |
| Clean the log first: drop blank and DEBUG lines, trim to fit the model | Full parsing instead of trimming. Every line is parsed, stack traces are folded, messages are grouped into templates, and only the digest goes to the model, so a large file is never cut off at 2,000 characters | T |
| 10 MB upload limit with a 413 error | `LOGSIFT_MAX_MB` (default 50), checked after gzip decompression, with a 413 error. Binary files are refused with 415 | T, B |
| Uploaded file removed after analysis | Nothing is written to disk except the analysis in SQLite. History can be deleted | T, B |
| Model failure handled ("Failed to analyze log: …") | Falls back to the rule-based summary and shows why (model down, slow or returned junk) | T, B |
| Upload page with drag-and-drop file picker | Analyze page: drop or choose a file, or paste text, with a progress state | B |
| Result page with the summary and an upload-another button | Analysis page: health, counts, summary, causes, findings, timeline, message groups, slow operations, searchable events; "Explain again", Markdown download, delete | B |
| Docker Compose for backend and frontend | `docker compose up` serves the API and built UI; `--profile ollama` adds a local Ollama | (compose) |
| Tailwind UI, responsive | Custom CSS, responsive. Every page checked at 390 px with no sideways scroll | B |

## Added in Logsift

- **Formats:** JSON lines, nginx/Apache access and error logs, app logs, syslog, logfmt and logcat, all detected per line.
- **Analysis:** message templates, error spikes against a rolling baseline, signals (timeouts, memory, disk, database, auth…), slow operations, HTTP status mix and the first error.
- **Events:** filter by level, message group or text, with paging.
- **History:** stored in SQLite, deletable.
- **Inputs:** pasted text and `.gz` files.
- **Samples:** three bundled sample incidents.
- **CLI:** `logsift analyze` with text, Markdown or JSON output; `logsift status`; `logsift serve`.
