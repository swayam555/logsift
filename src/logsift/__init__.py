"""Logsift: turn a raw log file into a readable incident summary."""
from __future__ import annotations

import argparse
import gzip
import json
import sys

__version__ = "0.1.0"


def _read(path: str) -> tuple[list[str], int]:
    if path == "-":
        data = sys.stdin.buffer.read()
    else:
        with open(path, "rb") as f:
            data = f.read()
    size = len(data)
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return data.decode("utf-8", "replace").splitlines(), size


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="logsift", description="Summarise a log file: levels, recurring messages, spikes, likely causes.")
    sub = p.add_subparsers(dest="cmd")
    a = sub.add_parser("analyze", help="analyse a log file (or - for stdin)")
    a.add_argument("file")
    a.add_argument("--json", action="store_true", help="print the full digest + explanation as JSON")
    a.add_argument("--md", action="store_true", help="print a Markdown report")
    a.add_argument("--no-llm", action="store_true", help="skip the model, use the rule-based summary")
    s = sub.add_parser("serve", help="run the web UI + API")
    s.add_argument("--host", default=None)
    s.add_argument("--port", type=int, default=None)
    sub.add_parser("status", help="show which LLM provider would be used")
    p.add_argument("--version", action="version", version=__version__)
    args = p.parse_args(argv)

    if args.cmd == "serve":
        import os
        if args.host: os.environ["HOST"] = args.host
        if args.port: os.environ["PORT"] = str(args.port)
        from .api import main as serve
        serve()
        return 0
    if args.cmd == "status":
        from .llm import status
        print(json.dumps(status(), indent=2))
        return 0
    if args.cmd != "analyze":
        p.print_help()
        return 1

    from . import llm
    from .analysis import analyze_lines
    from .report import to_markdown
    try:
        lines, size = _read(args.file)
    except OSError as e:
        print(f"logsift: {e}", file=sys.stderr)
        return 2
    name = "stdin" if args.file == "-" else args.file.rsplit("/", 1)[-1]
    result = analyze_lines(lines, filename=name, size=size)
    if result["digest"]["file"]["events"] == 0:
        print("logsift: no log lines found", file=sys.stderr)
        return 2
    x = llm.narrative(result["digest"]) if args.no_llm else llm.explain(result["digest"])
    doc = {"name": name, "digest": result["digest"], "explanation": x}
    if args.json:
        print(json.dumps(doc, indent=2, default=str))
    elif args.md:
        print(to_markdown(doc))
    else:
        d = result["digest"]
        lv = d["levels"]
        print(f"{name}: {d['file']['events']} events · health {d['health']} · {lv['FATAL'] + lv['ERROR']} errors, {lv['WARN']} warnings")
        print()
        print(x["summary"])
        if x.get("note"):
            print(f"  ({x['note']})")
        if x["rootCauses"]:
            print("\nLikely causes:")
            for rc in x["rootCauses"]:
                print(f"  - {rc['title']} [{rc['confidence']}] {' '.join(rc['clusters'])}")
        print("\nTop message groups:")
        for c in d["clusters"][:8]:
            print(f"  {c['id']}  {c['level']:<5} {c['count']:>6}×  {c['template'][:110]}")
        if x["recommendations"]:
            print("\nNext steps:")
            for r in x["recommendations"]:
                print(f"  - {r}")
    return 0


def _entry() -> None:
    raise SystemExit(main())
