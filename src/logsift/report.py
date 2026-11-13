"""Markdown export of an analysis, for pasting into an incident doc or ticket."""
from __future__ import annotations


def to_markdown(a: dict) -> str:
    d, x = a["digest"], a.get("explanation") or {}
    lv = d["levels"]
    out = [f"# Log analysis: {a['name']}", ""]
    win = d["window"]
    out.append(f"- **Health:** {d['health']}  ")
    out.append(f"- **Events:** {d['file']['events']} ({lv['FATAL']} fatal, {lv['ERROR']} error, {lv['WARN']} warn, {lv['INFO']} info)  ")
    if win.get("start"):
        out.append(f"- **Window:** {win['start']} → {win['end']}  ")
    out.append(f"- **Formats:** {', '.join(f'{k} ({v})' for k, v in d['file']['formats'].items())}")
    out.append("")
    if x.get("summary"):
        src = f"{x.get('provider')} / {x.get('model')}" if x.get("source") == "llm" else "rule-based"
        out += ["## Summary", "", x["summary"], "", f"_Source: {src}_", ""]
    if x.get("rootCauses"):
        out += ["## Likely causes", ""]
        for rc in x["rootCauses"]:
            ev = ", ".join(f"`{c}`" for c in rc.get("clusters") or [])
            out.append(f"- **{rc['title']}** ({rc.get('confidence', 'low')} confidence){' — evidence ' + ev if ev else ''}")
            if rc.get("explanation"):
                out.append(f"  {rc['explanation']}")
        out.append("")
    if x.get("recommendations"):
        out += ["## Next steps", ""] + [f"1. {r}" for r in x["recommendations"]] + [""]
    out += ["## Findings", ""] + [f"- [{f['severity']}] **{f['title']}** — {f['detail']}" + (f" (line {f['line']})" if f.get("line") else "") for f in d["findings"]] + [""]
    out += ["## Top message groups", "", "| id | level | count | first line | template |", "|---|---|---|---|---|"]
    for c in d["clusters"][:15]:
        t = c["template"].replace("|", "\\|")[:160]
        out.append(f"| `{c['id']}` | {c['level']} | {c['count']} | {c['firstLine']} | {t} |")
    out.append("")
    if d["spikes"]:
        out += ["## Error spikes", ""] + [f"- {s['t'].replace('T', ' ')}: {s['errors']} errors (baseline {s['baseline']})" for s in d["spikes"]] + [""]
    return "\n".join(out)
