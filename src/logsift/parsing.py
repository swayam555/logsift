"""Turn raw log text into structured events.

Each line is tried against a small set of recognisers (JSON lines, nginx/apache
access logs, syslog, "timestamp LEVEL message" app logs, logfmt). Continuation
lines (stack frames, "Caused by:", indented text) are folded into the event
above them so a 40-line Java trace counts as one error, not forty.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, Iterator

LEVELS = ("FATAL", "ERROR", "WARN", "INFO", "DEBUG", "TRACE")
LEVEL_ALIASES = {
    "CRITICAL": "FATAL", "CRIT": "FATAL", "EMERG": "FATAL", "ALERT": "FATAL", "PANIC": "FATAL", "SEVERE": "ERROR",
    "ERR": "ERROR", "EXCEPTION": "ERROR", "WARNING": "WARN", "NOTICE": "INFO", "INFORMATION": "INFO", "VERBOSE": "DEBUG",
    "FINE": "DEBUG", "FINER": "TRACE", "FINEST": "TRACE", "E": "ERROR", "W": "WARN", "I": "INFO", "D": "DEBUG", "F": "FATAL",
}
SEVERITY = {"FATAL": 5, "ERROR": 4, "WARN": 3, "INFO": 2, "DEBUG": 1, "TRACE": 0}


@dataclass
class Event:
    line_no: int
    raw: str
    message: str
    level: str = "INFO"
    ts: datetime | None = None
    source: str | None = None          # service / logger / program
    fmt: str = "text"
    fields: dict = field(default_factory=dict)
    extra_lines: list[str] = field(default_factory=list)

    @property
    def has_trace(self) -> bool:
        return bool(self.extra_lines)

    def to_dict(self) -> dict:
        return {
            "line": self.line_no, "level": self.level, "ts": self.ts.isoformat() if self.ts else None,
            "source": self.source, "message": self.message, "format": self.fmt,
            "trace": self.extra_lines[:60], "fields": self.fields,
        }


def norm_level(v: str | None) -> str | None:
    if not v:
        return None
    u = str(v).strip().upper().strip("[]<>:")
    if u in LEVELS:
        return u
    return LEVEL_ALIASES.get(u)


# ------------------------------------------------------------------ timestamps
# Marker for timestamps written without an offset. parse() swaps it for the most
# recent explicit offset in the same file (nginx error logs are local time while
# the access log next to them says +05:30), or UTC if the file never has one.
NAIVE = timezone(timedelta(0), "naive")
_TS_PATTERNS = [
    # 2024-07-01 12:02:15,123 / 2024-07-01T12:02:15.123Z / +05:30
    (re.compile(r"(\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)"), "iso"),
    # 01/Jul/2024:12:02:15 +0000  (access logs)
    (re.compile(r"(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}(?: [+-]\d{4})?)"), "clf"),
    # Jul  1 12:02:15 (syslog, no year)
    (re.compile(r"^([A-Z][a-z]{2} {1,2}\d{1,2} \d{2}:\d{2}:\d{2})"), "syslog"),
]


def parse_ts(text: str, year_hint: int | None = None) -> datetime | None:
    for rx, kind in _TS_PATTERNS:
        m = rx.search(text)
        if not m:
            continue
        s = m.group(1)
        try:
            if kind == "iso":
                s2 = s.replace(",", ".").replace("/", "-").replace(" ", "T", 1)
                if s2.endswith("Z"):
                    s2 = s2[:-1] + "+00:00"
                # trim nanoseconds to microseconds
                s2 = re.sub(r"\.(\d{6})\d+", r".\1", s2)
                if re.search(r"[+-]\d{4}$", s2):
                    s2 = s2[:-2] + ":" + s2[-2:]
                d = datetime.fromisoformat(s2)
            elif kind == "clf":
                d = datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z") if " " in s else datetime.strptime(s, "%d/%b/%Y:%H:%M:%S")
            else:
                d = datetime.strptime(f"{year_hint or datetime.now().year} {s}", "%Y %b %d %H:%M:%S")
            return d if d.tzinfo else d.replace(tzinfo=NAIVE)
        except ValueError:
            continue
    return None


def epoch_to_dt(v) -> datetime | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    if f > 1e14:   # microseconds / nanoseconds
        f /= 1e6 if f < 1e17 else 1e9
    elif f > 1e11:  # milliseconds
        f /= 1e3
    try:
        return datetime.fromtimestamp(f, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


# ------------------------------------------------------------------ recognisers
_ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>[^"]+))?" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?(?: (?P<rt>[\d.]+))?'
)
_SYSLOG = re.compile(r"^(?P<time>[A-Z][a-z]{2} {1,2}\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<prog>[\w.\-/]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
_LEVEL_TOKEN = re.compile(r"(?:^|[\s\[|(<])(" + "|".join(sorted(set(LEVELS) | set(LEVEL_ALIASES) - {"E", "W", "I", "D", "F"}, key=len, reverse=True)) + r")(?=[\s\]|):>]|$)", re.I)
_ANDROID = re.compile(r"^(?P<mo>\d{2})-(?P<d>\d{2}) (?P<hms>\d{2}:\d{2}:\d{2})\.(?P<ms>\d{3})\s+\d+\s+\d+ (?P<lvl>[VDIWEF]) (?P<tag>[^:]+): (?P<msg>.*)$")
_SOURCE = [
    re.compile(r"\b(?P<s>[a-z][\w]*(?:\.[a-z][\w]*){1,}\.[A-Z]\w+)\b"),     # com.acme.UserService (java logger)
    re.compile(r"\[(?P<s>[A-Za-z][\w.\-]{2,40})\]"),                       # [UserService]
    re.compile(r"\bin (?P<s>[A-Z][A-Za-z0-9]+(?:Service|Controller|Client|Worker|Handler|Manager|Repository|Job))\b"),
    re.compile(r"^(?P<s>[a-z][\w\-]{2,30}):\s"),                           # service: message
]
_LOGFMT = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
_CONTINUATION = re.compile(r"^(\s+\S|\s*at [\w$.<>]+\(|\s*\.\.\. \d+ (?:more|common frames)|Caused by:|Traceback \(most recent call last\)|\s*File \".*\", line \d+|\w+(?:\.\w+)*(?:Error|Exception)(?::|$)|\s*\^|\s*During handling)")
_ACCESS_SLOW_S = 1.0


def _source(msg: str) -> str | None:
    for rx in _SOURCE:
        m = rx.search(msg)
        if m:
            s = m.group("s")
            if s.upper() not in LEVELS and s.upper() not in LEVEL_ALIASES:
                return s.rsplit(".", 1)[-1] if "." in s else s
    return None


def _from_json(obj: dict, line_no: int, raw: str) -> Event:
    get = lambda *keys: next((obj[k] for k in keys if k in obj and obj[k] not in (None, "")), None)  # noqa: E731
    msg = get("message", "msg", "log", "text", "event", "error", "err") or raw
    lvl = norm_level(get("level", "severity", "lvl", "loglevel", "log.level", "levelname"))
    if lvl is None and isinstance(obj.get("level"), int):  # pino/bunyan numeric levels
        lvl = {10: "TRACE", 20: "DEBUG", 30: "INFO", 40: "WARN", 50: "ERROR", 60: "FATAL"}.get(obj["level"])
    t = get("timestamp", "time", "ts", "@timestamp", "date", "datetime", "asctime")
    ts = epoch_to_dt(t) if isinstance(t, (int, float)) else (parse_ts(str(t)) if t else None)
    src = get("service", "logger", "logger_name", "name", "component", "module", "app")
    ev = Event(line_no, raw, str(msg), lvl or ("ERROR" if get("error", "err", "exception", "stack") else "INFO"), ts, str(src) if src else _source(str(msg)), "json")
    stack = get("stack", "stack_trace", "stacktrace", "exception", "exc_info")
    if isinstance(stack, str) and "\n" in stack:
        ev.extra_lines = stack.splitlines()[:80]
    ev.fields = {k: v for k, v in obj.items() if k not in {"message", "msg", "level", "severity", "timestamp", "time", "ts", "@timestamp", "stack"} and isinstance(v, (str, int, float, bool))}
    for k in ("status", "status_code", "statusCode"):
        if k in obj and str(obj[k]).isdigit() and lvl is None:
            code = int(obj[k])
            ev.level = "ERROR" if code >= 500 else "WARN" if code >= 400 else ev.level
    return ev


def parse_line(line: str, line_no: int, year_hint: int | None = None) -> Event:
    s = line.rstrip("\r\n")
    st = s.lstrip()
    if st.startswith("{") and st.endswith("}"):
        try:
            obj = json.loads(st)
            if isinstance(obj, dict):
                return _from_json(obj, line_no, s)
        except json.JSONDecodeError:
            pass

    m = _ACCESS.match(s)
    if m:
        status = int(m["status"])
        rt = float(m["rt"]) if m["rt"] else None
        lvl = "ERROR" if status >= 500 else "WARN" if status >= 400 or (rt is not None and rt >= _ACCESS_SLOW_S) else "INFO"
        path = m["path"].split("?", 1)[0]
        ev = Event(line_no, s, f'{m["method"]} {path} -> {status}', lvl, parse_ts(m["time"]), "http", "access")
        ev.fields = {"ip": m["ip"], "method": m["method"], "path": path, "status": status, "bytes": None if m["bytes"] == "-" else int(m["bytes"]), "ua": m["ua"], "rt": rt}
        return ev

    m = _ANDROID.match(s)
    if m:
        try:  # logcat has no year
            hh, mi, ss = map(int, m["hms"].split(":"))
            ts = datetime(year_hint or datetime.now(timezone.utc).year, int(m["mo"]), int(m["d"]), hh, mi, ss, int(m["ms"]) * 1000, tzinfo=NAIVE)
        except ValueError:
            ts = None
        return Event(line_no, s, m["msg"], norm_level(m["lvl"]) or "INFO", ts, m["tag"].strip(), "logcat")

    m = _SYSLOG.match(s)
    if m:
        msg = m["msg"]
        lm = _LEVEL_TOKEN.search(msg)
        lvl = norm_level(lm.group(1)) if lm else None
        if lvl is None:
            low = msg.lower()
            lvl = "ERROR" if any(w in low for w in ("error", "failed", "failure", "fatal", "segfault", "denied", "oom", "killed process")) else "WARN" if any(w in low for w in ("warn", "timeout", "timed out", "retry", "deprecated")) else "INFO"
        return Event(line_no, s, msg, lvl, parse_ts(m["time"], year_hint), m["prog"], "syslog")

    ts = parse_ts(s, year_hint)
    lm = _LEVEL_TOKEN.search(s[:160])
    lvl = norm_level(lm.group(1)) if lm else None
    msg = s
    if lm:
        msg = s[lm.end():].lstrip(" :-]|")
    elif ts:
        msg = _TS_PATTERNS[0][0].sub("", s, count=1).strip(" -:|[]")
    if lvl is None:
        kv = dict(_LOGFMT.findall(s))
        if "level" in kv or "msg" in kv:
            lvl = norm_level(kv.get("level", "").strip('"')) or "INFO"
            msg = kv.get("msg", msg).strip('"')
            ev = Event(line_no, s, msg, lvl, ts or (parse_ts(kv.get("time", "").strip('"')) if kv.get("time") else None), kv.get("service") or kv.get("logger") or _source(msg), "logfmt")
            ev.fields = {k: v.strip('"') for k, v in kv.items() if k not in ("msg", "level", "time")}
            return ev
        low = s.lower()
        lvl = "ERROR" if re.search(r"\b(exception|error|failed|failure|fatal|panic|segmentation fault|traceback)\b", low) else "WARN" if re.search(r"\b(warn|warning|timeout|timed out|retrying|deprecated|slow)\b", low) else "INFO"
    msg = re.sub(r"^\[[^\]]*\]\s*", "", msg) if msg.startswith("[") and _source(msg) is None else msg
    return Event(line_no, s, msg or s, lvl, ts, _source(s), "text")


def parse(lines: Iterable[str], max_events: int = 500_000) -> Iterator[Event]:
    """Yield events, folding continuation lines into the previous event."""
    current: Event | None = None
    year_hint = datetime.now().year
    last_tz = timezone.utc
    for i, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if current is not None and _CONTINUATION.match(line) and not _starts_like_new_event(line):
            current.extra_lines.append(line.rstrip("\r\n"))
            if current.level in ("INFO", "DEBUG", "TRACE") and re.search(r"(Exception|Error|Traceback)", line):
                current.level = "ERROR"
            continue
        if current is not None:
            yield current
            max_events -= 1
            if max_events <= 0:
                return
        current = parse_line(line, i, year_hint)
        if current.ts is not None:
            if current.ts.tzinfo is NAIVE:
                current.ts = current.ts.replace(tzinfo=last_tz)
            else:
                last_tz = current.ts.tzinfo
    if current is not None:
        yield current


def _starts_like_new_event(line: str) -> bool:
    s = line.lstrip()
    return bool(_TS_PATTERNS[0][0].match(s) or _TS_PATTERNS[2][0].match(s) or s.startswith("{"))
