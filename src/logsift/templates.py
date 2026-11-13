"""Group similar messages into templates.

Variable parts (numbers, IDs, IPs, paths, quoted values, durations…) are masked
first, so "Timeout after 3012ms for user 8812" and "Timeout after 45ms for user 7"
become one template: "Timeout after <DUR> for user <NUM>". Templates with the same
token count that still differ in a few positions are then merged (a light take on
fixed-depth parse-tree clustering), with the differing positions becoming <*>.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, field

MASKS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<UUID>"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), "<EMAIL>"),
    (re.compile(r"\bhttps?://[^\s\"'<>]+"), "<URL>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.I), "<MAC>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"), "<TS>"),
    (re.compile(r"(?<![\w/])(?:/[\w.\-@~]+){2,}/?"), "<PATH>"),
    (re.compile(r"\b0x[0-9a-f]+\b", re.I), "<HEX>"),
    (re.compile(r"\b[0-9a-f]{12,}\b", re.I), "<HEX>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s?(?:ms|µs|us|ns|s|sec|secs|seconds|m|min|h)\b"), "<DUR>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s?(?:B|KB|MB|GB|TB|KiB|MiB|GiB|bytes)\b"), "<SIZE>"),
    (re.compile(r"\b\d+(?:\.\d+)?%"), "<PCT>"),
    (re.compile(r"\"[^\"]{1,200}\"|'[^']{1,200}'"), "<STR>"),
    (re.compile(r"(?<=[=#])\s?[\w.\-]+|(?<=:)[\w.\-]+"), "<VAL>"),
    (re.compile(r"\b[A-Za-z]*\d+[A-Za-z\d]*\b"), "<NUM>"),
]


def mask(message: str) -> str:
    s = message.strip()[:600]
    for rx, token in MASKS:
        s = rx.sub(token, s)
    return re.sub(r"\s+", " ", s)


@dataclass
class Cluster:
    id: str
    template: str
    tokens: list[str]
    level: str
    count: int = 0
    levels: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    sources: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    first_line: int = 0
    last_line: int = 0
    first_ts: str | None = None
    last_ts: str | None = None
    samples: list[dict] = field(default_factory=list)
    trace_head: list[str] | None = None
    minutes: dict[str, int] = field(default_factory=lambda: defaultdict(int))

    def to_dict(self) -> dict:
        return {
            "id": self.id, "template": self.template, "level": self.level, "count": self.count,
            "levels": dict(self.levels), "sources": dict(sorted(self.sources.items(), key=lambda x: -x[1])[:5]),
            "firstLine": self.first_line, "lastLine": self.last_line, "firstSeen": self.first_ts, "lastSeen": self.last_ts,
            "samples": self.samples, "trace": self.trace_head, "perMinute": dict(sorted(self.minutes.items())),
        }


SEV = {"FATAL": 5, "ERROR": 4, "WARN": 3, "INFO": 2, "DEBUG": 1, "TRACE": 0}


class Clusterer:
    def __init__(self, similarity: float = 0.6, max_samples: int = 3):
        self.similarity = similarity
        self.max_samples = max_samples
        self.by_key: dict[tuple[int, str], list[Cluster]] = defaultdict(list)
        self.all: list[Cluster] = []

    @staticmethod
    def _key(tokens: list[str], level: str, tag: str = "") -> tuple:
        # bucket by token count + first token (the first two levels of a parse tree),
        # and by level: "GET <PATH> -> 200" and "... -> 502" must never merge
        return (len(tokens), tokens[0] if tokens else "", level, tag)

    def _match(self, tokens: list[str], level: str, tag: str = "") -> Cluster | None:
        key = self._key(tokens, level, tag)
        best, best_score = None, 0.0
        for c in self.by_key[key]:
            same = sum(1 for a, b in zip(c.tokens, tokens) if a == b or a == "<*>")
            score = same / max(1, len(tokens))
            if score > best_score:
                best, best_score = c, score
        return best if best is not None and best_score >= self.similarity else None

    def add(self, ev) -> Cluster:
        if getattr(ev, "fmt", None) == "access" and ev.fields:
            # keep the status code literal; group routes
            masked = f'{ev.fields["method"]} {mask(ev.fields["path"])} -> {ev.fields["status"]}'
            tag = str(ev.fields["status"])
        else:
            masked, tag = mask(ev.message), ""
        tokens = masked.split(" ")
        c = self._match(tokens, ev.level, tag)
        if c is None:
            cid = hashlib.sha1(masked.encode()).hexdigest()[:8]
            c = Cluster(cid, masked, tokens, ev.level)
            self.by_key[self._key(tokens, ev.level, tag)].append(c)
            self.all.append(c)
        else:
            if c.tokens != tokens:
                c.tokens = [a if a == b else "<*>" for a, b in zip(c.tokens, tokens)]
                c.template = " ".join(c.tokens)
        c.count += 1
        c.levels[ev.level] += 1
        if SEV.get(ev.level, 0) > SEV.get(c.level, 0):
            c.level = ev.level
        if ev.source:
            c.sources[ev.source] += 1
        if not c.first_line:
            c.first_line = ev.line_no
            c.first_ts = ev.ts.isoformat() if ev.ts else None
        c.last_line = ev.line_no
        if ev.ts:
            c.last_ts = ev.ts.isoformat()
            c.minutes[ev.ts.strftime("%Y-%m-%dT%H:%M")] += 1
        if len(c.samples) < self.max_samples and all(s["message"] != ev.message for s in c.samples):
            c.samples.append({"line": ev.line_no, "message": ev.message[:500], "ts": c.last_ts})
        if ev.extra_lines and c.trace_head is None:
            c.trace_head = ev.extra_lines[:25]
        return c

    def ranked(self) -> list[Cluster]:
        """Most severe first, then most frequent."""
        return sorted(self.all, key=lambda c: (-SEV.get(c.level, 0), -c.count, c.first_line))
