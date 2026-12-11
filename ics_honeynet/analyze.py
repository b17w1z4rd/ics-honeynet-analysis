"""Analyse captured honeypot interactions.

Turns the raw interaction log into the questions an analyst actually asks:
who hit us, what did they ask for, and does any source look like a scanner
walking the function-code / register space rather than a real integration.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable


def read_interactions(path: str | Path) -> list[dict]:
    path = Path(path)
    out = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


@dataclass
class SourceProfile:
    src_ip: str
    requests: int = 0
    function_codes: set[int] = field(default_factory=set)
    registers_touched: set[int] = field(default_factory=set)
    malformed: int = 0
    first_seen: str = ""
    last_seen: str = ""

    @property
    def looks_like_scan(self) -> bool:
        """Heuristic: a source exercising many function codes or sweeping a
        wide register range in one session is almost certainly enumerating,
        not operating a process."""
        return len(self.function_codes) >= 4 or len(self.registers_touched) >= 20


@dataclass
class Analysis:
    total: int = 0
    malformed: int = 0
    sources: dict[str, SourceProfile] = field(default_factory=dict)
    function_counts: Counter = field(default_factory=Counter)

    @property
    def unique_sources(self) -> int:
        return len(self.sources)

    @property
    def likely_scanners(self) -> list[SourceProfile]:
        return [s for s in self.sources.values() if s.looks_like_scan]


def _touched_registers(fields: dict) -> Iterable[int]:
    start = fields.get("start_address", fields.get("address"))
    if start is None:
        return []
    qty = fields.get("quantity", 1)
    return range(start, start + max(1, qty))


def analyze(interactions: Iterable[dict]) -> Analysis:
    a = Analysis()
    for rec in interactions:
        a.total += 1
        ip = rec.get("src_ip", "unknown")
        prof = a.sources.setdefault(ip, SourceProfile(src_ip=ip))
        prof.requests += 1

        ts = rec.get("timestamp", "")
        if ts:
            if not prof.first_seen or ts < prof.first_seen:
                prof.first_seen = ts
            if ts > prof.last_seen:
                prof.last_seen = ts

        if rec.get("malformed"):
            a.malformed += 1
            prof.malformed += 1
            continue

        fc = rec.get("function_code")
        if fc is not None:
            prof.function_codes.add(fc)
            a.function_counts[rec.get("function", str(fc))] += 1

        for reg in _touched_registers(rec.get("fields", {})):
            prof.registers_touched.add(reg)
    return a


def duration_seconds(prof: SourceProfile) -> float | None:
    if not prof.first_seen or not prof.last_seen:
        return None
    try:
        lo = datetime.fromisoformat(prof.first_seen.replace("Z", "+00:00"))
        hi = datetime.fromisoformat(prof.last_seen.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (hi - lo).total_seconds()
