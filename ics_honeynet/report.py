"""Render an Analysis as a Markdown report."""
from __future__ import annotations

from .analyze import Analysis, duration_seconds


def markdown(a: Analysis) -> str:
    lines = [
        "# Modbus honeypot interaction report",
        "",
        f"- Total requests: **{a.total}**",
        f"- Unique sources: **{a.unique_sources}**",
        f"- Malformed / non-Modbus probes: **{a.malformed}**",
        f"- Likely scanners: **{len(a.likely_scanners)}**",
        "",
        "## Function codes requested",
        "",
        "| Function | Count |",
        "| --- | --- |",
    ]
    for name, count in a.function_counts.most_common():
        lines.append(f"| {name} | {count} |")

    lines += ["", "## Sources", "",
              "| Source | Requests | Function codes | Registers | Scan? | Dwell (s) |",
              "| --- | --- | --- | --- | --- | --- |"]
    for ip, prof in sorted(a.sources.items(), key=lambda kv: -kv[1].requests):
        dwell = duration_seconds(prof)
        dwell_s = f"{dwell:.0f}" if dwell is not None else "—"
        flag = "⚠️ yes" if prof.looks_like_scan else "no"
        lines.append(
            f"| {ip} | {prof.requests} | {len(prof.function_codes)} "
            f"| {len(prof.registers_touched)} | {flag} | {dwell_s} |"
        )

    if a.likely_scanners:
        lines += ["", "## Scanner detail", ""]
        for prof in sorted(a.likely_scanners, key=lambda p: -p.requests):
            fcs = ", ".join(str(f) for f in sorted(prof.function_codes))
            lines.append(
                f"- **{prof.src_ip}** — {prof.requests} requests, "
                f"function codes [{fcs}], "
                f"{len(prof.registers_touched)} distinct registers touched"
            )
    return "\n".join(lines) + "\n"
