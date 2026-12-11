from pathlib import Path

from ics_honeynet.analyze import analyze, read_interactions
from ics_honeynet.report import markdown

FIX = Path(__file__).parent / "fixtures" / "interactions.jsonl"


def test_analyze_fixture_flags_scanner():
    interactions = read_interactions(FIX)
    a = analyze(interactions)

    assert a.total == len(interactions)
    # The sweeping source touches many function codes -> flagged.
    scanners = {s.src_ip for s in a.likely_scanners}
    assert "203.0.113.9" in scanners
    # The single-purpose integration source is not a scanner.
    assert "10.0.0.50" not in scanners


def test_analyze_counts_malformed():
    interactions = read_interactions(FIX)
    a = analyze(interactions)
    assert a.malformed >= 1


def test_report_renders():
    a = analyze(read_interactions(FIX))
    md = markdown(a)
    assert "# Modbus honeypot interaction report" in md
    assert "203.0.113.9" in md
    assert "Likely scanners" in md
