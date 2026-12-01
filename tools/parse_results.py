#!/usr/bin/env python3
"""
MAGEN 2.6.2 — TEST RESULTS PARSER & ANALYTICS (offline tool, host or VM safe)
============================================================================
Ingests raw test outputs produced by Bootstrap-Magen.ps1 / `dotnet test`:
  - test-results/raw/results.trx   : xUnit TRX (pass/fail/duration per test)
  - test-results/raw/perf/*.csv    : perf probes; columns: metric,ms,cpu_percent,rss_mb[,notes]
Produces:
  - test-results/reports/report.json : machine-readable (AI-friendly) summary
  - test-results/reports/report.md   : human-readable structured report

Design goals:
  * Humans get grouped sections; AI/debuggers get stable JSON keys.
  * Every failure carries its test ID mapping back to TEST-MASTER-PLAN rows.
  * Latency/CPU/RAM metrics aggregated (min/avg/p95/max) and checked against
    SLA budgets from docs/foundations/nfr-sla-budgets.md.
  * Zero-test TRX files fail closed (exit code 1, INFRA-15).

Usage: python tools/parse_results.py [--root <repo root>]
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import statistics
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# SLA budgets — mirrors docs/foundations/nfr-sla-budgets.md. Keep in sync!
# ---------------------------------------------------------------------------
SLA_BUDGETS_MS = {
    "router_decision": 0.05,   # <50us
    "dns_verdict": 2.0,
    "cache_hit": 1.0,
    "hil_full_pass": 10.0,
    "e2e_fast_path": 15.0,
    "ai_escalation": 200.0,
}

TRX_NS = "{http://microsoft.com/schemas/VisualStudio/TeamTest/2010}"


@dataclass
class TestRecord:
    name: str
    outcome: str                  # Passed | Failed | NotExecuted | Unknown
    duration_ms: float
    message: str = ""


@dataclass
class PerfSeries:
    metric: str
    samples: int = 0
    min_ms: float = 0.0
    avg_ms: float = 0.0
    p95_ms: float = 0.0
    max_ms: float = 0.0
    avg_cpu_percent: float = 0.0
    max_rss_mb: float = 0.0
    sla_budget_ms: float | None = None
    sla_ok: bool | None = None
    _values: list[float] = field(default_factory=list)


def parse_trx(trx_path: Path) -> list[TestRecord]:
    """Extract name/outcome/duration/failure-message for every UnitTestResult."""
    if not trx_path.exists():
        return []
    records: list[TestRecord] = []
    root = ET.parse(trx_path).getroot()
    for utr in root.iter(f"{TRX_NS}UnitTestResult"):
        name = utr.get("testName", "<unknown>")
        outcome = utr.get("outcome", "Unknown")
        dur_ms = _trx_duration_to_ms(utr.get("duration", "00:00:00.000000"))
        msg = ""
        for tag in ("Message", "StackTrace"):
            for out in utr.iter(f"{TRX_NS}{tag}"):
                msg += (out.text or "").strip() + "\n"
        records.append(TestRecord(
            name=name,
            outcome=outcome,
            duration_ms=round(dur_ms, 3),
            message=msg.strip(),
        ))
    return records


def _trx_duration_to_ms(raw: str) -> float:
    """TRX durations look like 'HH:MM:SS.ffffff'."""
    m = re.match(r"(\d+):(\d+):(\d+(?:\.\d+)?)", raw)
    if not m:
        return 0.0
    h, mi, s = int(m.group(1)), int(m.group(2)), float(m.group(3))
    return (h * 3600 + mi * 60 + s) * 1000.0


def _percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile on a sample list (small-n friendly)."""
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[k]


def load_perf_series(perf_dir: Path) -> list[PerfSeries]:
    """
    Read every perf CSV and aggregate per metric.
    Expected header: metric,ms,cpu_percent,rss_mb[,notes]
    Malformed lines are skipped — analytics must never crash.
    """
    series: dict[str, PerfSeries] = {}
    if not perf_dir.exists():
        return []
    for csv_file in sorted(perf_dir.glob("*.csv")):
        with csv_file.open(newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                try:
                    metric = row["metric"].strip()
                    ms = float(row["ms"])
                    cpu = float(row.get("cpu_percent") or 0)
                    rss = float(row.get("rss_mb") or 0)
                except (KeyError, ValueError, AttributeError):
                    continue
                if not metric:
                    continue
                s = series.setdefault(metric, PerfSeries(metric=metric))
                s.samples += 1
                s._values.append(ms)
                s.avg_cpu_percent += cpu
                s.max_rss_mb = max(s.max_rss_mb, rss)

    result: list[PerfSeries] = []
    for s in series.values():
        s.min_ms = round(min(s._values), 3)
        s.max_ms = round(max(s._values), 3)
        s.avg_ms = round(statistics.fmean(s._values), 3)
        s.p95_ms = round(_percentile(s._values, 95), 3)
        s.avg_cpu_percent = round(s.avg_cpu_percent / max(1, s.samples), 3)
        budget = SLA_BUDGETS_MS.get(s.metric)
        s.sla_budget_ms = budget
        s.sla_ok = (s.p95_ms <= budget) if budget is not None else None
        s._values.clear()
        result.append(s)
    return result


def _series_to_dict(p: PerfSeries) -> dict:
    d = vars(p).copy()
    d.pop("_values", None)
    return d


def resolve_trx_path(root: Path, explicit_trx: Path | None = None) -> Path:
    """Resolve TRX path: explicit --trx, Bootstrap default, or run_tests.ps1 fallback."""
    if explicit_trx is not None:
        return explicit_trx
    primary = root / "test-results" / "raw" / "results.trx"
    if primary.exists():
        return primary
    fallback = root / "TestResults" / "review.trx"
    if fallback.exists():
        return fallback
    return primary


def build_report(root: Path, trx_path: Path | None = None) -> dict:
    """Aggregate everything into the stable JSON schema 'magen-test-report/1'."""
    trx = resolve_trx_path(root, trx_path)
    tests = parse_trx(trx)
    perf = load_perf_series(root / "test-results" / "raw" / "perf")

    passed = [t for t in tests if t.outcome == "Passed"]
    failed = [t for t in tests if t.outcome == "Failed"]
    skipped = [t for t in tests if t.outcome not in ("Passed", "Failed")]

    breaches = [
        {"metric": p.metric, "p95_ms": p.p95_ms, "budget_ms": p.sla_budget_ms}
        for p in perf if p.sla_ok is False
    ]

    return {
        "schema": "magen-test-report/1",
        "summary": {
            "total": len(tests),
            "passed": len(passed),
            "failed": len(failed),
            "skipped": len(skipped),
            "pass_rate": round(len(passed) / len(tests), 4) if tests else 0.0,
        },
        "sla": {
            "budgets_ms": SLA_BUDGETS_MS,
            "breaches": breaches,
        },
        "performance": [_series_to_dict(p) for p in perf],
        "failures": [{
            # Test ID convention: ClassName.MethodName — first segment is the ID
            "test_id": f.name.split("(")[0] if "(" in f.name else f.name,
            "name": f.name,
            "duration_ms": f.duration_ms,
            "message_first_lines": "\n".join(f.message.splitlines()[:12]),
        } for f in failed],
        "skipped_names": [f.name for f in skipped],
    }


def write_markdown(report: dict, out_path: Path) -> None:
    """Human-readable grouped report with SLA callouts."""
    lines: list[str] = []
    s = report["summary"]
    # INFRA-15: fail closed when 0 tests were executed (missing/empty TRX).
    if s["total"] == 0:
        verdict = "FAIL (NO TESTS EXECUTED)"
    elif s["failed"] == 0 and not report["sla"]["breaches"]:
        verdict = "PASS"
    else:
        verdict = "ATTENTION REQUIRED"
    lines.append("# MAGEN 2.6.2 - Test Analytics Report")
    lines.append("")
    lines.append(f"**Overall verdict: {verdict}**")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|---|---|")
    for k in ("total", "passed", "failed", "skipped"):
        lines.append(f"| {k} | {s[k]} |")
    lines.append(f"| pass_rate | {s['pass_rate'] * 100:.1f}% |")
    lines.append("")

    lines.append("## Performance vs SLA budgets")
    lines.append("| Metric | Samples | Avg ms | p95 ms | Max ms | CPU% avg | RSS MB max | Budget ms | SLA |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for p in report["performance"]:
        sla = "n/a" if p["sla_ok"] is None else ("OK" if p["sla_ok"] else "**BREACH**")
        budget_disp = p["sla_budget_ms"] if p["sla_budget_ms"] is not None else "-"
        lines.append(
            f"| {p['metric']} | {p['samples']} | {p['avg_ms']} | {p['p95_ms']} | "
            f"{p['max_ms']} | {p['avg_cpu_percent']} | {p['max_rss_mb']} | "
            f"{budget_disp} | {sla} |"
        )
    lines.append("")

    if report["failures"]:
        lines.append("## Failures (each maps to a TEST-MASTER-PLAN ID)")
        for f in report["failures"]:
            lines.append(f"### {f['test_id']}")
            lines.append("```")
            lines.append(f["message_first_lines"])
            lines.append("```")
    else:
        lines.append("## Failures: none")

    if report["sla"]["breaches"]:
        lines.append("## SLA BREACHES")
        for b in report["sla"]["breaches"]:
            lines.append(f"- **{b['metric']}**: p95={b['p95_ms']}ms > budget {b['budget_ms']}ms")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Magen 2.6.2 test results analytics")
    ap.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
    )
    ap.add_argument(
        "--trx",
        type=Path,
        default=None,
        help="Optional explicit path to a .trx file (defaults to test-results/raw/results.trx or TestResults/review.trx)",
    )
    args = ap.parse_args()

    report = build_report(args.root, trx_path=args.trx)

    reports_dir = args.root / "test-results" / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    write_markdown(report, reports_dir / "report.md")

    print(f"[OK] Report written: {reports_dir / 'report.md'} (+ report.json)")
    if report["summary"]["total"] == 0:
        return 1
    problems = report["summary"]["failed"] + len(report["sla"]["breaches"])
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
