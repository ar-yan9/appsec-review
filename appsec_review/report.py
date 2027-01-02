"""Human-readable text report, for a person rather than a dashboard.

JSON is for a program and SARIF is for code scanning. This module is the third
audience: someone reading a terminal or pasting a summary into a ticket. The
shape it aims for is a review, not a dump:

* a one-line header saying what was scanned and how much was read;
* a verdict line with the counts per severity, and a plain sentence saying
  whether anything needs fixing before this ships;
* the findings, worst first, each with its location, the source line, the CWE
  and OWASP category, and the remediation;
* the suppressions and the skipped files, so nothing disappears silently;
* the tuning notes, when verdicts changed a severity or silenced a rule.

Nothing here colours the output or measures the terminal: the same text goes to
a file, a pipe and a CI log.
"""

from __future__ import annotations

from .models import Severity
from .scanner import ScanResult

#: Below this severity nothing blocks a release, so the verdict says so.
BLOCKING_FLOOR = Severity.MEDIUM

_WIDTH = 78


def _rule(width: int = _WIDTH, char: str = "-") -> str:
    return char * width


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def _verdict(result: ScanResult) -> str:
    """One sentence a reviewer can act on without reading the rest."""
    if not result.findings:
        return "No findings. Nothing to fix before this ships."
    blocking = [
        finding
        for finding in result.findings
        if finding.severity.at_least(BLOCKING_FLOOR)
    ]
    worst = max(result.findings, key=lambda finding: finding.severity.rank)
    if not blocking:
        return (
            f"Nothing at medium or above. The worst is "
            f"{worst.severity.value}: {worst.title}."
        )
    return (
        f"{_plural(len(blocking), 'finding')} at medium or above, the worst "
        f"{worst.severity.value}. Fix those before this ships."
    )


def _counts(result: ScanResult) -> str:
    counts = result.count_by_severity()
    present = [
        f"{counts[severity.value]} {severity.value}"
        for severity in reversed(Severity)
        if counts[severity.value]
    ]
    return ", ".join(present) if present else "none"


def _finding_block(index: int, finding, show_remediation: bool) -> list[str]:
    lines = [
        f"{index}. [{finding.severity.value.upper()}] {finding.rule_id} {finding.title}",
        f"   {finding.path}:{finding.line}:{finding.column}",
    ]
    if finding.snippet:
        lines.append(f"   > {finding.snippet}")
    if finding.message:
        lines.append(f"   {finding.message}")
    tags = f"   {finding.cwe}  OWASP {finding.owasp}"
    lines.append(tags.rstrip())
    if show_remediation and finding.remediation:
        lines.append(f"   Fix: {finding.remediation}")
    return lines


def render(result: ScanResult, show_remediation: bool = True) -> str:
    """The whole report as one string, newline separated, no trailing blank."""
    targets = ", ".join(result.targets) if result.targets else "(nothing)"
    lines = [
        f"appsec-review: {targets}",
        f"{_plural(len(result.files), 'file')}, "
        f"{_plural(result.lines_scanned, 'line')} scanned",
        _rule(),
    ]

    findings = sorted(result.findings, key=lambda finding: finding.sort_key())
    lines.append(f"{_plural(len(findings), 'finding')} ({_counts(result)})")
    lines.append(_verdict(result))

    if findings:
        lines.append("")
        for index, finding in enumerate(findings, start=1):
            lines.extend(_finding_block(index, finding, show_remediation))
            lines.append("")

    if result.suppressed:
        lines.append(_rule())
        lines.append(f"Suppressed: {len(result.suppressed)}")
        for entry in result.suppressed:
            finding = entry.finding
            reason = f" - {entry.reason}" if entry.reason else ""
            lines.append(
                f"  {finding.rule_id} {finding.path}:{finding.line} "
                f"({entry.source}){reason}"
            )

    if result.skipped:
        lines.append(_rule())
        lines.append(f"Skipped: {len(result.skipped)}")
        for path, reason in result.skipped:
            lines.append(f"  {path} ({reason})")

    if result.tuning:
        notes = result.tuning.get("notes") or []
        adjustments = result.tuning.get("adjustments") or []
        lines.append(_rule())
        lines.append(
            f"Tuned from {_plural(result.tuning.get('verdicts', 0), 'recorded verdict')}"
            f": {len(adjustments)} adjustment(s), {len(notes)} note(s)"
        )
        for note in notes:
            lines.append(f"  {note}")

    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


def dumps(result: ScanResult, show_remediation: bool = True) -> str:
    """``render`` with a single trailing newline, ready to write out."""
    return render(result, show_remediation=show_remediation) + "\n"
