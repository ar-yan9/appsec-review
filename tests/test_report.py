"""Tests for the text report.

The report is read by a person, so the tests check the things a person would
notice: worst first, a verdict sentence that matches the findings, the
remediation present by default and gone with ``--no-remediation``, and the
suppressed and skipped entries never silently dropped.
"""

from __future__ import annotations

import unittest

from appsec_review import report
from appsec_review.models import Finding, Severity
from appsec_review.scanner import ScanResult
from appsec_review.suppressions import Suppressed


def make_finding(
    rule_id: str = "R001",
    severity: Severity = Severity.HIGH,
    path: str = "app.py",
    line: int = 3,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=f"{rule_id} title",
        severity=severity,
        path=path,
        line=line,
        column=4,
        snippet="eval(expression)",
        message=f"{rule_id} message",
        cwe="CWE-95",
        owasp="A03:2021 Injection",
        remediation=f"{rule_id} fix",
    )


class RenderTests(unittest.TestCase):
    def test_clean_scan_says_nothing_to_fix(self):
        result = ScanResult(targets=["src"], files=["a.py"], lines_scanned=10)
        text = report.render(result)
        self.assertIn("1 file, 10 lines scanned", text)
        self.assertIn("0 findings (none)", text)
        self.assertIn("No findings. Nothing to fix before this ships.", text)
        self.assertNotIn("Fix:", text)

    def test_header_counts_files_and_lines(self):
        result = ScanResult(
            targets=["a.py", "b.py"], files=["a.py", "b.py"], lines_scanned=1
        )
        text = report.render(result)
        self.assertIn("2 files, 1 line scanned", text)

    def test_worst_finding_first(self):
        result = ScanResult(
            targets=["src"],
            findings=[
                make_finding("R002", Severity.LOW, line=9),
                make_finding("R001", Severity.CRITICAL, line=20),
                make_finding("R003", Severity.MEDIUM, line=1),
            ],
        )
        text = report.render(result)
        first = text.index("R001")
        self.assertLess(first, text.index("R003"))
        self.assertLess(text.index("R003"), text.index("R002"))

    def test_severity_counts_listed_worst_first(self):
        result = ScanResult(
            targets=["src"],
            findings=[
                make_finding("R001", Severity.HIGH),
                make_finding("R002", Severity.HIGH),
                make_finding("R003", Severity.LOW),
            ],
        )
        text = report.render(result)
        self.assertIn("3 findings (2 high, 1 low)", text)

    def test_verdict_names_the_blocking_count_and_the_worst(self):
        result = ScanResult(
            targets=["src"],
            findings=[
                make_finding("R001", Severity.CRITICAL),
                make_finding("R002", Severity.MEDIUM),
            ],
        )
        text = report.render(result)
        self.assertIn("2 findings at medium or above, the worst critical", text)

    def test_low_only_scan_says_nothing_blocks(self):
        result = ScanResult(
            targets=["src"], findings=[make_finding("R001", Severity.LOW)]
        )
        text = report.render(result)
        self.assertIn("Nothing at medium or above", text)
        self.assertNotIn("Fix those before this ships", text)

    def test_finding_block_carries_location_cwe_and_fix(self):
        result = ScanResult(targets=["src"], findings=[make_finding()])
        text = report.render(result)
        self.assertIn("[HIGH] R001 R001 title", text)
        self.assertIn("app.py:3:4", text)
        self.assertIn("> eval(expression)", text)
        self.assertIn("CWE-95  OWASP A03:2021 Injection", text)
        self.assertIn("Fix: R001 fix", text)

    def test_no_remediation_leaves_the_fix_out(self):
        result = ScanResult(targets=["src"], findings=[make_finding()])
        text = report.render(result, show_remediation=False)
        self.assertNotIn("Fix:", text)
        self.assertIn("CWE-95", text)

    def test_suppressed_findings_are_listed(self):
        finding = make_finding()
        result = ScanResult(
            targets=["src"],
            suppressed=[Suppressed(finding=finding, reason="generated code", source="cli")],
        )
        text = report.render(result)
        self.assertIn("Suppressed: 1", text)
        self.assertIn("app.py:3 (cli) - generated code", text)

    def test_suppressed_without_reason_has_no_dash(self):
        result = ScanResult(
            targets=["src"],
            suppressed=[Suppressed(finding=make_finding(), reason="", source="config")],
        )
        text = report.render(result)
        self.assertIn("app.py:3 (config)", text)
        self.assertNotIn("(config) -", text)

    def test_skipped_files_are_listed_with_their_reason(self):
        result = ScanResult(targets=["src"], skipped=[("bad.py", "syntax error")])
        text = report.render(result)
        self.assertIn("Skipped: 1", text)
        self.assertIn("bad.py (syntax error)", text)

    def test_tuning_notes_are_listed(self):
        result = ScanResult(
            targets=["src"],
            findings=[make_finding()],
            tuning={"verdicts": 2, "adjustments": [{"kind": "suppress"}], "notes": ["R001 lowered"]},
        )
        text = report.render(result)
        self.assertIn("Tuned from 2 recorded verdicts: 1 adjustment(s), 1 note(s)", text)
        self.assertIn("R001 lowered", text)

    def test_report_has_no_trailing_blank_line(self):
        result = ScanResult(targets=["src"], findings=[make_finding()])
        self.assertFalse(report.render(result).endswith("\n"))

    def test_dumps_ends_with_exactly_one_newline(self):
        result = ScanResult(targets=["src"], findings=[make_finding()])
        text = report.dumps(result)
        self.assertTrue(text.endswith("\n"))
        self.assertFalse(text.endswith("\n\n"))

    def test_nothing_scanned_still_renders(self):
        text = report.render(ScanResult(targets=[]))
        self.assertIn("(nothing)", text)
        self.assertIn("0 files, 0 lines scanned", text)


class CommandLineTests(unittest.TestCase):
    def test_format_text_prints_the_report(self):
        from appsec_review.cli import main
        import io
        import contextlib

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["scan", "examples/vulnerable_app.py", "--format", "text"])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("appsec-review: examples/vulnerable_app.py", text)
        self.assertIn("[HIGH] R001", text)

    def test_no_remediation_flag(self):
        from appsec_review.cli import main
        import io
        import contextlib

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(
                [
                    "scan",
                    "examples/vulnerable_app.py",
                    "--format",
                    "text",
                    "--no-remediation",
                ]
            )
        self.assertNotIn("Fix:", out.getvalue())


if __name__ == "__main__":
    unittest.main()
