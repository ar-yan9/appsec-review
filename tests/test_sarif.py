"""Tests for the SARIF 2.1.0 output.

The document is checked against the members the specification requires, and
against the mapping this tool promises: our severity to a SARIF level, our
fingerprint to partialFingerprints, and every result pointing at a rule the
driver declares.
"""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from appsec_review import sarif
from appsec_review.cli import main
from appsec_review.models import Finding, Severity
from appsec_review.scanner import ScanResult

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = REPO_ROOT / "examples" / "vulnerable_app.py"


def finding(severity=Severity.HIGH, rule_id="R001", line=3, path="app.py"):
    return Finding(
        rule_id=rule_id,
        title="Dynamic code execution",
        severity=severity,
        path=path,
        line=line,
        column=5,
        snippet="eval(expression)",
        message="eval() runs whatever it is handed",
        cwe="CWE-95",
        owasp="A03:2021 Injection",
        remediation="Use ast.literal_eval().",
    )


def document(result):
    return sarif.build(result)


class DocumentShapeTests(unittest.TestCase):
    def test_version_and_runs_are_the_required_top_level_members(self):
        doc = document(ScanResult(targets=["."]))
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(len(doc["runs"]), 1)
        self.assertEqual(doc["$schema"], sarif.SCHEMA_URI)

    def test_the_run_declares_the_tool_and_its_rules(self):
        run = document(ScanResult(targets=["."]))["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "appsec-review")
        self.assertTrue(driver["version"])
        ids = [rule["id"] for rule in driver["rules"]]
        self.assertEqual(len(ids), len(set(ids)), "rule ids are unique")
        for rule in driver["rules"]:
            self.assertIn("shortDescription", rule)
            self.assertIn(rule["defaultConfiguration"]["level"], {"error", "warning", "note"})

    def test_every_result_points_at_a_declared_rule_and_a_location(self):
        result = ScanResult(targets=["."], findings=[finding()], files=["app.py"])
        doc = document(result)
        run = doc["runs"][0]
        declared = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        for entry in run["results"]:
            self.assertIn(entry["ruleId"], declared)
            self.assertIn(entry["level"], {"error", "warning", "note"})
            self.assertTrue(entry["message"]["text"])
            location = entry["locations"][0]["physicalLocation"]
            self.assertEqual(location["artifactLocation"]["uri"], "app.py")
            self.assertGreaterEqual(location["region"]["startLine"], 1)
            self.assertGreaterEqual(location["region"]["startColumn"], 1)

    def test_a_finding_keeps_the_fingerprint_the_verdict_store_uses(self):
        from appsec_review import tuning

        one = finding()
        entry = document(ScanResult(targets=["."], findings=[one]))["runs"][0]["results"][0]
        self.assertEqual(
            entry["partialFingerprints"]["appsecReview/v1"], tuning.fingerprint(one)
        )

    def test_a_moved_line_keeps_its_fingerprint(self):
        moved = finding(line=99)
        first = document(ScanResult(targets=["."], findings=[finding()]))["runs"][0]["results"][0]
        second = document(ScanResult(targets=["."], findings=[moved]))["runs"][0]["results"][0]
        self.assertEqual(
            first["partialFingerprints"]["appsecReview/v1"],
            second["partialFingerprints"]["appsecReview/v1"],
        )
        self.assertEqual(second["locations"][0]["physicalLocation"]["region"]["startLine"], 99)


class SeverityMappingTests(unittest.TestCase):
    def test_severity_folds_into_the_three_sarif_levels(self):
        expected = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }
        for severity, level in expected.items():
            result = ScanResult(targets=["."], findings=[finding(severity=severity)])
            entry = document(result)["runs"][0]["results"][0]
            self.assertEqual(entry["level"], level, severity.value)

    def test_security_severity_is_a_number_github_can_sort_on(self):
        for rule in document(ScanResult(targets=["."]))["runs"][0]["tool"]["driver"]["rules"]:
            score = float(rule["properties"]["security-severity"])
            self.assertGreaterEqual(score, 0.0)
            self.assertLessEqual(score, 10.0)

    def test_the_cwe_travels_as_a_github_tag(self):
        rule = document(ScanResult(targets=["."]))["runs"][0]["tool"]["driver"]["rules"][0]
        tags = rule["properties"]["tags"]
        self.assertIn("security", tags)
        self.assertTrue(
            any(tag.startswith("external/cwe/cwe-") for tag in tags), tags
        )


class SuppressionTests(unittest.TestCase):
    def test_suppressed_findings_are_not_results_but_are_still_reported(self):
        from appsec_review.suppressions import Suppressed

        suppressed = Suppressed(finding=finding(), reason="test", source="config")
        result = ScanResult(targets=["."], findings=[], suppressed=[suppressed])
        run = document(result)["runs"][0]
        self.assertEqual(run["results"], [])
        note = run["invocations"][0]["toolExecutionNotifications"][0]
        self.assertIn("suppressed", note["message"]["text"])

    def test_a_clean_scan_has_no_invocations_block(self):
        run = document(ScanResult(targets=["."]))["runs"][0]
        self.assertNotIn("invocations", run)


class CommandLineTests(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_the_sarif_format_is_offered_and_is_valid_json(self):
        code, out, err = self.run_cli(["scan", str(EXAMPLE), "--format", "sarif"])
        self.assertEqual(code, 0, err)
        doc = json.loads(out)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertTrue(doc["runs"][0]["results"])

    def test_json_stays_the_default(self):
        code, out, err = self.run_cli(["scan", str(EXAMPLE)])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["tool"], "appsec-review")
        self.assertNotIn("runs", payload)

    def test_the_sarif_document_can_be_written_to_a_file(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "results.sarif"
            code, out, err = self.run_cli(
                ["scan", str(EXAMPLE), "--format", "sarif", "-o", str(target)]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(out.strip(), "")
            doc = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(doc["version"], "2.1.0")

    def test_fail_on_still_decides_the_exit_code_in_sarif_mode(self):
        code, out, err = self.run_cli(
            ["scan", str(EXAMPLE), "--format", "sarif", "--fail-on", "high"]
        )
        self.assertEqual(code, 1)
        self.assertIn("finding(s) at or above high", err)
        self.assertEqual(json.loads(out)["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
