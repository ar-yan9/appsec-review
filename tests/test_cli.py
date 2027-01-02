"""Tests for the command line: output shape, filters and exit codes."""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from appsec_review.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = REPO_ROOT / "examples" / "vulnerable_app.py"


def run(argv):
    """Run the CLI, returning (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class VersionAndRulesTests(unittest.TestCase):
    def test_version_exits_zero(self):
        code, out, _ = run(["version"])
        self.assertEqual(code, 0)
        self.assertIn("appsec-review 0.1.0", out)

    def test_rules_lists_every_rule(self):
        code, out, _ = run(["rules"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        from appsec_review.rules import RULE_INFO

        self.assertEqual(len(payload["rules"]), len(RULE_INFO))
        self.assertEqual(payload["rules"][0]["id"], "R001")

    def test_rules_carry_cwe_and_owasp(self):
        _, out, _ = run(["rules"])
        for rule in json.loads(out)["rules"]:
            self.assertTrue(rule["cwe"].startswith("CWE-"))
            self.assertIn(":2021", rule["owasp"])


class ScanTests(unittest.TestCase):
    def test_example_scan_exits_zero_by_default(self):
        code, out, _ = run(["scan", str(EXAMPLE)])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["total"], 5)
        self.assertEqual(payload["files_scanned"], 1)

    def test_example_scan_finds_every_rule(self):
        _, out, _ = run(["scan", str(EXAMPLE)])
        payload = json.loads(out)
        self.assertEqual(
            payload["summary"]["by_rule"],
            {"R001": 1, "R002": 1, "R003": 1, "R004": 1, "R005": 1},
        )

    def test_fail_on_high_returns_one(self):
        code, _, err = run(["scan", str(EXAMPLE), "--fail-on", "high"])
        self.assertEqual(code, 1)
        self.assertIn("at or above high", err)

    def test_fail_on_critical_returns_zero(self):
        code, _, _ = run(["scan", str(EXAMPLE), "--fail-on", "critical"])
        self.assertEqual(code, 0)

    def test_min_severity_filters_output(self):
        code, out, _ = run(["scan", str(EXAMPLE), "--min-severity", "critical"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["total"], 0)

    def test_bad_min_severity_returns_two(self):
        code, _, err = run(["scan", str(EXAMPLE), "--min-severity", "urgent"])
        self.assertEqual(code, 2)
        self.assertIn("unknown severity", err)

    def test_missing_path_returns_two(self):
        code, _, err = run(["scan", "/definitely/not/here"])
        self.assertEqual(code, 2)
        self.assertIn("no such file or directory", err)

    def test_output_file_is_written(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "report.json"
            code, out, _ = run(["scan", str(EXAMPLE), "-o", str(target)])
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            payload = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(payload["summary"]["total"], 5)

    def test_exclude_removes_files(self):
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.py"
            sample.write_text("eval(x)\n", encoding="utf-8")
            _, out, _ = run(["scan", directory, "--exclude", "sample.py"])
        self.assertEqual(json.loads(out)["summary"]["total"], 0)

    def test_finding_fields_are_present(self):
        _, out, _ = run(["scan", str(EXAMPLE)])
        finding = json.loads(out)["findings"][0]
        for field in ("rule_id", "severity", "path", "line", "snippet", "cwe", "owasp", "message"):
            self.assertIn(field, finding)

    def test_scan_of_a_clean_file_is_quiet(self):
        with tempfile.TemporaryDirectory() as directory:
            clean = Path(directory) / "clean.py"
            clean.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            code, out, _ = run(["scan", str(clean)])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["total"], 0)

    def test_no_subcommand_is_a_usage_error(self):
        with self.assertRaises(SystemExit) as caught:
            run([])
        self.assertEqual(caught.exception.code, 2)


class ModuleEntryPointTests(unittest.TestCase):
    def test_python_dash_m_runs_the_cli(self):
        completed = subprocess.run(
            [sys.executable, "-m", "appsec_review", "version"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertIn("appsec-review 0.1.0", completed.stdout)


if __name__ == "__main__":
    unittest.main()
