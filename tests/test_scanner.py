"""Tests for the file walker, the parser step and the result object."""

import tempfile
import unittest
from pathlib import Path

from appsec_review.models import Severity
from appsec_review.scanner import (
    SKIP_DIRECTORIES,
    ScanResult,
    iter_python_files,
    scan_source,
    scan_targets,
)

VULNERABLE = "result = eval(text)\n"


class TempTree:
    """A throwaway directory tree for the file-walking tests."""

    def __init__(self, files):
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        for name, content in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

    def __enter__(self):
        return self.root

    def __exit__(self, *exc_info):
        self._temp.cleanup()


class FileDiscoveryTests(unittest.TestCase):
    def test_single_file(self):
        with TempTree({"app.py": VULNERABLE}) as root:
            files = iter_python_files([str(root / "app.py")])
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].name, "app.py")

    def test_directory_is_walked(self):
        with TempTree({"a.py": "", "pkg/b.py": "", "pkg/deep/c.py": ""}) as root:
            files = iter_python_files([str(root)])
        self.assertEqual([path.name for path in files], ["a.py", "b.py", "c.py"])

    def test_non_python_files_are_ignored(self):
        with TempTree({"a.py": "", "notes.txt": "", "data.json": ""}) as root:
            files = iter_python_files([str(root)])
        self.assertEqual([path.name for path in files], ["a.py"])

    def test_dependency_directories_are_skipped(self):
        with TempTree({"a.py": "", ".venv/lib/site.py": "", "__pycache__/x.py": ""}) as root:
            files = iter_python_files([str(root)])
        self.assertEqual([path.name for path in files], ["a.py"])

    def test_skip_list_covers_the_usual_suspects(self):
        for name in (".git", ".venv", "__pycache__", "node_modules"):
            self.assertIn(name, SKIP_DIRECTORIES)

    def test_exclude_glob_by_name(self):
        with TempTree({"a.py": "", "b_test.py": ""}) as root:
            files = iter_python_files([str(root)], exclude=["*_test.py"])
        self.assertEqual([path.name for path in files], ["a.py"])

    def test_exclude_glob_by_directory(self):
        with TempTree({"a.py": "", "vendor/b.py": ""}) as root:
            files = iter_python_files([str(root)], exclude=["vendor/*"])
        self.assertEqual([path.name for path in files], ["a.py"])

    def test_missing_path_yields_nothing(self):
        self.assertEqual(iter_python_files(["/definitely/not/here"]), [])


class ScanTargetsTests(unittest.TestCase):
    def test_findings_are_reported_with_paths(self):
        with TempTree({"app.py": VULNERABLE}) as root:
            result = scan_targets([str(root)])
        self.assertEqual(len(result.findings), 1)
        self.assertTrue(result.findings[0].path.endswith("app.py"))

    def test_lines_are_counted(self):
        with TempTree({"app.py": "a = 1\nb = 2\nc = 3\n"}) as root:
            result = scan_targets([str(root)])
        self.assertEqual(result.lines_scanned, 3)

    def test_clean_tree_has_no_findings(self):
        with TempTree({"app.py": "print('hello')\n"}) as root:
            result = scan_targets([str(root)])
        self.assertEqual(result.findings, [])
        self.assertEqual(result.files and len(result.files), 1)

    def test_syntax_error_is_skipped_with_a_reason(self):
        with TempTree({"broken.py": "def oops(:\n    pass\n", "good.py": VULNERABLE}) as root:
            result = scan_targets([str(root)])
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(len(result.skipped), 1)
        self.assertEqual(result.skipped[0][0].split("/")[-1], "broken.py")
        self.assertIn("syntax error", result.skipped[0][1])

    def test_min_severity_filters_findings(self):
        with TempTree({"app.py": VULNERABLE}) as root:
            result = scan_targets([str(root)], min_severity=Severity.CRITICAL)
        self.assertEqual(result.findings, [])
        self.assertEqual(len(result.files), 1)

    def test_targets_are_echoed_back(self):
        with TempTree({"app.py": VULNERABLE}) as root:
            result = scan_targets([str(root)])
        self.assertEqual(result.targets, [str(root)])

    def test_findings_are_sorted(self):
        with TempTree({"a.py": "eval(x)\n", "b.py": "import os\nos.system(c)\n"}) as root:
            result = scan_targets([str(root)])
        paths = [finding.path for finding in result.findings]
        self.assertEqual(paths, sorted(paths))


class ScanSourceTests(unittest.TestCase):
    def test_default_label(self):
        found = scan_source(VULNERABLE)
        self.assertEqual(found[0].path, "<memory>")

    def test_custom_label(self):
        found = scan_source(VULNERABLE, path="sample.py")
        self.assertEqual(found[0].path, "sample.py")

    def test_syntax_error_raises(self):
        with self.assertRaises(SyntaxError):
            scan_source("def oops(:\n")

    def test_min_severity_applies(self):
        self.assertEqual(scan_source(VULNERABLE, min_severity=Severity.CRITICAL), [])


class ResultShapeTests(unittest.TestCase):
    def test_summary_counts(self):
        result = ScanResult(targets=["x"])
        result.findings = scan_source("eval(a)\nimport os\nos.system(b)\n")
        self.assertEqual(result.count_by_severity()["high"], 2)
        self.assertEqual(result.count_by_rule(), {"R001": 1, "R005": 1})

    def test_empty_result_serialises(self):
        payload = ScanResult(targets=["x"]).to_dict()
        self.assertEqual(payload["summary"]["total"], 0)
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["skipped"], [])

    def test_payload_carries_the_file_count(self):
        with TempTree({"a.py": "", "b.py": ""}) as root:
            result = scan_targets([str(root)])
        payload = result.to_dict()
        self.assertEqual(payload["files_scanned"], 2)


if __name__ == "__main__":
    unittest.main()
