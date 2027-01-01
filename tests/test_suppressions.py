"""Tests for suppressions.

The property that matters: a suppressed finding is accounted for, never
silently dropped, and a directive only suppresses the line it names.
"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from appsec_review.cli import main
from appsec_review.scanner import scan_source, scan_targets
from appsec_review.suppressions import (
    DIRECTIVE,
    Ignore,
    SuppressionError,
    comment_ignores,
    load_config,
    parse_directive,
    parse_option,
)

EVAL = "result = eval(text)\n"
SUPPRESSED_EVAL = "# appsec-review: ignore R001 -- the input is a literal\nresult = eval(text)\n"
SAME_LINE = "result = eval(text)  # appsec-review: ignore R001 -- literal input\n"


def run(argv, chdir=None):
    out, err = io.StringIO(), io.StringIO()
    previous = os.getcwd()
    try:
        if chdir:
            os.chdir(chdir)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
    finally:
        os.chdir(previous)
    return code, out.getvalue(), err.getvalue()


class DirectiveParsingTests(unittest.TestCase):
    def test_basic_directive(self):
        ignore = parse_directive("# appsec-review: ignore R001", 4)
        self.assertEqual(ignore.rule, "R001")
        self.assertEqual(ignore.source, "comment")
        self.assertEqual(ignore.line, 4)

    def test_reason_is_kept(self):
        ignore = parse_directive("# appsec-review: ignore R004 -- values are integers", 9)
        self.assertEqual(ignore.reason, "values are integers")

    def test_two_rules_in_one_directive(self):
        ignore = parse_directive("# appsec-review: ignore R001, R005", 2)
        self.assertEqual(ignore.rule, "R001|R005")

    def test_wildcard(self):
        self.assertEqual(parse_directive("# appsec-review: ignore *", 1).rule, "*")

    def test_a_plain_comment_is_not_a_directive(self):
        self.assertIsNone(parse_directive("# this is just a note about eval", 1))

    def test_a_directive_without_a_rule_is_an_error(self):
        with self.assertRaises(SuppressionError):
            parse_directive("# appsec-review: ignore", 3)

    def test_a_directive_with_a_bad_rule_is_an_error(self):
        with self.assertRaises(SuppressionError):
            parse_directive("# appsec-review: ignore everything", 3)

    def test_error_names_the_line(self):
        with self.assertRaises(SuppressionError) as caught:
            parse_directive("# appsec-review: ignore", 12)
        self.assertIn("line 12", str(caught.exception))


class CommentScanningTests(unittest.TestCase):
    def source(self, text):
        from appsec_review.models import SourceFile

        return SourceFile.from_text(text, "sample.py")

    def test_directive_above_a_finding(self):
        ignores = comment_ignores(self.source(SUPPRESSED_EVAL))
        self.assertEqual(len(ignores), 1)
        self.assertEqual(ignores[0].line, 1)

    def test_two_rules_become_two_ignores(self):
        ignores = comment_ignores(self.source("# appsec-review: ignore R001, R002\n"))
        self.assertEqual([ignore.rule for ignore in ignores], ["R001", "R002"])

    def test_text_inside_a_string_is_not_a_directive(self):
        text = 'NOTE = "# appsec-review: ignore R001"\nresult = eval(text)\n'
        self.assertEqual(comment_ignores(self.source(text)), [])

    def test_a_file_that_does_not_tokenise_still_yields_its_directives(self):
        # The directive reader must not turn a broken file into a crash: it
        # reads what it can before the tokenizer gives up.
        import ast

        from appsec_review.models import SourceFile

        text = "# appsec-review: ignore R001 -- known\nx = \"unterminated\n"
        source = SourceFile(path="broken.py", text=text, tree=ast.parse(""), lines=text.splitlines())
        ignores = comment_ignores(source)
        self.assertEqual(len(ignores), 1)
        self.assertEqual(ignores[0].rule, "R001")


class MatchingTests(unittest.TestCase):
    def finding(self, rule_id="R001", path="src/app.py", line=10):
        from appsec_review.models import Finding, Severity

        return Finding(
            rule_id=rule_id,
            title="t",
            severity=Severity.HIGH,
            path=path,
            line=line,
            column=1,
            snippet="",
            message="",
            cwe="CWE-95",
            owasp="A03:2021 Injection",
            remediation="",
        )

    def test_rule_match(self):
        self.assertTrue(Ignore(rule="R001").matches(self.finding()))

    def test_rule_mismatch(self):
        self.assertFalse(Ignore(rule="R002").matches(self.finding()))

    def test_wildcard_matches_every_rule(self):
        self.assertTrue(Ignore(rule="*").matches(self.finding("R004")))

    def test_path_glob(self):
        self.assertTrue(Ignore(rule="R001", path="src/*").matches(self.finding()))
        self.assertFalse(Ignore(rule="R001", path="vendor/*").matches(self.finding()))

    def test_path_glob_matches_a_bare_directory_name(self):
        self.assertTrue(Ignore(rule="R001", path="migrations/*").matches(self.finding(path="migrations/0001.py")))

    def test_line_directive_only_covers_its_own_line_and_the_next(self):
        ignore = Ignore(rule="R001", line=4)
        self.assertTrue(ignore.matches(self.finding(line=4)))
        self.assertTrue(ignore.matches(self.finding(line=5)))
        self.assertFalse(ignore.matches(self.finding(line=6)))

    def test_option_parsing(self):
        ignore = parse_option("r001:migrations/*")
        self.assertEqual((ignore.rule, ignore.path, ignore.source), ("R001", "migrations/*", "option"))

    def test_option_without_a_path_covers_everything(self):
        self.assertEqual(parse_option("R001").path, "*")

    def test_bad_option_is_an_error(self):
        with self.assertRaises(SuppressionError):
            parse_option("everything")


class ScanIntegrationTests(unittest.TestCase):
    def test_directive_removes_the_finding(self):
        self.assertEqual(scan_source(SUPPRESSED_EVAL), [])

    def test_directive_on_the_same_line_removes_the_finding(self):
        self.assertEqual(scan_source(SAME_LINE), [])

    def test_directive_two_lines_above_does_not_apply(self):
        text = "# appsec-review: ignore R001\n\nresult = eval(text)\n"
        self.assertEqual(len(scan_source(text)), 1)

    def test_directive_for_another_rule_does_not_apply(self):
        text = "# appsec-review: ignore R002\nresult = eval(text)\n"
        self.assertEqual(len(scan_source(text)), 1)

    def test_wildcard_directive_suppresses_any_rule(self):
        self.assertEqual(scan_source("# appsec-review: ignore *\nresult = eval(text)\n"), [])

    def test_an_option_ignore_suppresses(self):
        ignores = [parse_option("R001")]
        self.assertEqual(scan_source(EVAL, ignores=ignores), [])

    def test_suppressed_findings_are_counted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.py"
            path.write_text(SUPPRESSED_EVAL + EVAL, encoding="utf-8")
            result = scan_targets([directory])
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(len(result.suppressed), 1)
        payload = result.to_dict()
        self.assertEqual(payload["summary"]["suppressed"], 1)
        self.assertEqual(payload["summary"]["suppressed_by_rule"], {"R001": 1})
        self.assertEqual(payload["suppressed"][0]["reason"], "the input is a literal")
        self.assertEqual(payload["suppressed"][0]["suppressed_by"], "comment")

    def test_a_suppressed_finding_is_not_in_the_findings_list(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text(SUPPRESSED_EVAL, encoding="utf-8")
            payload = scan_targets([directory]).to_dict()
        self.assertEqual(payload["summary"]["total"], 0)
        self.assertEqual(payload["findings"], [])


class ConfigTests(unittest.TestCase):
    def write_config(self, directory, data):
        path = Path(directory) / ".appsec-review.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_config_entries_are_loaded(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(
                directory, {"ignore": [{"rule": "R001", "path": "*", "reason": "accepted"}]}
            )
            ignores = load_config(path)
        self.assertEqual(ignores[0].rule, "R001")
        self.assertEqual(ignores[0].reason, "accepted")
        self.assertIn("config:", ignores[0].source)

    def test_config_needs_a_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, {"ignore": [{"path": "*"}]})
            with self.assertRaises(SuppressionError):
                load_config(path)

    def test_broken_config_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text("{", encoding="utf-8")
            with self.assertRaises(SuppressionError):
                load_config(path)


class CommandLineSuppressionTests(unittest.TestCase):
    def test_ignore_option_suppresses(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text(EVAL, encoding="utf-8")
            code, out, _ = run(["scan", directory, "--ignore", "R001"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["total"], 0)
        self.assertEqual(payload["summary"]["suppressed"], 1)

    def test_ignore_option_with_a_path_that_does_not_match(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text(EVAL, encoding="utf-8")
            code, out, _ = run(["scan", directory, "--ignore", "R001:vendor/*"])
        self.assertEqual(json.loads(out)["summary"]["total"], 1)

    def test_bad_ignore_option_exits_two(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text(EVAL, encoding="utf-8")
            code, _, err = run(["scan", directory, "--ignore", "everything"])
        self.assertEqual(code, 2)
        self.assertIn("rule id", err)

    def test_config_file_in_the_working_directory_is_used(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text(EVAL, encoding="utf-8")
            Path(directory, ".appsec-review.json").write_text(
                json.dumps({"ignore": [{"rule": "R001", "path": "sample.py", "reason": "known"}]}),
                encoding="utf-8",
            )
            code, out, _ = run(["scan", "."], chdir=directory)
        self.assertEqual(json.loads(out)["summary"]["suppressed"], 1)

    def test_missing_config_file_exits_two(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text(EVAL, encoding="utf-8")
            code, _, err = run(["scan", directory, "--config", str(Path(directory) / "nope.json")])
        self.assertEqual(code, 2)
        self.assertIn("no such config file", err)

    def test_suppressed_findings_do_not_trip_fail_on(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text(SUPPRESSED_EVAL, encoding="utf-8")
            code, out, _ = run(["scan", directory, "--fail-on", "high"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["suppressed"], 1)

    def test_unsuppressed_findings_still_trip_fail_on(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text(EVAL, encoding="utf-8")
            code, _, _ = run(["scan", directory, "--fail-on", "high", "--ignore", "R002"])
        self.assertEqual(code, 1)

    def test_a_malformed_directive_fails_the_scan_loudly(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text("# appsec-review: ignore\nresult = eval(x)\n", encoding="utf-8")
            code, _, err = run(["scan", directory])
        self.assertEqual(code, 2)
        self.assertIn(DIRECTIVE, err)


if __name__ == "__main__":
    unittest.main()
