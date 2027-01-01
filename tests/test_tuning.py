"""Tests for adaptive rule tuning.

The layer has to be honest in three ways: the same verdicts always produce the
same adjustments, every adjustment carries the evidence it came from, and a
machine without Ollama behaves exactly like one with it minus the reflection.
"""

import contextlib
import io
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from appsec_review import tuning
from appsec_review.cli import main
from appsec_review.models import Finding, Severity
from appsec_review.scanner import scan_source, scan_targets
from appsec_review.tuning import (
    FALSE_POSITIVE,
    TRUE_POSITIVE,
    Adjustment,
    TuningError,
    Verdict,
    adjust,
    apply_raises,
    fingerprint,
    leading_call,
    load_store,
    record,
    reflect,
    reflect_all,
    save_store,
    suggest,
)

EVAL = "result = eval(text)\n"


def finding(path="src/app.py", line=10, rule_id="R001", snippet="result = eval(text)"):
    return Finding(
        rule_id=rule_id,
        title="t",
        severity=Severity.HIGH,
        path=path,
        line=line,
        column=1,
        snippet=snippet,
        message="m",
        cwe="CWE-95",
        owasp="A03:2021 Injection",
        remediation="r",
    )


def confirmed(item):
    """A true-positive verdict for a finding that came out of a real scan."""
    return Verdict(
        fingerprint=fingerprint(item),
        rule_id=item.rule_id,
        path=item.path,
        line=item.line,
        verdict=TRUE_POSITIVE,
    )


def verdict(rule_id="R001", path="src/app.py", kind=FALSE_POSITIVE, reason=""):
    return Verdict(
        fingerprint=f"fp-{rule_id}-{path}-{kind}",
        rule_id=rule_id,
        path=path,
        line=1,
        verdict=kind,
        reason=reason,
        recorded_at="2027-01-01",
    )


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


class FingerprintTests(unittest.TestCase):
    def test_same_finding_same_fingerprint(self):
        self.assertEqual(fingerprint(finding()), fingerprint(finding()))

    def test_a_moved_line_keeps_the_fingerprint(self):
        self.assertEqual(fingerprint(finding(line=10)), fingerprint(finding(line=99)))

    def test_a_different_rule_changes_it(self):
        self.assertNotEqual(fingerprint(finding()), fingerprint(finding(rule_id="R002")))

    def test_a_different_snippet_changes_it(self):
        self.assertNotEqual(
            fingerprint(finding()), fingerprint(finding(snippet="result = exec(text)"))
        )

    def test_whitespace_does_not_change_it(self):
        self.assertEqual(
            fingerprint(finding(snippet="result = eval(text)")),
            fingerprint(finding(snippet="  result  =  eval(text) ")),
        )


class StoreTests(unittest.TestCase):
    def test_record_writes_the_store(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "verdicts.json"
            verdicts, written = record(verdict(), store)
            self.assertEqual(len(verdicts), 1)
            self.assertTrue(written.exists())
            self.assertEqual(json.loads(written.read_text())["verdicts"][0]["rule_id"], "R001")

    def test_recording_twice_replaces_the_same_fingerprint(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "verdicts.json"
            record(verdict(kind=FALSE_POSITIVE), store)
            first = verdict(kind=FALSE_POSITIVE)
            second = Verdict(**{**first.__dict__, "verdict": TRUE_POSITIVE})
            verdicts, _ = record(second, store)
        self.assertEqual(len(verdicts), 1)
        self.assertEqual(verdicts[0].verdict, TRUE_POSITIVE)

    def test_load_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "verdicts.json"
            save_store([verdict(reason="accepted")], store)
            loaded = load_store(store)
        self.assertEqual(loaded[0].reason, "accepted")

    def test_a_missing_store_is_empty_not_an_error(self):
        self.assertEqual(load_store("/definitely/not/here.json"), [])

    def test_a_broken_store_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "verdicts.json"
            store.write_text("{", encoding="utf-8")
            with self.assertRaises(TuningError):
                load_store(store)

    def test_an_unknown_verdict_value_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "verdicts.json"
            store.write_text(json.dumps({"verdicts": [{"verdict": "maybe"}]}), encoding="utf-8")
            with self.assertRaises(TuningError):
                load_store(store)


class AdjustTests(unittest.TestCase):
    def test_three_false_positives_in_one_directory_suppress_that_rule_there(self):
        verdicts = [verdict(path=f"src/file{index}.py") for index in range(3)]
        adjustments = adjust(verdicts)
        self.assertEqual(len(adjustments), 1)
        self.assertEqual(adjustments[0].kind, "suppress")
        self.assertEqual(adjustments[0].target, "src/*")
        self.assertIn("3 false positives", adjustments[0].evidence)

    def test_two_false_positives_are_not_enough(self):
        self.assertEqual(adjust(verdicts=[verdict(path=f"src/file{index}.py") for index in range(2)]), [])

    def test_one_confirmed_verdict_blocks_the_suppression(self):
        verdicts = [verdict(path=f"src/file{index}.py") for index in range(3)]
        verdicts.append(verdict(path="src/other.py", kind=TRUE_POSITIVE))
        self.assertEqual(adjust(verdicts), [])

    def test_false_positives_in_two_directories_do_not_add_up(self):
        verdicts = [verdict(path="src/a.py"), verdict(path="src/b.py"), verdict(path="tests/c.py")]
        self.assertEqual(adjust(verdicts), [])

    def test_three_confirmed_verdicts_raise_the_severity(self):
        adjustments = adjust([verdict(kind=TRUE_POSITIVE) for _ in range(3)])
        raise_adjustments = [item for item in adjustments if item.kind == "raise"]
        self.assertEqual(len(raise_adjustments), 1)
        self.assertEqual(raise_adjustments[0].rule_id, "R001")
        self.assertEqual(raise_adjustments[0].value, "critical")

    def test_two_confirmed_verdicts_are_not_enough(self):
        self.assertEqual(adjust([verdict(kind=TRUE_POSITIVE) for _ in range(2)]), [])

    def test_an_unknown_rule_is_never_raised(self):
        self.assertEqual(adjust([verdict(rule_id="R999", kind=TRUE_POSITIVE) for _ in range(3)]), [])

    def test_adjustments_are_deterministic(self):
        verdicts = [verdict(path=f"src/file{index}.py") for index in range(3)]
        self.assertEqual(
            [item.to_dict() for item in adjust(verdicts)],
            [item.to_dict() for item in adjust(list(reversed(verdicts)))],
        )

    def test_a_raise_carries_the_evidence(self):
        adjustments = [item for item in adjust([verdict(kind=TRUE_POSITIVE) for _ in range(4)]) if item.kind == "raise"]
        self.assertIn("4 confirmed", adjustments[0].evidence)

    def test_suppression_and_raise_can_both_apply(self):
        verdicts = [verdict(path=f"src/f{index}.py") for index in range(3)]
        verdicts += [verdict(path=f"lib/f{index}.py", kind=TRUE_POSITIVE) for index in range(3)]
        kinds = {item.kind for item in adjust(verdicts)}
        self.assertEqual(kinds, {"suppress", "raise"})


class ApplyTests(unittest.TestCase):
    def test_findings_of_a_raised_rule_go_up_a_step(self):
        result = scan_targets([str(Path("examples/vulnerable_app.py").resolve())])
        before = {finding.rule_id: finding.severity for finding in result.findings}
        adjustments = [Adjustment("raise", "R001", "*", "raised", "3 confirmed", value="critical")]
        apply_raises(result, adjustments)
        after = {finding.rule_id: finding.severity for finding in result.findings}
        self.assertEqual(before["R001"], Severity.HIGH)
        self.assertEqual(after["R001"], Severity.CRITICAL)
        self.assertEqual(after["R002"], before["R002"])

    def test_no_raise_adjustments_leave_findings_alone(self):
        result = scan_targets([str(Path("examples/vulnerable_app.py").resolve())])
        before = [finding.to_dict() for finding in result.findings]
        apply_raises(result, [])
        self.assertEqual([finding.to_dict() for finding in result.findings], before)


class SuggestTests(unittest.TestCase):
    def test_leading_call(self):
        self.assertEqual(leading_call('os.system("tar " + path)'), "os.system")
        self.assertEqual(leading_call("result = eval(text)"), "eval")

    def test_three_confirmed_findings_produce_a_project_rule_suggestion(self):
        result = scan_targets([str(Path("examples").resolve())])
        eval_findings = [item for item in result.findings if item.rule_id == "R001"]
        verdicts = [confirmed(item) for item in eval_findings]
        suggestions = suggest(result, verdicts, min_shape_count=1)
        kinds = {item["kind"] for item in suggestions}
        self.assertIn("project-rule", kinds)

    def test_three_false_positives_produce_a_narrowing_suggestion(self):
        verdicts = [verdict(path=f"src/f{index}.py") for index in range(3)]
        suggestions = suggest(scan_targets([str(Path("examples").resolve())]), verdicts)
        self.assertIn("narrow", {item["kind"] for item in suggestions})

    def test_repeated_shapes_are_proposed(self):
        result = scan_targets([str(Path("examples").resolve())])
        confirmed_findings = [item for item in result.findings if item.rule_id == "R005"]
        verdicts = [confirmed(item) for item in confirmed_findings]
        suggestions = suggest(result, verdicts, min_shape_count=1)
        self.assertIn("shape", {item["kind"] for item in suggestions})

    def test_no_verdicts_no_suggestions(self):
        result = scan_targets([str(Path("examples").resolve())])
        self.assertEqual(suggest(result, []), [])


class ReflectionTests(unittest.TestCase):
    def test_a_reachable_model_returns_a_note(self):
        answer = mock.MagicMock()
        answer.read.return_value = json.dumps({"response": "exploitable: yes\nconfidence: 0.8"}).encode()
        answer.__enter__ = lambda self: self
        answer.__exit__ = lambda *args: False
        with mock.patch.object(tuning.urllib.request, "urlopen", return_value=answer):
            outcome = reflect(finding())
        self.assertIn("confidence", outcome["reflection"])
        self.assertEqual(outcome["model"], tuning.DEFAULT_MODEL)

    def test_an_unreachable_model_is_skipped_not_fatal(self):
        with mock.patch.object(
            tuning.urllib.request, "urlopen", side_effect=urllib.error.URLError("refused")
        ):
            outcome = reflect(finding())
        self.assertIn("skipped", outcome)
        self.assertIn("not reachable", outcome["skipped"])

    def test_an_empty_answer_is_skipped(self):
        answer = mock.MagicMock()
        answer.read.return_value = json.dumps({"response": ""}).encode()
        answer.__enter__ = lambda self: self
        answer.__exit__ = lambda *args: False
        with mock.patch.object(tuning.urllib.request, "urlopen", return_value=answer):
            self.assertIn("skipped", reflect(finding()))

    def test_reflection_lands_next_to_the_finding_in_the_report(self):
        result = scan_targets([str(Path("examples").resolve())])
        answer = mock.MagicMock()
        answer.read.return_value = json.dumps({"response": "exploitable: no\nconfidence: 0.9"}).encode()
        answer.__enter__ = lambda self: self
        answer.__exit__ = lambda *args: False
        with mock.patch.object(tuning.urllib.request, "urlopen", return_value=answer):
            notes = reflect_all(result, "llama3", "http://127.0.0.1:11434")
        self.assertEqual(notes, [])
        payload = result.to_dict()
        self.assertIn("reflection", payload["findings"][0])
        self.assertEqual(payload["findings"][0]["reflection_model"], "llama3")

    def test_a_dead_model_stops_reflection_and_says_so(self):
        result = scan_targets([str(Path("examples").resolve())])
        with mock.patch.object(
            tuning.urllib.request, "urlopen", side_effect=urllib.error.URLError("refused")
        ):
            notes = reflect_all(result, "llama3", "http://127.0.0.1:11434")
        self.assertTrue(any("not reachable" in note for note in notes))
        self.assertEqual(result.reflections, {})


class CommandLineTests(unittest.TestCase):
    def test_mark_from_a_report(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "sample.py"
            source.write_text(EVAL, encoding="utf-8")
            report = Path(directory) / "report.json"
            run(["scan", directory, "-o", str(report)])
            payload = json.loads(report.read_text())
            key = payload["findings"][0]["fingerprint"]
            store = Path(directory) / "verdicts.json"
            code, out, _ = run(
                ["mark", key, "--false-positive", "--reason", "input is a literal",
                 "--report", str(report), "--store", str(store)]
            )
            self.assertEqual(code, 0)
            recorded = json.loads(out)["recorded"]
            self.assertEqual(recorded["rule_id"], "R001")
            self.assertEqual(recorded["reason"], "input is a literal")
            self.assertEqual(load_store(store)[0].verdict, FALSE_POSITIVE)

    def test_mark_without_a_report_needs_rule_and_path(self):
        code, _, err = run(["mark", "abc123", "--true-positive"])
        self.assertEqual(code, 2)
        self.assertIn("--rule", err)

    def test_mark_for_an_unknown_fingerprint_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            report.write_text(json.dumps({"findings": []}), encoding="utf-8")
            code, _, err = run(["mark", "nope", "--true-positive", "--report", str(report)])
        self.assertEqual(code, 2)
        self.assertIn("no finding", err)

    def test_a_store_with_enough_false_positives_suppresses_on_the_next_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            for index in range(3):
                (Path(directory) / f"file{index}.py").write_text(EVAL, encoding="utf-8")
            store = Path(directory) / "verdicts.json"
            save_store(
                [
                    Verdict(f"fp{index}", "R001", str(Path(directory) / f"file{index}.py"), 1,
                            FALSE_POSITIVE, "accepted", "2027-01-01")
                    for index in range(3)
                ],
                store,
            )
            code, out, _ = run(["scan", directory, "--verdicts", str(store)])
            payload = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(payload["summary"]["total"], 0)
        self.assertEqual(payload["summary"]["suppressed"], 3)
        self.assertEqual(payload["tuning"]["adjustments"][0]["kind"], "suppress")
        self.assertIn("3 false positives", payload["tuning"]["adjustments"][0]["evidence"])

    def test_no_tuning_ignores_the_store(self):
        with tempfile.TemporaryDirectory() as directory:
            for index in range(3):
                (Path(directory) / f"file{index}.py").write_text(EVAL, encoding="utf-8")
            store = Path(directory) / "verdicts.json"
            save_store(
                [
                    Verdict(f"fp{index}", "R001", str(Path(directory) / f"file{index}.py"), 1,
                            FALSE_POSITIVE, "accepted", "2027-01-01")
                    for index in range(3)
                ],
                store,
            )
            _, out, _ = run(["scan", directory, "--verdicts", str(store), "--no-tuning"])
            payload = json.loads(out)
        self.assertEqual(payload["summary"]["total"], 3)
        self.assertNotIn("tuning", payload)

    def test_suggest_rules_text(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text(EVAL, encoding="utf-8")
            store = Path(directory) / "verdicts.json"
            save_store([verdict(path=f"src/f{index}.py") for index in range(3)], store)
            code, out, _ = run(["suggest-rules", directory, "--verdicts", str(store)])
        self.assertEqual(code, 0)
        self.assertIn("Rule suggestions", out)
        self.assertIn("R001", out)

    def test_suggest_rules_json(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text(EVAL, encoding="utf-8")
            store = Path(directory) / "verdicts.json"
            save_store([verdict(path=f"src/f{index}.py") for index in range(3)], store)
            code, out, _ = run(["suggest-rules", directory, "--verdicts", str(store), "--format", "json"])
            payload = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(payload["verdicts"], 3)
        self.assertGreaterEqual(len(payload["suggestions"]), 1)

    def test_reflect_with_no_model_still_scans(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text(EVAL, encoding="utf-8")
            code, out, _ = run(
                ["scan", directory, "--reflect", "--ollama-url", "http://127.0.0.1:9"]
            )
            payload = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(payload["summary"]["total"], 1)
        self.assertTrue(any("not reachable" in note for note in payload["tuning"]["reflection"]))

    def test_every_finding_carries_a_fingerprint(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sample.py").write_text(EVAL, encoding="utf-8")
            _, out, _ = run(["scan", directory])
            payload = json.loads(out)
        self.assertRegex(payload["findings"][0]["fingerprint"], r"^[0-9a-f]{16}$")


if __name__ == "__main__":
    unittest.main()
