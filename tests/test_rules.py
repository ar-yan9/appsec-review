"""Tests for the detector rules.

Each rule gets at least one case it must catch and one case it must leave
alone: a false positive is as bad as a miss, because a report a reviewer cannot
trust gets ignored.
"""

import unittest

from appsec_review.models import Severity
from appsec_review.rules import RULE_INFO, RULES
from appsec_review.scanner import scan_source


def find(code, rule_id=None):
    findings = scan_source(code)
    if rule_id is not None:
        return [finding for finding in findings if finding.rule_id == rule_id]
    return findings


class RuleRegistryTests(unittest.TestCase):
    def test_every_rule_is_listed(self):
        # the registry is the list: this catches a rule that is defined but
        # never added to RULES, without pinning the count in a second place
        self.assertEqual([info.id for info in RULE_INFO], [rule.info.id for rule in RULES])
        self.assertGreaterEqual(len(RULE_INFO), 5)

    def test_rule_ids_are_unique(self):
        ids = [info.id for info in RULE_INFO]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_rule_names_a_cwe(self):
        for info in RULE_INFO:
            self.assertRegex(info.cwe, r"^CWE-\d+$")

    def test_every_rule_names_an_owasp_category(self):
        for info in RULE_INFO:
            self.assertRegex(info.owasp, r"^A\d\d:2021 ")

    def test_every_rule_has_a_remediation(self):
        for info in RULE_INFO:
            self.assertTrue(info.remediation.strip())

    def test_titles_are_distinct(self):
        titles = [info.title for info in RULE_INFO]
        self.assertEqual(len(titles), len(set(titles)))


class DynamicExecutionTests(unittest.TestCase):
    def test_eval_is_reported(self):
        found = find("result = eval(expression)\n", "R001")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 1)
        self.assertEqual(found[0].column, 10)
        self.assertEqual(found[0].severity, Severity.HIGH)
        self.assertEqual(found[0].cwe, "CWE-95")
        self.assertEqual(found[0].owasp, "A03:2021 Injection")
        self.assertIn("eval", found[0].message)

    def test_exec_is_reported(self):
        self.assertEqual(len(find("exec(payload)\n", "R001")), 1)

    def test_builtins_eval_is_reported(self):
        self.assertEqual(len(find("import builtins\nbuiltins.eval(text)\n", "R001")), 1)

    def test_each_occurrence_is_reported(self):
        found = find("eval(a)\nexec(b)\neval(c)\n", "R001")
        self.assertEqual([finding.line for finding in found], [1, 2, 3])

    def test_method_named_eval_is_not_reported(self):
        self.assertEqual(find("model.eval()\ntorch.no_grad()\n", "R001"), [])

    def test_comment_and_string_are_not_reported(self):
        self.assertEqual(find("# eval(user_input)\nNOTE = 'eval(x)'\n", "R001"), [])

    def test_ast_literal_eval_is_not_reported(self):
        self.assertEqual(find("import ast\nast.literal_eval(text)\n", "R001"), [])


class PickleTests(unittest.TestCase):
    def test_pickle_loads_is_reported(self):
        found = find("import pickle\npickle.loads(blob)\n", "R002")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].cwe, "CWE-502")
        self.assertEqual(found[0].owasp, "A08:2021 Software and Data Integrity Failures")
        self.assertEqual(found[0].line, 2)

    def test_pickle_load_from_a_file_is_reported(self):
        self.assertEqual(len(find("import pickle\npickle.load(handle)\n", "R002")), 1)

    def test_json_loads_is_not_reported(self):
        self.assertEqual(find("import json\njson.loads(blob)\n", "R002"), [])

    def test_pickle_dumps_is_not_reported(self):
        self.assertEqual(find("import pickle\npickle.dumps(value)\n", "R002"), [])


class SubprocessTests(unittest.TestCase):
    def test_shell_true_is_reported(self):
        code = "import subprocess\nsubprocess.run(cmd, shell=True)\n"
        found = find(code, "R003")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].cwe, "CWE-78")
        self.assertEqual(found[0].line, 2)

    def test_popen_with_shell_true_is_reported(self):
        self.assertEqual(len(find("import subprocess\nsubprocess.Popen(cmd, shell=True)\n", "R003")), 1)

    def test_check_output_with_shell_true_is_reported(self):
        self.assertEqual(
            len(find("import subprocess\nsubprocess.check_output(cmd, shell=True)\n", "R003")), 1
        )

    def test_getoutput_is_reported(self):
        self.assertEqual(len(find("import subprocess\nsubprocess.getoutput(cmd)\n", "R003")), 1)

    def test_shell_false_is_not_reported(self):
        self.assertEqual(find("import subprocess\nsubprocess.run(cmd, shell=False)\n", "R003"), [])

    def test_list_command_without_shell_is_not_reported(self):
        self.assertEqual(find("import subprocess\nsubprocess.run(['ls', '-l'])\n", "R003"), [])

    def test_shell_true_on_an_unrelated_call_is_not_reported(self):
        self.assertEqual(find("runner.run(cmd, shell=True)\n", "R003"), [])


class DynamicSqlTests(unittest.TestCase):
    def test_f_string_sql_is_reported(self):
        code = 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
        found = find(code, "R004")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].cwe, "CWE-89")
        self.assertIn("f-string", found[0].message)

    def test_concatenated_sql_is_reported(self):
        code = 'cursor.execute("SELECT * FROM users WHERE name = " + name)\n'
        found = find(code, "R004")
        self.assertEqual(len(found), 1)
        self.assertIn("concatenation", found[0].message)

    def test_percent_formatted_sql_is_reported(self):
        code = 'cursor.execute("SELECT * FROM users WHERE name = \'%s\'" % name)\n'
        found = find(code, "R004")
        self.assertEqual(len(found), 1)
        self.assertIn("%-formatting", found[0].message)

    def test_str_format_sql_is_reported(self):
        code = 'cursor.execute("SELECT * FROM users WHERE id = {}".format(user_id))\n'
        found = find(code, "R004")
        self.assertEqual(len(found), 1)
        self.assertIn("str.format", found[0].message)

    def test_executemany_is_reported(self):
        code = 'cursor.executemany(f"INSERT INTO t VALUES ({row})", rows)\n'
        self.assertEqual(len(find(code, "R004")), 1)

    def test_parameterised_statement_is_not_reported(self):
        code = 'cursor.execute("SELECT * FROM users WHERE name = ?", (name,))\n'
        self.assertEqual(find(code, "R004"), [])

    def test_plain_statement_is_not_reported(self):
        self.assertEqual(find('cursor.execute("SELECT 1")\n', "R004"), [])

    def test_query_held_in_a_variable_is_not_reported(self):
        self.assertEqual(find("cursor.execute(query, params)\n", "R004"), [])

    def test_sql_built_without_execute_is_not_reported(self):
        self.assertEqual(find('message = "hello " + name\n', "R004"), [])


class OsShellTests(unittest.TestCase):
    def test_os_system_is_reported(self):
        found = find("import os\nos.system(command)\n", "R005")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].cwe, "CWE-78")
        self.assertEqual(found[0].line, 2)

    def test_os_popen_is_reported(self):
        self.assertEqual(len(find("import os\nos.popen(command)\n", "R005")), 1)

    def test_os_remove_is_not_reported(self):
        self.assertEqual(find("import os\nos.remove(path)\n", "R005"), [])

    def test_subprocess_run_is_not_reported_by_this_rule(self):
        self.assertEqual(find("import subprocess\nsubprocess.run(['ls'])\n", "R005"), [])


class FindingShapeTests(unittest.TestCase):
    def test_finding_carries_the_source_line(self):
        found = find('x = 1\nresult = eval(text)\n')
        self.assertEqual(found[0].snippet, "result = eval(text)")

    def test_long_lines_are_shortened(self):
        code = "result = eval(" + "a" * 400 + ")\n"
        self.assertLessEqual(len(find(code)[0].snippet), 160)

    def test_findings_are_sorted_by_severity_then_position(self):
        code = "import os\nos.system(cmd)\neval(x)\n"
        found = find(code)
        self.assertEqual([finding.line for finding in found], [2, 3])

    def test_clean_file_produces_no_findings(self):
        code = "def add(a, b):\n    return a + b\n"
        self.assertEqual(find(code), [])

    def test_finding_dict_round_trip(self):
        found = find("eval(x)\n")[0]
        payload = found.to_dict()
        self.assertEqual(payload["rule_id"], "R001")
        self.assertEqual(payload["severity"], "high")
        self.assertEqual(payload["line"], 1)

    def test_severity_ladder(self):
        self.assertTrue(Severity.HIGH.at_least(Severity.MEDIUM))
        self.assertFalse(Severity.LOW.at_least(Severity.HIGH))
        self.assertEqual(Severity.parse("HIGH"), Severity.HIGH)

    def test_unknown_severity_is_rejected(self):
        with self.assertRaises(ValueError):
            Severity.parse("urgent")


if __name__ == "__main__":
    unittest.main()
