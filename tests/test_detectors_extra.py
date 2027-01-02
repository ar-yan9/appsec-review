"""Tests for the five detectors added after the first five.

Each one has a case that must fire and a case that must stay quiet, because a
detector that fires on the safe form is worse than no detector at all.
"""

import unittest

from appsec_review.models import SourceFile
from appsec_review.rules import run_all


def findings(code, name="sample.py"):
    source = SourceFile.from_text(code, name)
    return [finding for finding in run_all(source)]


def rule_ids(code):
    return [finding.rule_id for finding in findings(code)]


class WeakHashTests(unittest.TestCase):
    def test_md5_and_sha1_fire(self):
        code = "import hashlib\nh = hashlib.md5(b'x')\ng = hashlib.sha1(b'x')\n"
        self.assertEqual(rule_ids(code).count("R006"), 2)

    def test_hashlib_new_with_a_weak_name_fires(self):
        code = "import hashlib\nh = hashlib.new('md5')\n"
        self.assertIn("R006", rule_ids(code))

    def test_sha256_and_parameterised_new_stay_quiet(self):
        code = "import hashlib\nh = hashlib.sha256(b'x')\ng = hashlib.new(algorithm)\n"
        self.assertNotIn("R006", rule_ids(code))


class AssertGuardTests(unittest.TestCase):
    def test_assert_on_a_user_fires(self):
        code = "def view(request, user):\n    assert user.is_admin\n    return 1\n"
        self.assertIn("R007", rule_ids(code))

    def test_assert_on_a_plain_value_stays_quiet(self):
        code = "def f(values):\n    assert len(values) > 0\n    return values\n"
        self.assertNotIn("R007", rule_ids(code))


class MkstempTests(unittest.TestCase):
    def test_mktemp_fires(self):
        code = "import tempfile\nname = tempfile.mktemp()\n"
        self.assertIn("R008", rule_ids(code))

    def test_mkstemp_and_named_temporary_file_stay_quiet(self):
        code = (
            "import tempfile\nfd, name = tempfile.mkstemp()\n"
            "with tempfile.NamedTemporaryFile() as handle:\n    handle.write(b'x')\n"
        )
        self.assertNotIn("R008", rule_ids(code))


class UnsafeYamlTests(unittest.TestCase):
    def test_yaml_load_without_a_loader_fires(self):
        code = "import yaml\ndata = yaml.load(text)\n"
        self.assertIn("R009", rule_ids(code))

    def test_yaml_load_with_an_unsafe_loader_fires(self):
        code = "import yaml\ndata = yaml.load(text, Loader=yaml.Loader)\n"
        self.assertIn("R009", rule_ids(code))

    def test_safe_load_and_safe_loader_stay_quiet(self):
        code = (
            "import yaml\n"
            "a = yaml.safe_load(text)\n"
            "b = yaml.load(text, Loader=yaml.SafeLoader)\n"
        )
        self.assertNotIn("R009", rule_ids(code))


class TlsVerificationTests(unittest.TestCase):
    def test_verify_false_fires(self):
        code = "import requests\nrequests.get(url, verify=False)\n"
        self.assertIn("R010", rule_ids(code))

    def test_unverified_context_fires(self):
        code = "import ssl\ncontext = ssl._create_unverified_context()\n"
        self.assertIn("R010", rule_ids(code))

    def test_default_verification_stays_quiet(self):
        code = (
            "import requests\n"
            "requests.get(url)\n"
            "requests.get(url, verify=True)\n"
            "requests.get(url, verify='/etc/ssl/private-ca.pem')\n"
        )
        self.assertNotIn("R010", rule_ids(code))


class RegistryTests(unittest.TestCase):
    def test_every_rule_has_a_unique_id_and_a_cwe(self):
        from appsec_review import rules

        ids = [rule.info.id for rule in rules.RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for rule in rules.RULES:
            self.assertTrue(rule.info.cwe.startswith("CWE-"))
            self.assertTrue(rule.info.owasp)

    def test_a_file_with_none_of_these_patterns_reports_nothing(self):
        code = "def add(a, b):\n    return a + b\n"
        self.assertEqual(rule_ids(code), [])


if __name__ == "__main__":
    unittest.main()
