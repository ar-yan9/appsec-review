"""Tests for the STRIDE threat-model generator.

Two things matter here: that a category is raised only when the condition that
makes it real is present in the description, and that a category a stated
control already covers is reported as addressed rather than raised.
"""

import json
import tempfile
import unittest
from pathlib import Path

from appsec_review.models import Severity
from appsec_review.threatmodel import (
    CATEGORIES,
    ArchitectureError,
    build_model,
    load_architecture,
    parse_architecture,
    render_text,
)

try:  # YAML support is optional on purpose
    import yaml  # noqa: F401

    HAVE_YAML = True
except ImportError:  # pragma: no cover - depends on the environment
    HAVE_YAML = False


def architecture(**overrides):
    data = {
        "system": "Test system",
        "description": "A client talks to an API which reads a database.",
        "trust_boundaries": ["internet", "internal"],
        "components": [
            {
                "name": "client",
                "type": "browser-client",
                "boundary": "internet",
                "internet_facing": True,
                "data": ["session token"],
            },
            {
                "name": "api",
                "type": "service",
                "boundary": "internal",
                "internet_facing": True,
                "authenticates": True,
                "data": ["pii"],
            },
            {"name": "db", "type": "datastore", "boundary": "internal", "stores": ["pii"]},
        ],
        "data_flows": [{"from": "client", "to": "api", "data": ["session token"]}],
    }
    if "components" in overrides and "data_flows" not in overrides:
        # A caller replacing the components almost never means to keep the
        # default flow, which names the default components.
        data["data_flows"] = []
    data.update(overrides)
    return parse_architecture(data)


def threats_for(model, element):
    return [threat for threat in model.threats if threat.element == element]


def categories(model, element):
    return {threat.category for threat in threats_for(model, element)}


def addressed_categories(model, element):
    return {entry.category for entry in model.addressed if entry.element == element}


class ParsingTests(unittest.TestCase):
    def test_minimal_architecture(self):
        parsed = architecture()
        self.assertEqual(parsed.system, "Test system")
        self.assertEqual(parsed.boundaries, ("internet", "internal"))
        self.assertEqual(len(parsed.components), 3)
        self.assertEqual(len(parsed.flows), 1)

    def test_missing_system_is_an_error(self):
        with self.assertRaises(ArchitectureError):
            parse_architecture({"trust_boundaries": ["a"], "components": []})

    def test_empty_system_is_an_error(self):
        with self.assertRaises(ArchitectureError):
            parse_architecture({"system": "  ", "trust_boundaries": ["a"], "components": []})

    def test_duplicate_component_is_an_error(self):
        with self.assertRaises(ArchitectureError):
            parse_architecture(
                {
                    "system": "s",
                    "trust_boundaries": ["a"],
                    "components": [
                        {"name": "x", "type": "service", "boundary": "a"},
                        {"name": "x", "type": "service", "boundary": "a"},
                    ],
                }
            )

    def test_unknown_boundary_is_an_error(self):
        with self.assertRaises(ArchitectureError):
            parse_architecture(
                {
                    "system": "s",
                    "trust_boundaries": ["a"],
                    "components": [{"name": "x", "type": "service", "boundary": "b"}],
                }
            )

    def test_unknown_component_in_a_flow_is_an_error(self):
        with self.assertRaises(ArchitectureError):
            parse_architecture(
                {
                    "system": "s",
                    "trust_boundaries": ["a"],
                    "components": [{"name": "x", "type": "service", "boundary": "a"}],
                    "data_flows": [{"from": "x", "to": "ghost"}],
                }
            )

    def test_unknown_component_type_is_an_error(self):
        with self.assertRaises(ArchitectureError):
            parse_architecture(
                {
                    "system": "s",
                    "trust_boundaries": ["a"],
                    "components": [{"name": "x", "type": "mainframe", "boundary": "a"}],
                }
            )

    def test_boundaries_may_be_objects(self):
        parsed = parse_architecture(
            {
                "system": "s",
                "trust_boundaries": [{"name": "internet"}, {"name": "internal"}],
                "components": [],
            }
        )
        self.assertEqual(parsed.boundaries, ("internet", "internal"))

    def test_duplicate_boundary_is_an_error(self):
        with self.assertRaises(ArchitectureError):
            parse_architecture(
                {"system": "s", "trust_boundaries": ["a", "a"], "components": []}
            )

    def test_controls_may_be_a_single_string(self):
        parsed = parse_architecture(
            {
                "system": "s",
                "trust_boundaries": ["a"],
                "components": [
                    {"name": "x", "type": "service", "boundary": "a", "controls": "TLS"}
                ],
            }
        )
        self.assertEqual(parsed.components["x"].controls, frozenset({"tls"}))

    def test_non_boolean_flag_is_an_error(self):
        with self.assertRaises(ArchitectureError):
            parse_architecture(
                {
                    "system": "s",
                    "trust_boundaries": ["a"],
                    "components": [{"name": "x", "type": "service", "boundary": "a"}],
                    "data_flows": [{"from": "x", "to": "x", "authenticated": "yes"}],
                }
            )


class LoadingTests(unittest.TestCase):
    def _write(self, name, text):
        directory = tempfile.mkdtemp()
        path = Path(directory) / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_json_file(self):
        path = self._write(
            "arch.json",
            json.dumps(
                {
                    "system": "From a file",
                    "trust_boundaries": ["a"],
                    "components": [{"name": "x", "type": "service", "boundary": "a"}],
                }
            ),
        )
        parsed = load_architecture(path)
        self.assertEqual(parsed.system, "From a file")
        self.assertTrue(parsed.source.endswith("arch.json"))

    def test_invalid_json_is_an_error(self):
        path = self._write("arch.json", "{not json")
        with self.assertRaises(ArchitectureError):
            load_architecture(path)

    @unittest.skipUnless(HAVE_YAML, "PyYAML is not installed")
    def test_yaml_file(self):
        path = self._write(
            "arch.yaml",
            "system: From yaml\ntrust_boundaries: [a]\ncomponents:\n  - name: x\n    type: service\n    boundary: a\n",
        )
        self.assertEqual(load_architecture(path).system, "From yaml")

    def test_example_file_in_the_repository_loads(self):
        example = Path(__file__).resolve().parents[1] / "examples" / "architecture.json"
        parsed = load_architecture(example)
        self.assertGreaterEqual(len(parsed.components), 3)
        self.assertGreaterEqual(len(parsed.flows), 3)


class FlowApplicabilityTests(unittest.TestCase):
    def test_spoofing_raised_when_the_flow_is_unauthenticated(self):
        model = build_model(architecture(data_flows=[{"from": "client", "to": "api", "authenticated": False}]))
        self.assertIn("S", categories(model, "client -> api"))

    def test_spoofing_raised_when_authentication_is_unstated_and_the_flow_crosses(self):
        model = build_model(architecture())
        self.assertIn("S", categories(model, "client -> api"))

    def test_spoofing_addressed_when_the_flow_states_authentication(self):
        model = build_model(architecture(data_flows=[{"from": "client", "to": "api", "authenticated": True}]))
        self.assertNotIn("S", categories(model, "client -> api"))
        self.assertIn("S", addressed_categories(model, "client -> api"))

    def test_spoofing_not_raised_inside_one_boundary(self):
        model = build_model(
            architecture(data_flows=[{"from": "api", "to": "db", "data": ["pii"], "encrypted": True}])
        )
        self.assertNotIn("S", categories(model, "api -> db"))

    def test_tampering_raised_on_an_unencrypted_crossing_flow(self):
        model = build_model(architecture(data_flows=[{"from": "client", "to": "api"}]))
        self.assertIn("T", categories(model, "client -> api"))

    def test_tampering_addressed_when_the_flow_is_encrypted(self):
        model = build_model(
            architecture(data_flows=[{"from": "client", "to": "api", "encrypted": True}])
        )
        self.assertNotIn("T", categories(model, "client -> api"))
        self.assertIn("T", addressed_categories(model, "client -> api"))

    def test_repudiation_raised_when_the_flow_is_not_logged(self):
        model = build_model(architecture(data_flows=[{"from": "client", "to": "api", "logged": False}]))
        self.assertIn("R", categories(model, "client -> api"))

    def test_repudiation_addressed_when_the_flow_is_logged(self):
        model = build_model(architecture(data_flows=[{"from": "client", "to": "api", "logged": True}]))
        self.assertNotIn("R", categories(model, "client -> api"))
        self.assertIn("R", addressed_categories(model, "client -> api"))

    def test_information_disclosure_raised_for_sensitive_data_in_the_clear(self):
        model = build_model(
            architecture(
                data_flows=[{"from": "client", "to": "api", "data": ["user credentials"]}]
            )
        )
        disclosure = [t for t in threats_for(model, "client -> api") if t.category == "I"]
        self.assertEqual(len(disclosure), 1)
        self.assertEqual(disclosure[0].severity, Severity.HIGH)

    def test_information_disclosure_addressed_when_encrypted(self):
        model = build_model(
            architecture(
                data_flows=[
                    {"from": "client", "to": "api", "data": ["user credentials"], "encrypted": True}
                ]
            )
        )
        self.assertNotIn("I", categories(model, "client -> api"))

    def test_denial_of_service_raised_when_the_receiver_is_internet_facing(self):
        model = build_model(architecture())
        self.assertIn("D", categories(model, "client -> api"))

    def test_denial_of_service_not_raised_for_an_internal_receiver(self):
        model = build_model(
            architecture(
                components=[
                    {"name": "api", "type": "service", "boundary": "internal"},
                    {"name": "db", "type": "datastore", "boundary": "internal", "stores": ["pii"]},
                ],
                data_flows=[{"from": "api", "to": "db", "data": ["pii"]}],
            )
        )
        self.assertNotIn("D", categories(model, "api -> db"))

    def test_elevation_raised_when_the_flow_enters_a_more_trusted_boundary(self):
        model = build_model(architecture())
        self.assertIn("E", categories(model, "client -> api"))

    def test_elevation_not_raised_when_the_flow_leaves_a_more_trusted_boundary(self):
        model = build_model(
            architecture(
                data_flows=[{"from": "api", "to": "client", "data": ["marks"]}],
            )
        )
        self.assertNotIn("E", categories(model, "api -> client"))

    def test_flow_threats_carry_a_statement_a_reason_and_a_mitigation(self):
        model = build_model(architecture())
        for threat in threats_for(model, "client -> api"):
            self.assertTrue(threat.statement.strip())
            self.assertTrue(threat.why.strip())
            self.assertTrue(threat.mitigation.strip())
            self.assertEqual(threat.element_kind, "data flow")

    def test_every_category_is_a_stride_category(self):
        model = build_model(architecture())
        for threat in model.threats:
            self.assertIn(threat.category, CATEGORIES)
            self.assertEqual(threat.name, CATEGORIES[threat.category])


class ComponentApplicabilityTests(unittest.TestCase):
    def test_service_spoofing_raised_without_authentication(self):
        model = build_model(architecture())
        self.assertIn("S", categories(model, "api"))

    def test_service_spoofing_addressed_by_a_stated_control(self):
        model = build_model(
            architecture(
                components=[
                    {
                        "name": "api",
                        "type": "service",
                        "boundary": "internal",
                        "controls": ["mTLS between services"],
                    }
                ]
            )
        )
        self.assertNotIn("S", categories(model, "api"))
        self.assertIn("S", addressed_categories(model, "api"))

    def test_datastore_tampering_raised_without_an_integrity_control(self):
        model = build_model(architecture())
        self.assertIn("T", categories(model, "db"))

    def test_datastore_tampering_addressed_by_an_integrity_control(self):
        model = build_model(
            architecture(
                components=[
                    {
                        "name": "db",
                        "type": "datastore",
                        "boundary": "internal",
                        "stores": ["pii"],
                        "controls": ["integrity checks on write"],
                    }
                ]
            )
        )
        self.assertNotIn("T", categories(model, "db"))

    def test_service_tampering_raised_when_internet_facing_without_validation(self):
        model = build_model(architecture())
        self.assertIn("T", categories(model, "api"))

    def test_service_tampering_addressed_by_validation(self):
        model = build_model(
            architecture(
                components=[
                    {
                        "name": "api",
                        "type": "service",
                        "boundary": "internal",
                        "internet_facing": True,
                        "controls": ["schema validation"],
                    }
                ]
            )
        )
        self.assertNotIn("T", categories(model, "api"))

    def test_repudiation_raised_without_logging(self):
        model = build_model(architecture())
        self.assertIn("R", categories(model, "api"))

    def test_repudiation_addressed_by_logging(self):
        model = build_model(
            architecture(
                components=[
                    {
                        "name": "api",
                        "type": "service",
                        "boundary": "internal",
                        "controls": ["audit log"],
                    }
                ]
            )
        )
        self.assertNotIn("R", categories(model, "api"))

    def test_client_is_not_given_a_repudiation_threat(self):
        model = build_model(architecture())
        self.assertNotIn("R", categories(model, "client"))

    def test_information_disclosure_raised_for_unencrypted_sensitive_storage(self):
        model = build_model(architecture())
        self.assertIn("I", categories(model, "db"))

    def test_information_disclosure_addressed_by_encryption_at_rest(self):
        model = build_model(
            architecture(
                components=[
                    {
                        "name": "db",
                        "type": "datastore",
                        "boundary": "internal",
                        "stores": ["pii"],
                        "controls": ["encryption at rest"],
                    }
                ]
            )
        )
        self.assertNotIn("I", categories(model, "db"))

    def test_information_disclosure_not_raised_for_a_store_of_nothing_sensitive(self):
        model = build_model(
            architecture(
                components=[
                    {"name": "db", "type": "datastore", "boundary": "internal", "stores": ["cache entries"]}
                ]
            )
        )
        self.assertNotIn("I", categories(model, "db"))

    def test_denial_of_service_raised_for_an_internet_facing_service(self):
        model = build_model(architecture())
        self.assertIn("D", categories(model, "api"))

    def test_denial_of_service_addressed_by_rate_limiting(self):
        model = build_model(
            architecture(
                components=[
                    {
                        "name": "api",
                        "type": "service",
                        "boundary": "internal",
                        "internet_facing": True,
                        "controls": ["rate limiting"],
                    }
                ]
            )
        )
        self.assertNotIn("D", categories(model, "api"))

    def test_client_is_not_given_a_denial_of_service_threat(self):
        model = build_model(architecture())
        self.assertNotIn("D", categories(model, "client"))

    def test_elevation_raised_for_a_service_that_authenticates_without_authorisation(self):
        model = build_model(architecture())
        self.assertIn("E", categories(model, "api"))

    def test_elevation_addressed_by_an_authorisation_control(self):
        model = build_model(
            architecture(
                components=[
                    {
                        "name": "api",
                        "type": "service",
                        "boundary": "internal",
                        "authenticates": True,
                        "controls": ["RBAC on every action"],
                    }
                ]
            )
        )
        self.assertNotIn("E", categories(model, "api"))

    def test_datastore_without_least_privilege_gets_an_elevation_threat(self):
        model = build_model(architecture())
        self.assertIn("E", categories(model, "db"))


class ModelShapeTests(unittest.TestCase):
    def test_model_is_deterministic(self):
        first = render_text(build_model(architecture()))
        second = render_text(build_model(architecture()))
        self.assertEqual(first, second)

    def test_counts_match_the_threat_list(self):
        model = build_model(architecture())
        payload = model.to_dict()
        self.assertEqual(payload["summary"]["threats"], len(payload["threats"]))
        total = sum(payload["summary"]["by_severity"].values())
        self.assertEqual(total, len(payload["threats"]))
        self.assertEqual(sum(payload["summary"]["by_category"].values()), len(payload["threats"]))

    def test_addressed_entries_carry_the_control(self):
        model = build_model(architecture())
        for entry in model.addressed:
            self.assertTrue(entry.control.strip())

    def test_no_flows_produces_a_note(self):
        model = build_model(architecture(data_flows=[]))
        self.assertTrue(any("No data flows" in note for note in model.notes))

    def test_datastore_without_contents_produces_a_note(self):
        model = build_model(
            architecture(
                components=[{"name": "db", "type": "datastore", "boundary": "internal"}],
                data_flows=[],
            )
        )
        self.assertTrue(any("nothing listed in 'stores'" in note for note in model.notes))

    def test_text_has_a_header_and_the_elements(self):
        text = render_text(build_model(architecture()))
        self.assertIn("STRIDE threat model: Test system", text)
        self.assertIn("client -> api", text)
        self.assertIn("== Data flows ==", text)
        self.assertIn("== Components ==", text)

    def test_text_shows_addressed_categories(self):
        text = render_text(
            build_model(architecture(data_flows=[{"from": "client", "to": "api", "authenticated": True}]))
        )
        self.assertIn("addressed: Spoofing", text)

    def test_text_lists_a_mitigation_per_threat(self):
        model = build_model(architecture())
        text = render_text(model)
        self.assertEqual(text.count("Mitigation:"), len(model.threats))

    def test_text_has_a_category_summary(self):
        text = render_text(build_model(architecture()))
        self.assertIn("== Summary by category ==", text)
        for name in CATEGORIES.values():
            self.assertIn(name, text)


class CommandLineTests(unittest.TestCase):
    def test_text_output_exits_zero(self):
        from appsec_review.cli import main
        import contextlib
        import io

        example = Path(__file__).resolve().parents[1] / "examples" / "architecture.json"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["threat-model", str(example)])
        self.assertEqual(code, 0)
        self.assertIn("STRIDE threat model", out.getvalue())

    def test_json_output_parses(self):
        from appsec_review.cli import main
        import contextlib
        import io

        example = Path(__file__).resolve().parents[1] / "examples" / "architecture.json"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["threat-model", str(example), "--format", "json"])
        payload = json.loads(out.getvalue())
        self.assertGreater(len(payload["threats"]), 0)
        self.assertEqual(payload["tool"], "appsec-review")

    def test_broken_file_exits_two(self):
        from appsec_review.cli import main
        import contextlib
        import io

        directory = tempfile.mkdtemp()
        path = Path(directory) / "broken.json"
        path.write_text("{", encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["threat-model", str(path)])
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", err.getvalue())

    def test_output_file_is_written(self):
        from appsec_review.cli import main

        example = Path(__file__).resolve().parents[1] / "examples" / "architecture.json"
        directory = tempfile.mkdtemp()
        target = Path(directory) / "model.txt"
        code = main(["threat-model", str(example), "-o", str(target)])
        self.assertEqual(code, 0)
        self.assertIn("STRIDE threat model", target.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
