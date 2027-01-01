"""SARIF 2.1.0 output, so the findings land in a code-scanning dashboard.

GitHub code scanning, and most other review tools, read SARIF rather than our
own JSON. The mapping this module applies is deliberately narrow:

* a finding becomes one result, keyed by its rule;
* our severity becomes a SARIF level: critical and high are errors, medium is a
  warning, low and info are notes;
* the CWE id and the OWASP category travel as rule tags, and the severity also
  becomes ``security-severity``, which is the number GitHub sorts on;
* the fingerprint the verdict store already uses becomes the result's
  ``partialFingerprints`` entry, so a finding keeps its identity across runs and
  a fixed alert is recognised as fixed.

Nothing here reads the network or a schema file: the output is built from the
specification's required members, and ``tests/test_sarif.py`` checks them.
"""

from __future__ import annotations

import json

from . import __version__, rules, tuning
from .models import Finding, Severity

SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/ar-yan9/appsec-review"

#: SARIF only has three levels; our five severities fold into them.
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

#: GitHub ranks alerts by this number, on the CVSS 0-10 scale.
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def _tags(info) -> list[str]:
    """GitHub links a CWE from the ``external/cwe/cwe-NNN`` tag form."""
    tags = ["security"]
    if info.cwe.upper().startswith("CWE-"):
        number = info.cwe.split("-", 1)[1].strip()
        if number.isdigit():
            tags.append(f"external/cwe/cwe-{int(number):03d}")
        else:
            tags.append(info.cwe)
    if info.owasp:
        tags.append("OWASP " + info.owasp.split(":")[0].strip())
    return tags


def _rule(info) -> dict:
    """One rule descriptor, as ``runs[].tool.driver.rules[]`` wants it."""
    return {
        "id": info.id,
        "shortDescription": {"text": info.title},
        "fullDescription": {"text": f"{info.title} ({info.cwe}, OWASP {info.owasp})."},
        "help": {
            "text": info.remediation,
            "markdown": info.remediation,
        },
        "defaultConfiguration": {"level": _LEVEL[info.severity]},
        "properties": {
            "tags": _tags(info),
            "security-severity": _SECURITY_SEVERITY[info.severity],
            "precision": "high",
        },
    }


def _region(finding: Finding) -> dict:
    region = {"startLine": max(1, finding.line), "startColumn": max(1, finding.column)}
    if finding.snippet:
        region["snippet"] = {"text": finding.snippet}
    return region


def _result(finding: Finding, rule_index: dict[str, int]) -> dict:
    result = {
        "ruleId": finding.rule_id,
        "level": _LEVEL[finding.severity],
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": finding.path.replace("\\", "/"),
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": _region(finding),
                }
            }
        ],
        "partialFingerprints": {"appsecReview/v1": tuning.fingerprint(finding)},
        "properties": {
            "cwe": finding.cwe,
            "owasp": finding.owasp,
            "remediation": finding.remediation,
        },
    }
    if finding.rule_id in rule_index:
        result["ruleIndex"] = rule_index[finding.rule_id]
    return result


def build(result) -> dict:
    """The whole document for one scan."""
    infos = list(rules.RULE_INFO)
    rule_index = {info.id: position for position, info in enumerate(infos)}
    run = {
        "tool": {
            "driver": {
                "name": "appsec-review",
                "version": __version__,
                "informationUri": INFORMATION_URI,
                "rules": [_rule(info) for info in infos],
            }
        },
        "results": [_result(finding, rule_index) for finding in result.findings],
        "columnKind": "utf16CodeUnits",
        "originalUriBaseIds": {"%SRCROOT%": {"uri": "./"}},
        "properties": {
            "filesScanned": len(result.files),
            "linesScanned": result.lines_scanned,
            "suppressed": len(result.suppressed),
        },
    }
    if result.suppressed:
        run["invocations"] = [
            {
                "executionSuccessful": True,
                "toolExecutionNotifications": [
                    {
                        "level": "note",
                        "message": {
                            "text": f"{len(result.suppressed)} finding(s) suppressed "
                            "by config or tuning and left out of the results."
                        },
                    }
                ],
            }
        ]
    return {
        "$schema": SCHEMA_URI,
        "version": "2.1.0",
        "runs": [run],
    }


def dumps(result) -> str:
    return json.dumps(build(result), indent=2, sort_keys=False)
