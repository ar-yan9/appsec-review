"""Adaptive rule tuning: a feedback loop over recorded reviewer verdicts.

A reviewer's verdict on a finding is the most useful data the tool never keeps.
This module keeps it, and uses it to tune what the next scan reports:

- a rule that keeps being marked a false positive for one part of a codebase is
  suppressed there, with the count it was based on;
- a rule that keeps being confirmed has its severity raised one step;
- shapes that keep being confirmed are proposed as candidates for a project
  rule.

Everything is deterministic and explainable: the same verdicts always produce
the same adjustments, and every adjustment carries the evidence it was based on.
Nothing is dropped silently - a finding suppressed by tuning is counted in the
same ``suppressed`` list as any other suppression, and every automatic decision
appears in the scan's ``tuning`` block.

The store is a small JSON file (``.appsec-review/verdicts.json`` by default),
meant to be committed so a team shares one set of verdicts. No service, no key,
no model: this layer runs offline.

Optionally - and only with ``--reflect`` - a local Ollama model can be asked to
look at a finding in context and say whether it looks exploitable, with a
confidence. If Ollama is not installed or not running, the scan carries on and
says that reflection was skipped. The test suite and CI never depend on it.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from datetime import date
from pathlib import Path

from . import rules
from .models import Finding, Severity

DEFAULT_STORE = Path(".appsec-review") / "verdicts.json"

TRUE_POSITIVE = "true-positive"
FALSE_POSITIVE = "false-positive"

#: How many verdicts of one kind it takes before the tool changes its behaviour.
DEFAULT_FALSE_POSITIVES = 3
DEFAULT_TRUE_POSITIVES = 3

#: How many confirmed findings of one shape before it is proposed as a rule.
DEFAULT_SHAPE_COUNT = 3

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "llama3"

_SEVERITY_LADDER = ["info", "low", "medium", "high", "critical"]


class TuningError(ValueError):
    """A verdict or a store could not be understood."""


# --------------------------------------------------------------------------
# fingerprints and verdicts
# --------------------------------------------------------------------------

def fingerprint(finding: Finding) -> str:
    """A stable id for a finding, so a verdict survives a moved line.

    The rule, the path and the offending code are hashed; the line number is
    not, because the same mistake moves down a file without becoming a
    different mistake.
    """
    basis = "|".join(
        (finding.rule_id, finding.path.replace("\\", "/"), " ".join(finding.snippet.split()))
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class Verdict:
    fingerprint: str
    rule_id: str
    path: str
    line: int
    verdict: str
    reason: str = ""
    recorded_at: str = ""

    def to_dict(self) -> dict:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "path": self.path,
            "line": self.line,
            "verdict": self.verdict,
            "reason": self.reason,
            "recorded_at": self.recorded_at,
        }


def _directory(path: str) -> str:
    parent = os.path.dirname(path.replace("\\", "/"))
    return "" if parent in ("", ".") else parent


def load_store(path: str | Path = DEFAULT_STORE) -> list[Verdict]:
    file_path = Path(path)
    if not file_path.exists():
        return []
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except OSError as error:
        raise TuningError(f"{file_path}: {error}") from None
    except json.JSONDecodeError as error:
        raise TuningError(f"{file_path}: not valid JSON - {error}") from None
    if not isinstance(data, dict):
        raise TuningError(f"{file_path}: the store must be a JSON object")
    entries = data.get("verdicts", [])
    if not isinstance(entries, list):
        raise TuningError(f"{file_path}: 'verdicts' must be a list")
    verdicts: list[Verdict] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise TuningError(f"{file_path}: verdict {index + 1} must be an object")
        kind = str(entry.get("verdict", "")).strip()
        if kind not in (TRUE_POSITIVE, FALSE_POSITIVE):
            raise TuningError(
                f"{file_path}: verdict {index + 1} must be '{TRUE_POSITIVE}' or '{FALSE_POSITIVE}'"
            )
        verdicts.append(
            Verdict(
                fingerprint=str(entry.get("fingerprint", "")),
                rule_id=str(entry.get("rule_id", "")).upper(),
                path=str(entry.get("path", "")),
                line=int(entry.get("line", 0) or 0),
                verdict=kind,
                reason=str(entry.get("reason", "")),
                recorded_at=str(entry.get("recorded_at", "")),
            )
        )
    return verdicts


def save_store(verdicts: list[Verdict], path: str | Path = DEFAULT_STORE) -> Path:
    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(verdicts, key=lambda item: (item.rule_id, item.path, item.fingerprint))
    payload = {"version": 1, "verdicts": [verdict.to_dict() for verdict in ordered]}
    file_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return file_path


def record(
    verdict: Verdict, path: str | Path = DEFAULT_STORE
) -> tuple[list[Verdict], Path]:
    """Add or replace a verdict, keyed by fingerprint. Returns the new store."""
    verdicts = [entry for entry in load_store(path) if entry.fingerprint != verdict.fingerprint]
    verdicts.append(verdict)
    written = save_store(verdicts, path)
    return verdicts, written


# --------------------------------------------------------------------------
# what the verdicts change
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Adjustment:
    kind: str  # "suppress" or "raise"
    rule_id: str
    target: str
    reason: str
    evidence: str
    value: str = ""  # for a raise: the severity it raises to

    def to_dict(self) -> dict:
        payload = {
            "kind": self.kind,
            "rule": self.rule_id,
            "target": self.target,
            "reason": self.reason,
            "evidence": self.evidence,
        }
        if self.value:
            payload["severity"] = self.value
        return payload


def adjust(
    verdicts: list[Verdict],
    min_false_positives: int = DEFAULT_FALSE_POSITIVES,
    min_true_positives: int = DEFAULT_TRUE_POSITIVES,
) -> list[Adjustment]:
    """Turn recorded verdicts into suppressions and severity changes."""
    adjustments: list[Adjustment] = []

    groups: dict[tuple[str, str], list[Verdict]] = {}
    for verdict in verdicts:
        groups.setdefault((verdict.rule_id, _directory(verdict.path)), []).append(verdict)

    for (rule_id, directory), entries in sorted(groups.items()):
        false_positives = sum(1 for entry in entries if entry.verdict == FALSE_POSITIVE)
        confirmed = sum(1 for entry in entries if entry.verdict == TRUE_POSITIVE)
        if false_positives >= min_false_positives and confirmed == 0:
            target = f"{directory}/*" if directory else "*"
            adjustments.append(
                Adjustment(
                    kind="suppress",
                    rule_id=rule_id,
                    target=target,
                    reason=(
                        f"{rule_id} suppressed for {target} automatically: "
                        f"{false_positives} false positives recorded there and none confirmed"
                    ),
                    evidence=f"{false_positives} false positives, 0 confirmed",
                )
            )

    totals: dict[str, list[Verdict]] = {}
    for verdict in verdicts:
        totals.setdefault(verdict.rule_id, []).append(verdict)
    for rule_id, entries in sorted(totals.items()):
        confirmed = sum(1 for entry in entries if entry.verdict == TRUE_POSITIVE)
        if confirmed < min_true_positives:
            continue
        current = _declared_severity(rule_id)
        if current is None:
            continue
        index = _SEVERITY_LADDER.index(current.value)
        if index >= len(_SEVERITY_LADDER) - 1:
            continue
        raised = Severity(_SEVERITY_LADDER[index + 1])
        adjustments.append(
            Adjustment(
                kind="raise",
                rule_id=rule_id,
                target="*",
                reason=(
                    f"{rule_id} raised from {current.value} to {raised.value}: "
                    f"{confirmed} confirmed findings recorded"
                ),
                evidence=f"{confirmed} confirmed",
                value=raised.value,
            )
        )
    return adjustments


def _declared_severity(rule_id: str) -> Severity | None:
    for info in rules.RULE_INFO:
        if info.id == rule_id:
            return info.severity
    return None


def apply_raises(result, adjustments: list[Adjustment]) -> list[str]:
    """Bump the severity of findings whose rule has been confirmed enough times."""
    raised = {
        adjustment.rule_id: Severity(adjustment.value)
        for adjustment in adjustments
        if adjustment.kind == "raise" and adjustment.value
    }
    notes = [adjustment.reason for adjustment in adjustments if adjustment.kind == "raise"]
    if not raised:
        return notes
    result.findings = sorted(
        (
            replace(finding, severity=raised[finding.rule_id])
            if finding.rule_id in raised
            else finding
            for finding in result.findings
        ),
        key=Finding.sort_key,
    )
    return notes


# --------------------------------------------------------------------------
# rule suggestions
# --------------------------------------------------------------------------

def leading_call(snippet: str) -> str:
    """The call a snippet starts with, e.g. ``os.system`` for ``os.system(x)``."""
    head = snippet.split("(", 1)[0].strip()
    head = head.split("=", 1)[-1].strip()
    head = head.rsplit(" ", 1)[-1].strip()
    return head


def suggest(
    result,
    verdicts: list[Verdict],
    min_shape_count: int = DEFAULT_SHAPE_COUNT,
) -> list[dict]:
    """Rule candidates and narrowings suggested by verdicts and a scan."""
    suggestions: list[dict] = []
    groups: dict[tuple[str, str], list[Verdict]] = {}
    for verdict in verdicts:
        groups.setdefault((verdict.rule_id, _directory(verdict.path)), []).append(verdict)

    for (rule_id, directory), entries in sorted(groups.items()):
        confirmed = [entry for entry in entries if entry.verdict == TRUE_POSITIVE]
        false_positives = [entry for entry in entries if entry.verdict == FALSE_POSITIVE]
        where = f"{directory}/" if directory else "the project root"
        if len(confirmed) >= min_shape_count:
            suggestions.append(
                {
                    "kind": "project-rule",
                    "rule": rule_id,
                    "where": where,
                    "count": len(confirmed),
                    "suggestion": (
                        f"{rule_id} keeps being confirmed in {where}: {len(confirmed)} times. "
                        "A project rule that names the exact shape would be more precise than "
                        "the general rule."
                    ),
                }
            )
        if len(false_positives) >= min_shape_count:
            suggestions.append(
                {
                    "kind": "narrow",
                    "rule": rule_id,
                    "where": where,
                    "count": len(false_positives),
                    "suggestion": (
                        f"{rule_id} keeps being marked false positive in {where}: "
                        f"{len(false_positives)} times. Narrow the rule for that path, or keep "
                        "the automatic suppression and note why."
                    ),
                }
            )

    shapes: dict[str, list[Finding]] = {}
    confirmed_fingerprints = {entry.fingerprint for entry in verdicts if entry.verdict == TRUE_POSITIVE}
    for finding in result.findings:
        if fingerprint(finding) not in confirmed_fingerprints:
            continue
        shape = leading_call(finding.snippet)
        if shape:
            shapes.setdefault(shape, []).append(finding)
    for shape, findings in sorted(shapes.items()):
        if len(findings) < min_shape_count:
            continue
        first = findings[0]
        suggestions.append(
            {
                "kind": "shape",
                "shape": shape,
                "count": len(findings),
                "example": f"{first.path}:{first.line}",
                "suggestion": (
                    f"`{shape}(...)` is confirmed {len(findings)} times (first at "
                    f"{first.path}:{first.line}). A rule for this shape in this codebase would "
                    "catch the variants the general rules miss."
                ),
            }
        )
    return suggestions


def render_suggestions(suggestions: list[dict], verdict_count: int) -> str:
    lines = [f"Rule suggestions - from {verdict_count} recorded verdicts and a scan", ""]
    if not suggestions:
        lines.append("Nothing to suggest yet: no rule has enough verdicts behind it.")
        return "\n".join(lines) + "\n"
    order = {"project-rule": 0, "narrow": 1, "shape": 2}
    for suggestion in sorted(suggestions, key=lambda item: order.get(item["kind"], 9)):
        lines.append(f"- {suggestion['suggestion']}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# optional reflection through a local Ollama model
# --------------------------------------------------------------------------

REFLECTION_PROMPT = """You are reviewing one static-analysis finding.

Rule: {rule} - {title}
File: {path}, line {line}
Code: {snippet}
Why the rule fired: {message}

Answer in two short lines:
1. exploitable: yes, no, or unclear - whether this code is exploitable in this context
2. confidence: a number from 0 to 1
Do not repeat the code back."""


def reflect(
    finding: Finding,
    model: str = DEFAULT_MODEL,
    url: str = DEFAULT_OLLAMA_URL,
    timeout: float = 20.0,
) -> dict:
    """Ask a local Ollama model about one finding. Never raises.

    Returns ``{"skipped": reason}`` when Ollama is not reachable, so a scan on a
    machine without it behaves exactly as before.
    """
    prompt = REFLECTION_PROMPT.format(
        rule=finding.rule_id,
        title=finding.title,
        path=finding.path,
        line=finding.line,
        snippet=finding.snippet,
        message=finding.message,
    )
    body = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode("utf-8")
    request = urllib.request.Request(
        f"{url.rstrip('/')}/api/generate",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, TimeoutError) as error:
        return {"skipped": f"Ollama not reachable at {url}: {error}"}
    except json.JSONDecodeError:
        return {"skipped": "Ollama answered with something that is not JSON"}
    text = str(payload.get("response", "")).strip()
    if not text:
        return {"skipped": "Ollama returned an empty answer"}
    return {"model": model, "reflection": text}


def add_subparsers(subparsers) -> None:
    """Register ``mark`` and ``suggest-rules`` on the main CLI."""
    mark = subparsers.add_parser(
        "mark",
        help="record a reviewer verdict on one finding",
        description="Record whether a finding was a true positive or a false positive. "
        "Verdicts live in .appsec-review/verdicts.json and tune later scans.",
    )
    mark.add_argument("fingerprint", metavar="FINGERPRINT", help="the finding's fingerprint")
    kind = mark.add_mutually_exclusive_group(required=True)
    kind.add_argument("--true-positive", action="store_true", help="the finding is real")
    kind.add_argument("--false-positive", action="store_true", help="the finding is noise")
    mark.add_argument("--reason", default="", metavar="TEXT", help="why, in your words")
    mark.add_argument(
        "--report",
        metavar="FILE",
        help="a scan report to read the finding's rule, path and line from",
    )
    mark.add_argument("--rule", metavar="RULE", help="rule id, when no report is given")
    mark.add_argument("--path", metavar="PATH", help="file path, when no report is given")
    mark.add_argument("--line", type=int, default=0, metavar="N")
    mark.add_argument("--store", metavar="FILE", default=str(DEFAULT_STORE))

    suggest = subparsers.add_parser(
        "suggest-rules",
        help="propose rule candidates from recorded verdicts",
        description="Read the verdict store, scan the given paths, and propose rule "
        "candidates and narrowings.",
    )
    suggest.add_argument("paths", nargs="+", metavar="PATH")
    suggest.add_argument("--verdicts", metavar="FILE", default=str(DEFAULT_STORE))
    suggest.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    suggest.add_argument("--format", choices=["text", "json"], default="text")
    suggest.add_argument("-o", "--output", metavar="FILE")


def run(args) -> int:
    """Run ``mark`` or ``suggest-rules``."""
    if args.command == "mark":
        return _run_mark(args)
    if args.command == "suggest-rules":
        return _run_suggest(args)
    raise TuningError(f"unknown command {args.command!r}")


def _run_mark(args) -> int:
    import sys

    kind = TRUE_POSITIVE if args.true_positive else FALSE_POSITIVE
    rule_id, path, line = (args.rule or "").upper(), args.path or "", args.line or 0
    if args.report:
        try:
            report = json.loads(Path(args.report).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            print(f"appsec-review: cannot read {args.report}: {error}", file=sys.stderr)
            return 2
        findings = report.get("findings", []) if isinstance(report, dict) else []
        match = next(
            (item for item in findings if item.get("fingerprint") == args.fingerprint), None
        )
        if match is None:
            print(
                f"appsec-review: no finding with fingerprint {args.fingerprint} in {args.report}",
                file=sys.stderr,
            )
            return 2
        rule_id, path, line = match["rule_id"], match["path"], int(match.get("line", 0) or 0)
    if not rule_id or not path:
        print(
            "appsec-review: give --report, or --rule and --path with the fingerprint",
            file=sys.stderr,
        )
        return 2
    verdict = Verdict(
        fingerprint=args.fingerprint,
        rule_id=rule_id,
        path=path,
        line=line,
        verdict=kind,
        reason=args.reason,
        recorded_at=date.today().isoformat(),
    )
    try:
        verdicts, written = record(verdict, args.store)
    except TuningError as error:
        print(f"appsec-review: {error}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "recorded": verdict.to_dict(),
                "store": str(written),
                "verdicts_in_store": len(verdicts),
            },
            indent=2,
        )
    )
    return 0


def _run_suggest(args) -> int:
    import sys

    from .scanner import scan_targets

    try:
        verdicts = load_store(args.verdicts)
    except TuningError as error:
        print(f"appsec-review: {error}", file=sys.stderr)
        return 2
    result = scan_targets(args.paths, exclude=args.exclude)
    suggestions = suggest(result, verdicts)
    payload = (
        json.dumps(
            {
                "tool": "appsec-review",
                "verdicts": len(verdicts),
                "findings": len(result.findings),
                "suggestions": suggestions,
            },
            indent=2,
        )
        + "\n"
        if args.format == "json"
        else render_suggestions(suggestions, len(verdicts))
    )
    if args.output:
        Path(args.output).write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")
    return 0


def reflect_all(result, model: str, url: str, limit: int = 25) -> list[str]:
    """Reflect on the findings, recording each answer against its fingerprint.

    Returns notes about anything skipped, so a scan without Ollama says so
    instead of quietly pretending nothing happened.
    """
    notes: list[str] = []
    for index, finding in enumerate(result.findings):
        if index >= limit:
            notes.append(f"reflection stopped after {limit} findings")
            break
        outcome = reflect(finding, model=model, url=url)
        if "skipped" in outcome:
            notes.append(outcome["skipped"])
            break
        result.reflections[fingerprint(finding)] = {
            "reflection": outcome["reflection"],
            "reflection_model": outcome["model"],
        }
    return notes
