"""Walk a path, parse every Python file and collect the findings."""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path

from . import rules, suppressions, tuning
from .models import Finding, Severity, SourceFile
from .suppressions import Ignore, Suppressed

#: Directories that never hold first-party source worth reviewing.
SKIP_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    ".eggs",
    "build",
    "dist",
    "site-packages",
}


@dataclass
class ScanResult:
    """Everything one scan produced."""

    targets: list[str]
    files: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    suppressed: list[Suppressed] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    lines_scanned: int = 0
    tuning: dict | None = None
    reflections: dict[str, dict] = field(default_factory=dict)

    def finding_payload(self, finding: Finding) -> dict:
        """One finding as JSON, with the fingerprint a verdict refers to."""
        payload = finding.to_dict()
        key = tuning.fingerprint(finding)
        payload["fingerprint"] = key
        if key in self.reflections:
            payload.update(self.reflections[key])
        return payload

    def count_by_severity(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def count_by_rule(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.rule_id] = counts.get(finding.rule_id, 0) + 1
        return dict(sorted(counts.items()))

    def count_suppressed_by_rule(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for entry in self.suppressed:
            rule_id = entry.finding.rule_id
            counts[rule_id] = counts.get(rule_id, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict:
        payload = {
            "tool": "appsec-review",
            "targets": list(self.targets),
            "files_scanned": len(self.files),
            "lines_scanned": self.lines_scanned,
            "summary": {
                "total": len(self.findings),
                "suppressed": len(self.suppressed),
                "by_severity": self.count_by_severity(),
                "by_rule": self.count_by_rule(),
                "suppressed_by_rule": self.count_suppressed_by_rule(),
            },
            "skipped": [{"path": path, "reason": reason} for path, reason in self.skipped],
            "findings": [self.finding_payload(finding) for finding in self.findings],
            "suppressed": [entry.to_dict() for entry in self.suppressed],
        }
        if self.tuning is not None:
            payload["tuning"] = self.tuning
        return payload


def _path_forms(path: Path) -> list[str]:
    """The full path plus every trailing part of it.

    Matching on the trailing parts is what lets a pattern like ``vendor/*``
    apply to a tree that lives under a temporary directory, and what lets it
    prune the directory itself rather than only the files inside it.
    """
    text = path.as_posix()
    prefix = "/" if text.startswith("/") else ""
    parts = [part for part in text.split("/") if part]
    return [
        (prefix if index == 0 else "") + "/".join(parts[index:])
        for index in range(len(parts))
    ]


def _excluded(path: Path, patterns: list[str]) -> bool:
    forms = _path_forms(path)
    for pattern in patterns:
        candidates = [pattern]
        if pattern.endswith("/*"):
            candidates.append(pattern[:-2])
        for candidate in candidates:
            if any(fnmatch.fnmatch(form, candidate) for form in forms):
                return True
    return False


def iter_python_files(targets: list[str], exclude: list[str] | None = None) -> list[Path]:
    """Every ``.py`` file under the targets, in a stable order."""
    patterns = list(exclude or [])
    found: list[Path] = []
    for target in targets:
        path = Path(target)
        if path.is_file():
            if path.suffix == ".py" and not _excluded(path, patterns):
                found.append(path)
            continue
        if not path.is_dir():
            continue
        for root, directories, filenames in os.walk(path):
            directories[:] = sorted(
                name
                for name in directories
                if name not in SKIP_DIRECTORIES
                and not _excluded(Path(root) / name, patterns)
            )
            for filename in sorted(filenames):
                candidate = Path(root) / filename
                if candidate.suffix != ".py":
                    continue
                if _excluded(candidate, patterns):
                    continue
                found.append(candidate)
    return sorted(found)


def scan_source(
    text: str,
    path: str = "<memory>",
    min_severity: Severity = Severity.INFO,
    ignores: list[Ignore] | None = None,
) -> list[Finding]:
    """Scan one piece of source held in a string. Used by the tests.

    Findings suppressed by a comment directive or by ``ignores`` are left out;
    use :func:`scan_targets` when the count of suppressed findings matters.
    """
    source = SourceFile.from_text(text, path)
    file_ignores = suppressions.comment_ignores(source) + list(ignores or [])
    findings = [
        finding
        for finding in rules.run_all(source)
        if finding.severity.at_least(min_severity)
        and suppressions.first_match(finding, file_ignores) is None
    ]
    return sorted(findings, key=Finding.sort_key)


def scan_targets(
    targets: list[str],
    exclude: list[str] | None = None,
    min_severity: Severity = Severity.INFO,
    ignores: list[Ignore] | None = None,
) -> ScanResult:
    """Scan files and directories and return findings plus what was skipped."""
    result = ScanResult(targets=list(targets))
    for path in iter_python_files(targets, exclude):
        display = str(path).replace(os.sep, "/")
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            result.skipped.append((display, f"unreadable: {error}"))
            continue
        try:
            source = SourceFile.from_text(text, display)
        except SyntaxError as error:
            result.skipped.append(
                (display, f"syntax error on line {error.lineno}: {error.msg}")
            )
            continue
        result.files.append(display)
        result.lines_scanned += len(source.lines)
        file_ignores = suppressions.comment_ignores(source) + list(ignores or [])
        for finding in rules.run_all(source):
            if not finding.severity.at_least(min_severity):
                continue
            match = suppressions.first_match(finding, file_ignores)
            if match is None:
                result.findings.append(finding)
            else:
                result.suppressed.append(Suppressed(finding, match.reason, match.source))
    result.findings.sort(key=Finding.sort_key)
    return result
