"""Data types shared by the scanner and the reporters.

Everything here is plain standard library so the tool installs with no
third-party dependency.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from enum import Enum

_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


class Severity(str, Enum):
    """Severity of a finding, ordered from lowest to highest."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Position of this severity in the ladder, ``info`` being 0."""
        return _SEVERITY_ORDER.index(self.value)

    def at_least(self, floor: "Severity") -> bool:
        return self.rank >= floor.rank

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls(value.strip().lower())
        except ValueError:
            known = ", ".join(_SEVERITY_ORDER)
            raise ValueError(
                f"unknown severity {value!r}; expected one of: {known}"
            ) from None


@dataclass(frozen=True)
class Finding:
    """One insecure pattern found at one place in one file."""

    rule_id: str
    title: str
    severity: Severity
    path: str
    line: int
    column: int
    snippet: str
    message: str
    cwe: str
    owasp: str
    remediation: str

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "message": self.message,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "remediation": self.remediation,
        }

    def sort_key(self) -> tuple:
        """Worst first, then by file and line, then by rule."""
        return (-self.severity.rank, self.path, self.line, self.rule_id)


@dataclass(frozen=True)
class RuleInfo:
    """Static description of a detector, used by ``appsec-review rules``."""

    id: str
    title: str
    severity: Severity
    cwe: str
    owasp: str
    remediation: str

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "remediation": self.remediation,
        }


@dataclass
class SourceFile:
    """A parsed Python file, plus what the rules need to describe it."""

    path: str
    text: str
    tree: "ast.Module"
    lines: list[str]

    @classmethod
    def from_text(cls, text: str, path: str) -> "SourceFile":
        tree = ast.parse(text, filename=path)
        return cls(path=path, text=text, tree=tree, lines=text.splitlines())

    def snippet(self, lineno: int, width: int = 160) -> str:
        """The source line, stripped and shortened, for the report."""
        line = ""
        if 1 <= lineno <= len(self.lines):
            line = self.lines[lineno - 1].strip()
        if len(line) > width:
            line = line[: width - 3].rstrip() + "..."
        return line
