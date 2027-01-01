"""Suppressions: recording that a finding is known and accepted.

A review tool that cannot be told "yes, I know about that one" gets switched
off. The point of this module is to allow that without hiding anything: every
suppression carries where it came from and why, and the scan reports what it
suppressed and how many.

Three ways to suppress, in the order a reviewer reaches for them:

1. A comment on the finding's line, or on the line above it::

       cursor.execute(sql % name)  # appsec-review: ignore R004 -- values are ints
       # appsec-review: ignore R004, R005 -- generated migration
       os.system(command)

   Only real comments count: the directive is read from the token stream, so the
   same text inside a string literal is not a suppression.

2. A command line option, repeatable, as ``RULE`` or ``RULE:PATH_GLOB``::

       appsec-review scan . --ignore R004:migrations/*

3. A committed config file, ``.appsec-review.json`` in the working directory
   (or the file named by ``--config``)::

       {"ignore": [{"rule": "R004", "path": "migrations/*", "reason": "generated SQL"}]}

A suppressed finding is never silently dropped: it leaves ``findings`` and lands
in ``suppressed``, and the summary counts it.
"""

from __future__ import annotations

import io
import json
import tokenize
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path

from .models import Finding, SourceFile

#: The text a comment has to contain to be a directive.
DIRECTIVE = "appsec-review: ignore"

WILDCARD = "*"

DEFAULT_CONFIG = ".appsec-review.json"


class SuppressionError(ValueError):
    """A suppression could not be understood."""


@dataclass(frozen=True)
class Ignore:
    """One suppression rule."""

    rule: str
    path: str = WILDCARD
    reason: str = ""
    source: str = "config"
    line: int | None = None

    def matches(self, finding: Finding) -> bool:
        if self.rule not in (WILDCARD, finding.rule_id):
            return False
        if self.path != WILDCARD and not _path_matches(finding.path, self.path):
            return False
        if self.line is not None and finding.line not in (self.line, self.line + 1):
            return False
        return True

    def describe(self) -> str:
        where = f" on line {self.line}" if self.line is not None else f" for {self.path}"
        return f"{self.rule}{where} ({self.source})"


@dataclass(frozen=True)
class Suppressed:
    """A finding that was waved through, with the reason it was."""

    finding: Finding
    reason: str
    source: str

    def to_dict(self) -> dict:
        payload = self.finding.to_dict()
        payload["suppressed_by"] = self.source
        payload["reason"] = self.reason
        return payload


def _path_forms(path: str) -> list[str]:
    text = path.replace("\\", "/")
    prefix = "/" if text.startswith("/") else ""
    parts = [part for part in text.split("/") if part]
    return [
        (prefix if index == 0 else "") + "/".join(parts[index:])
        for index in range(len(parts))
    ]


def _path_matches(path: str, pattern: str) -> bool:
    candidates = [pattern]
    if pattern.endswith("/*"):
        candidates.append(pattern[:-2])
    return any(
        fnmatch(form, candidate) for form in _path_forms(path) for candidate in candidates
    )


def parse_directive(comment: str, line: int) -> Ignore | None:
    """Read one comment. Returns ``None`` when it is not a directive."""
    text = comment.lstrip("#").strip()
    if DIRECTIVE not in text:
        return None
    rest = text.split(DIRECTIVE, 1)[1].strip()
    reason = ""
    if "--" in rest:
        rest, reason = rest.split("--", 1)
        rest, reason = rest.strip(), reason.strip()
    if not rest:
        raise SuppressionError(f"line {line}: '{DIRECTIVE}' needs at least one rule id")
    rules = [part.strip().upper() for part in rest.split(",") if part.strip()]
    if not rules:
        raise SuppressionError(f"line {line}: '{DIRECTIVE}' needs at least one rule id")
    for rule in rules:
        if rule != WILDCARD and not (rule.startswith("R") and rule[1:].isdigit()):
            raise SuppressionError(
                f"line {line}: '{rule}' is not a rule id; use R001, a comma separated "
                f"list, or * for every rule"
            )
    # One Ignore per rule id, so a directive naming two rules reads as two.
    return Ignore(rule="|".join(rules), reason=reason, source="comment", line=line)


def _split_rules(ignore: Ignore) -> list[Ignore]:
    return [
        Ignore(rule=rule, path=ignore.path, reason=ignore.reason, source=ignore.source, line=ignore.line)
        for rule in ignore.rule.split("|")
    ]


def comment_ignores(source: SourceFile) -> list[Ignore]:
    """Every suppression directive written in the file's real comments."""
    found: list[Ignore] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source.text).readline)
        for token in tokens:
            if token.type != tokenize.COMMENT:
                continue
            ignore = parse_directive(token.string, token.start[0])
            if ignore is not None:
                found.extend(_split_rules(ignore))
    except (tokenize.TokenError, IndentationError):
        # A file that does not tokenise cleanly still gets scanned; it just
        # cannot carry comment directives.
        return found
    return found


def parse_option(text: str) -> Ignore:
    """Read one ``--ignore`` value: ``R004`` or ``R004:migrations/*``."""
    rule, _, path = text.partition(":")
    rule = rule.strip().upper()
    if rule != WILDCARD and not (rule.startswith("R") and rule[1:].isdigit()):
        raise SuppressionError(f"'{text}' does not start with a rule id (R001, R002, ...)")
    return Ignore(rule=rule, path=path.strip() or WILDCARD, source="option")


def load_config(path: str | Path) -> list[Ignore]:
    """Read a config file's ``ignore`` list."""
    file_path = Path(path)
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except OSError as error:
        raise SuppressionError(f"{file_path}: {error}") from None
    except json.JSONDecodeError as error:
        raise SuppressionError(f"{file_path}: not valid JSON - {error}") from None
    if not isinstance(data, dict):
        raise SuppressionError(f"{file_path}: the config must be a JSON object")
    entries = data.get("ignore", [])
    if not isinstance(entries, list):
        raise SuppressionError(f"{file_path}: 'ignore' must be a list")
    ignores: list[Ignore] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise SuppressionError(f"{file_path}: ignore entry {index + 1} must be an object")
        rule = str(entry.get("rule", "")).strip().upper()
        if rule != WILDCARD and not (rule.startswith("R") and rule[1:].isdigit()):
            raise SuppressionError(
                f"{file_path}: ignore entry {index + 1} needs a rule id (R001, ...)"
            )
        ignores.append(
            Ignore(
                rule=rule,
                path=str(entry.get("path", WILDCARD)).strip() or WILDCARD,
                reason=str(entry.get("reason", "")).strip(),
                source=f"config:{file_path.name}",
            )
        )
    return ignores


def first_match(finding: Finding, ignores: list[Ignore]) -> Ignore | None:
    for ignore in ignores:
        if ignore.matches(finding):
            return ignore
    return None
