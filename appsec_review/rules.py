"""The detector rules.

Every rule works on the parsed syntax tree rather than on raw text. That is the
whole point: a rule fires on the construct itself (a call to ``eval``, a
``shell=True`` keyword, a ``.execute()`` whose argument is built by string
formatting) and never on a comment, a docstring or a variable that happens to be
called ``eval``.

Each rule carries a CWE identifier and the OWASP Top 10 (2021) category the CWE
falls under, so a finding can be read next to a threat model or a review
checklist without a second lookup.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator

from .models import Finding, RuleInfo, Severity, SourceFile

OWASP_INJECTION = "A03:2021 Injection"
OWASP_INTEGRITY = "A08:2021 Software and Data Integrity Failures"

SUBPROCESS_WITH_SHELL = "Command injection through a shell"
DYNAMIC_SQL = "SQL built by string formatting"
UNSAFE_EVAL = "Dynamic code execution with eval/exec"
UNSAFE_DESERIALISATION = "Deserialisation of untrusted data with pickle"
OS_SHELL_CALL = "Shell command run through os.system/os.popen"


# --------------------------------------------------------------------------
# small AST helpers
# --------------------------------------------------------------------------

def dotted_name(node: ast.AST) -> str:
    """``subprocess.run`` for an attribute chain, ``eval`` for a bare name."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def call_name(call: ast.Call) -> str:
    return dotted_name(call.func)


def keyword_value(call: ast.Call, name: str) -> ast.AST | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def is_constant(node: ast.AST | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def constant_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _finding(
    rule: "Rule",
    source: SourceFile,
    node: ast.AST,
    message: str,
    severity: Severity | None = None,
) -> Finding:
    return Finding(
        rule_id=rule.info.id,
        title=rule.info.title,
        severity=severity or rule.info.severity,
        path=source.path,
        line=getattr(node, "lineno", 0) or 0,
        column=getattr(node, "col_offset", 0) + 1,
        snippet=source.snippet(getattr(node, "lineno", 0) or 0),
        message=message,
        cwe=rule.info.cwe,
        owasp=rule.info.owasp,
        remediation=rule.info.remediation,
    )


# --------------------------------------------------------------------------
# R001 - eval() and exec()
# --------------------------------------------------------------------------

_EVAL_NAMES = {"eval", "exec", "builtins.eval", "builtins.exec"}


def check_dynamic_execution(source: SourceFile) -> Iterator[Finding]:
    for node in ast.walk(source.tree):
        if not isinstance(node, ast.Call):
            continue
        name = call_name(node)
        if name not in _EVAL_NAMES:
            continue
        yield _finding(
            R001,
            source,
            node,
            f"`{name}()` executes whatever Python it is handed. If any part of "
            "that string comes from a request, a file or another user, they can "
            "run code in this process.",
        )


# --------------------------------------------------------------------------
# R002 - pickle
# --------------------------------------------------------------------------

_PICKLE_NAMES = {
    "pickle.loads",
    "pickle.load",
    "_pickle.loads",
    "_pickle.load",
    "cPickle.loads",
    "cPickle.load",
}


def check_pickle(source: SourceFile) -> Iterator[Finding]:
    for node in ast.walk(source.tree):
        if not isinstance(node, ast.Call):
            continue
        name = call_name(node)
        if name not in _PICKLE_NAMES:
            continue
        yield _finding(
            R002,
            source,
            node,
            f"`{name}()` rebuilds arbitrary Python objects, and a pickle can "
            "name any callable to run while it is being loaded. Treat a pickle "
            "as code: only load one you produced yourself.",
        )


# --------------------------------------------------------------------------
# R003 - subprocess with a shell
# --------------------------------------------------------------------------

_SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
_ALWAYS_SHELL = {"getoutput", "getstatusoutput"}


def check_subprocess_shell(source: SourceFile) -> Iterator[Finding]:
    for node in ast.walk(source.tree):
        if not isinstance(node, ast.Call):
            continue
        name = call_name(node)
        if not name.startswith("subprocess."):
            continue
        function = name.rsplit(".", 1)[-1]
        if function in _SUBPROCESS_FUNCS:
            shell = keyword_value(node, "shell")
            if not is_constant(shell, True):
                continue
            yield _finding(
                R003,
                source,
                node,
                f"`{name}(..., shell=True)` hands the command line to a shell. "
                "Any argument built from input can then add its own command with "
                "`;`, `|` or `$()`.",
            )
        elif function in _ALWAYS_SHELL:
            yield _finding(
                R003,
                source,
                node,
                f"`{name}()` always runs its argument through a shell, so an "
                "argument built from input can append a second command.",
            )


# --------------------------------------------------------------------------
# R004 - SQL built by string formatting
# --------------------------------------------------------------------------

_EXECUTE_METHODS = {"execute", "executemany", "executescript"}


def dynamic_sql_kind(node: ast.AST) -> str | None:
    """How the SQL text was built, or ``None`` if it was not built dynamically."""
    if isinstance(node, ast.JoinedStr):
        return "an f-string"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        sides = (node.left, node.right)
        if any(constant_str(side) is not None for side in sides):
            return "string concatenation"
        if any(isinstance(side, ast.JoinedStr) for side in sides):
            return "string concatenation"
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return "%-formatting"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format" and constant_str(node.func.value) is not None:
            return "str.format()"
    return None


def check_dynamic_sql(source: SourceFile) -> Iterator[Finding]:
    for node in ast.walk(source.tree):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr not in _EXECUTE_METHODS or not node.args:
            continue
        kind = dynamic_sql_kind(node.args[0])
        if kind is None:
            continue
        yield _finding(
            R004,
            source,
            node,
            f"The SQL text is built with {kind} and then executed. Values "
            "interpolated this way become part of the statement, so a quote in "
            "a value can end the string and add its own SQL. Pass the values as "
            "the second argument to execute() and let the driver quote them.",
        )


# --------------------------------------------------------------------------
# R005 - os.system / os.popen
# --------------------------------------------------------------------------

_OS_SHELL_NAMES = {"os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4"}


def check_os_shell(source: SourceFile) -> Iterator[Finding]:
    for node in ast.walk(source.tree):
        if not isinstance(node, ast.Call):
            continue
        name = call_name(node)
        if name not in _OS_SHELL_NAMES:
            continue
        yield _finding(
            R005,
            source,
            node,
            f"`{name}()` runs its argument through the system shell, with no "
            "way to separate the command from its arguments. Use "
            "`subprocess.run([...])` with a list and no shell.",
        )


# --------------------------------------------------------------------------
# the registry
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    info: RuleInfo
    check: Callable[[SourceFile], Iterable[Finding]]


R001 = Rule(
    info=RuleInfo(
        id="R001",
        title=UNSAFE_EVAL,
        severity=Severity.HIGH,
        cwe="CWE-95",
        owasp=OWASP_INJECTION,
        remediation="Use ast.literal_eval() for data, or a small explicit parser. "
        "Never pass request data to eval() or exec().",
    ),
    check=check_dynamic_execution,
)

R002 = Rule(
    info=RuleInfo(
        id="R002",
        title=UNSAFE_DESERIALISATION,
        severity=Severity.HIGH,
        cwe="CWE-502",
        owasp=OWASP_INTEGRITY,
        remediation="Load JSON (json.loads) or another data-only format. If you "
        "must keep pickle, sign the payload and verify the signature before "
        "loading it.",
    ),
    check=check_pickle,
)

R003 = Rule(
    info=RuleInfo(
        id="R003",
        title=SUBPROCESS_WITH_SHELL,
        severity=Severity.HIGH,
        cwe="CWE-78",
        owasp=OWASP_INJECTION,
        remediation="Pass the command as a list and leave shell=False, for "
        "example subprocess.run([\"ping\", \"-c\", \"1\", host]).",
    ),
    check=check_subprocess_shell,
)

R004 = Rule(
    info=RuleInfo(
        id="R004",
        title=DYNAMIC_SQL,
        severity=Severity.HIGH,
        cwe="CWE-89",
        owasp=OWASP_INJECTION,
        remediation="Use a parameterised statement: execute(\"... WHERE name = "
        "?\", (name,)) and let the database driver quote the value.",
    ),
    check=check_dynamic_sql,
)

R005 = Rule(
    info=RuleInfo(
        id="R005",
        title=OS_SHELL_CALL,
        severity=Severity.HIGH,
        cwe="CWE-78",
        owasp=OWASP_INJECTION,
        remediation="Replace os.system() with subprocess.run([...]) and keep "
        "the command and its arguments in separate list items.",
    ),
    check=check_os_shell,
)

RULES: tuple[Rule, ...] = (R001, R002, R003, R004, R005)

RULE_INFO: tuple[RuleInfo, ...] = tuple(rule.info for rule in RULES)


def run_all(source: SourceFile) -> list[Finding]:
    """Run every rule against one parsed file."""
    findings: list[Finding] = []
    for rule in RULES:
        findings.extend(rule.check(source))
    return findings
