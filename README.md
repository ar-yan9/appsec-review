# appsec-review

Static security review of Python source. It parses the code with the standard
library `ast` module and reports insecure constructs, each with the file, the
line, the offending code, a severity, a CWE id and the OWASP Top 10 (2021)
category it falls under.

This is the first pass a reviewer makes over a codebase before reading it
properly: the machine finds what is wrong on sight, so the reviewer can spend
their time on design, data flow and the parts no rule can judge.

No dependencies, no service, no API key. Python 3.10 or newer.

**Status: 0.1.0, early.** Source scanning with five detectors and JSON output.
The human-readable report, SARIF output, the remaining detectors and the STRIDE
threat model are planned and tracked as issues (see [Roadmap](#roadmap)); they
are not in the code yet, and nothing in this README claims they are.

## What works today

- `scan` walks files and directories, parses every `.py` file, runs each rule
  and prints a JSON result. A file that fails to parse is reported as skipped
  with its reason, never dropped silently.
- Five detectors, all working on the syntax tree (see [Rules](#rules)).
- `--min-severity` to filter, `--exclude` to skip paths, `-o` to write the
  result to a file, and `--fail-on` to turn a scan into a CI gate.
- `rules` prints the rule table as JSON, so a report can be joined against it.
- 82 unit tests; CI runs them on Linux and Windows across Python 3.10 to 3.13,
  plus a job that scans the sample application and checks it found exactly the
  planted patterns.

## Install

```bash
git clone https://github.com/ar-yan9/appsec-review
cd appsec-review
python -m pip install -e .
appsec-review version
```

Without installing, `python -m appsec_review scan .` works from the repository
root.

## Usage

```bash
# scan a directory, print JSON
appsec-review scan src/

# only what is high or worse, and write it to a file
appsec-review scan src/ --min-severity high -o findings.json

# skip vendored code and tests, and fail CI on anything high
appsec-review scan . --exclude "vendor/*" --exclude "*_test.py" --fail-on high

# the rule table
appsec-review rules
```

## Rules

| Id | What it catches | Severity | CWE | OWASP Top 10 |
| --- | --- | --- | --- | --- |
| R001 | `eval()` / `exec()` on a value | high | CWE-95 | A03:2021 Injection |
| R002 | `pickle.load()` / `pickle.loads()` | high | CWE-502 | A08:2021 Software and Data Integrity Failures |
| R003 | `subprocess.*(..., shell=True)`, `getoutput()` | high | CWE-78 | A03:2021 Injection |
| R004 | SQL built with an f-string, `+`, `%` or `.format()` and then executed | high | CWE-89 | A03:2021 Injection |
| R005 | `os.system()` / `os.popen()` | high | CWE-78 | A03:2021 Injection |

Each rule is a function over the parsed tree, so it fires on the construct and
not on a comment, a docstring or a variable that happens to be called `eval`.
The tests hold both sides of that: every rule has cases it must catch and cases
it must leave alone.

## A real run

`appsec-review scan examples/vulnerable_app.py`, run on this repository, output
trimmed to the summary and the first finding:

```json
{
  "tool": "appsec-review",
  "targets": [
    "examples/vulnerable_app.py"
  ],
  "files_scanned": 1,
  "lines_scanned": 65,
  "summary": {
    "total": 5,
    "by_severity": {
      "info": 0,
      "low": 0,
      "medium": 0,
      "high": 5,
      "critical": 0
    },
    "by_rule": {
      "R001": 1,
      "R002": 1,
      "R003": 1,
      "R004": 1,
      "R005": 1
    }
  },
  "skipped": [],
  "findings": [
    {
      "rule_id": "R001",
      "title": "Dynamic code execution with eval/exec",
      "severity": "high",
      "path": "examples/vulnerable_app.py",
      "line": 17,
      "column": 12,
      "snippet": "return eval(expression)",
      "message": "`eval()` executes whatever Python it is handed. If any part of that string comes from a request, a file or another user, they can run code in this process.",
      "cwe": "CWE-95",
      "owasp": "A03:2021 Injection",
      "remediation": "Use ast.literal_eval() for data, or a small explicit parser. Never pass request data to eval() or exec()."
    }
  ]
}
```

The sample pairs every insecure function with the same job done safely
(`calculate_safe`, `load_profile_safe`, `ping_safe`, `find_user_safe`,
`archive_safe`). The run reports five findings and none of the safe versions:
`ast.literal_eval`, `json.loads`, a list command line, a parameterised query and
`subprocess.run([...])` are all left alone. That pairing is in the test suite
too, so a rule that starts firing on the safe form fails CI.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan finished and nothing reached the `--fail-on` level |
| 1 | A finding at or above `--fail-on` was reported |
| 2 | Usage error: bad option value, or a path that does not exist |

`--fail-on` defaults to `none`, so a plain `scan` never fails a build.

## Known limits

These are real, and a review tool that hides them is worse than useless:

- **Five rules.** `yaml.load` without `SafeLoader`, weak hashing, `assert` used
  for an access check, `tempfile.mktemp` and disabled TLS verification are not
  implemented yet (issue #2).
- **No SARIF yet**, so it cannot upload to GitHub code scanning (issue #1).
- **JSON only.** There is no report a human would read in a terminal (issue #3).
- **R004 is broad.** It fires on any `.execute()` whose argument is built by
  formatting, because the tool cannot see what `execute` belongs to without
  running the code. A codebase that uses `execute()` for something other than
  SQL will get false positives it cannot yet silence (issue #5).
- **One file at a time.** There is no data-flow or taint tracking across
  functions and files, so a value that is unsafe three calls away from where it
  is used is not followed.
- **No baseline.** Every run reports everything, so an existing codebase gets
  the full backlog on the first run with no way to say "these are known".

## Roadmap

Tracked as issues on this repository, in the order they will be built:

1. [#1](https://github.com/ar-yan9/appsec-review/issues/1) SARIF 2.1.0 output
   and an upload step in CI.
2. [#2](https://github.com/ar-yan9/appsec-review/issues/2) The remaining
   detectors: `yaml`, weak hashing, `assert` for access checks, `tempfile`, TLS.
3. [#3](https://github.com/ar-yan9/appsec-review/issues/3) A human-readable text
   report.
4. [#4](https://github.com/ar-yan9/appsec-review/issues/4) A STRIDE threat model
   generated from an architecture description file.
5. [#5](https://github.com/ar-yan9/appsec-review/issues/5) Suppressions for
   R004 and for anything else a project wants to wave through, counted rather
   than dropped.
6. [#6](https://github.com/ar-yan9/appsec-review/issues/6) Adaptive rule tuning:
   recorded reviewer verdicts suppress repeat false positives and raise
   confirmed findings, with every automatic decision shown and counted.

## Layout

```
appsec_review/
  models.py    Finding, Severity, RuleInfo and the parsed source file
  rules.py     the five detectors, their CWE and OWASP mapping, and the registry
  scanner.py   file walking, parsing, the scan result
  cli.py       the command line: scan, rules, version
tests/
  test_rules.py     every rule, caught and not caught
  test_scanner.py   discovery, parsing, skipped files, result shape
  test_cli.py       output, filters, exit codes, python -m
examples/
  vulnerable_app.py an insecure sample with a safe counterpart for each pattern
.github/workflows/
  ci.yml       tests on Linux and Windows, plus a self-scan job
```

## Licence

MIT. See [LICENSE](LICENSE).
