# appsec-review

Static security review of Python source. It parses the code with the standard
library `ast` module and reports insecure constructs, each with the file, the
line, the offending code, a severity, a CWE id and the OWASP Top 10 (2021)
category it falls under.

This is the first pass a reviewer makes over a codebase before reading it
properly: the machine finds what is wrong on sight, so the reviewer can spend
their time on design, data flow and the parts no rule can judge.

No dependencies, no service, no API key. Python 3.10 or newer.

**Status: 0.1.0, early.** Source scanning with ten detectors, JSON, SARIF 2.1.0
and plain text output, a STRIDE threat model generated from an architecture
description, suppressions, and adaptive rule tuning from recorded verdicts.
Suppressions, tuning and the rest of the roadmap are tracked as issues (see
[Roadmap](#roadmap)), and nothing in this README claims more than the code does.

## What works today

- `scan` walks files and directories, parses every `.py` file, runs each rule
  and prints a JSON result. A file that fails to parse is reported as skipped
  with its reason, never dropped silently.
- Ten detectors, all working on the syntax tree (see [Rules](#rules)).
- `--min-severity` to filter, `--exclude` to skip paths, `-o` to write the
  result to a file, and `--fail-on` to turn a scan into a CI gate.
- `--format sarif` writes SARIF 2.1.0 for a code-scanning dashboard, with the
  CWE and OWASP category on every rule, a `security-severity` GitHub can sort
  on, and the same fingerprint the verdict store uses (see [SARIF](#sarif)).
- `--format text` writes a review for a person: worst first, with the location,
  the source line, the CWE and OWASP category and the fix, then the suppressed
  and skipped entries and any tuning notes.
- `rules` prints the rule table as JSON, so a report can be joined against it.
- `threat-model` reads an architecture description and writes a STRIDE model,
  in text or JSON (see [Threat model](#threat-model)).
- Suppressions by comment, option or config file, with every suppressed finding
  counted rather than dropped (see [Suppressions](#suppressions)).
- Recorded verdicts that tune later scans, and `suggest-rules` to propose what
  to do next (see [Adaptive rule tuning](#adaptive-rule-tuning)).
- 226 unit tests; CI runs them on Linux and Windows across Python 3.10 to 3.13,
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

# SARIF for a code-scanning dashboard
appsec-review scan src/ --format sarif -o results.sarif

# a review for a person, without the fix text
appsec-review scan src/ --format text --no-remediation

# the rule table
appsec-review rules
```

## SARIF

`--format sarif` writes one SARIF 2.1.0 run:

- every rule in the driver, with its CWE as an `external/cwe/cwe-NNN` tag (the
  form GitHub links), its OWASP category, and `security-severity` on the CVSS
  0-10 scale that code scanning sorts on;
- one result per finding, at its file, line and column, with the source line as
  the region snippet;
- `critical` and `high` map to `error`, `medium` to `warning`, `low` and `info`
  to `note`, because SARIF has only those three levels;
- the fingerprint the verdict store uses travels as `partialFingerprints`, so a
  finding keeps its identity when it moves down a file and a fixed alert is
  recognised as fixed;
- suppressed findings stay out of `results` and are counted in an invocation
  note instead, so the document never hides that they were found.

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

## Threat model

Source scanning answers "what is wrong in this code". The other half of a review
is "what could go wrong in this design", so the same tool reads a description of
the system and writes a STRIDE model from it:

```bash
appsec-review threat-model examples/architecture.json
```

The description is JSON (YAML too, if PyYAML is installed): components with the
trust boundary each one sits in, and the data flows between them with the data
carried and the controls that are actually stated. From that the model derives
which STRIDE categories apply, per flow and per component, each with a reason
and a mitigation.

A real excerpt from `examples/architecture.json` in this repository, one flow
as the tool prints it:

```
6 components, 5 data flows, 3 trust boundaries (internet, application, data)
33 threats raised (12 high, 19 medium, 2 low), 13 categories already covered by a stated control

student-browser -> results-api  (internet -> application)
  data: session token, student id over HTTPS
  R Repudiation [MEDIUM] - The flow is not logged, so student-browser can deny having sent it and results-api cannot show otherwise.
      Why: logged is false on this flow
      Mitigation: Log the caller identity, the action and a correlation id when results-api receives the flow, and keep that log where the caller cannot edit it.
  D Denial of service [MEDIUM] - results-api is reachable from the internet and accepts this flow, so a flood arrives at it directly with nothing in between to absorb it.
      Why: the receiving end of the flow is internet-facing and the flow crosses a boundary
      Mitigation: Bound the work one request can cause (payload size, timeouts, pagination), rate-limit per caller at the edge, and queue anything expensive.
  addressed: Spoofing (authentication stated on the flow)
  addressed: Tampering (encryption in transit covers integrity on the path)
  addressed: Information disclosure (encryption stated on the flow)
```

How applicability is decided, so the output can be argued with:

| Category | Raised when |
| --- | --- |
| Spoofing | a flow states no authentication and crosses a boundary; a service or datastore states no authentication control; an internet-facing client is trusted to identify itself |
| Tampering | a flow crosses a boundary in the clear; a datastore states no integrity control; an internet-facing service states no input validation |
| Repudiation | a flow is not logged, or carries sensitive data across a boundary with no stated logging; a service or datastore states no audit trail |
| Information disclosure | sensitive data moves or rests with no stated encryption |
| Denial of service | an internet-facing service or datastore states no rate limit; a crossing flow lands on an internet-facing component |
| Elevation of privilege | a flow enters a more trusted boundary; a service authenticates users but states no authorisation check; a shared datastore states no least privilege |

A category a stated control already covers is reported as `addressed` rather
than raised, with the control that covers it, so the model says what is missing
instead of listing all six categories on every element. The generator is
deterministic: the same description always produces the same model.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan finished and nothing reached the `--fail-on` level |
| 1 | A finding at or above `--fail-on` was reported |
| 2 | Usage error: bad option value, or a path that does not exist |

`--fail-on` defaults to `none`, so a plain `scan` never fails a build.

## Suppressions

A finding you have read and accepted should not come back every run, and it
should not vanish either. There are three ways to suppress one, and every
suppression is counted in the output.

A comment on the finding's line, or on the line above it:

```python
cursor.execute("SELECT id FROM users WHERE name = '%s'" % name)  # appsec-review: ignore R004 -- values are ints
# appsec-review: ignore R001, R005 -- generated migration
os.system(command)
```

Only real comments count: the directive is read from the token stream, so the
same text inside a string literal suppresses nothing.

A command line option, `RULE` or `RULE:PATH_GLOB`, repeatable:

```bash
appsec-review scan . --ignore R004:migrations/* --ignore R002
```

Or a committed config file, `.appsec-review.json` in the working directory, so a
repository carries its own exceptions (or point at another file with `--config`):

```json
{"ignore": [{"rule": "R004", "path": "migrations/*", "reason": "generated SQL"}]}
```

A suppressed finding leaves `findings` and lands in `suppressed` with the reason
and where the suppression came from, and the summary counts it. A real run:

```json
{
  "summary": {
    "total": 4,
    "suppressed": 1,
    "by_rule": {"R001": 1, "R002": 1, "R003": 1, "R004": 1},
    "suppressed_by_rule": {"R005": 1}
  },
  "suppressed": [
    {"rule_id": "R005", "line": 61, "reason": "", "suppressed_by": "option"}
  ]
}
```

`--fail-on` only looks at what is still reported, so an accepted finding does
not fail a build, and a malformed directive fails the scan with the line number
rather than quietly doing nothing.

## Adaptive rule tuning

A reviewer's verdict on a finding is the most useful data the tool never kept.
It keeps it now, in a small local store, and uses it to tune the next scan. No
service, no key, no model: this runs offline.

```bash
# 1. scan, and write the report the fingerprints come from
appsec-review scan . -o report.json

# 2. record what you found, one finding at a time
appsec-review mark 134c22f3e5ed34d2 --true-positive  --reason "reachable from the request handler" --report report.json
appsec-review mark f99a2414b5a5bb6a --false-positive --reason "the path is a constant here"           --report report.json

# 3. the next scan is tuned by those verdicts
appsec-review scan .
```

Verdicts live in `.appsec-review/verdicts.json`, keyed by a fingerprint of the
rule, the path and the offending code, so a finding keeps its verdict when the
line moves. Commit the file and a team shares one set of verdicts.

What the verdicts change, once there are enough of them:

- **A rule that keeps being marked false positive for one directory** (3 or
  more, none confirmed) is suppressed there, with the count it was based on.
- **A rule that keeps being confirmed** (3 or more) has its severity raised one
  step.

A real before and after, on three files each containing `os.system(...)` and
`eval(...)`, with the three `os.system` findings marked false positive and the
three `eval` findings confirmed:

```
before  {"info": 0, "low": 0, "medium": 0, "high": 6, "critical": 0}   6 findings
after   {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 3}   3 findings, 3 suppressed

"tuning": {
  "verdicts": 6,
  "adjustments": [
    {"kind": "suppress", "rule": "R005", "target": "*",
     "reason": "R005 suppressed for * automatically: 3 false positives recorded there and none confirmed",
     "evidence": "3 false positives, 0 confirmed"},
    {"kind": "raise", "rule": "R001", "target": "*",
     "reason": "R001 raised from high to critical: 3 confirmed findings recorded",
     "evidence": "3 confirmed", "severity": "critical"}
  ]
}
```

Nothing happens silently: a suppression from tuning is counted in the same
`suppressed` list as any other, and every automatic decision appears in the
scan's `tuning` block with its evidence. `--no-tuning` runs the scan as if no
verdicts existed, and `--verdicts FILE` points at another store.

`suggest-rules` reads the store and a scan and proposes what to do next:

```bash
appsec-review suggest-rules .
```

```
Rule suggestions - from 6 recorded verdicts and a scan

- R001 keeps being confirmed in the project root: 3 times. A project rule that
  names the exact shape would be more precise than the general rule.
- R005 keeps being marked false positive in the project root: 3 times. Narrow
  the rule for that path, or keep the automatic suppression and note why.
- `eval(...)` is confirmed 3 times (first at a.py:5). A rule for this shape in
  this codebase would catch the variants the general rules miss.
```

### Optional: a local model's opinion

If Ollama is running locally, `--reflect` asks it about each finding and records
the answer next to that finding:

```bash
appsec-review scan . --reflect --model llama3
```

It is strictly optional. With Ollama not installed or not running, the scan
carries on unchanged and says so:

```json
"tuning": {"reflection": ["Ollama not reachable at http://127.0.0.1:11434: ..."]}
```

CI never runs it, and the tests mock it; the skip path is tested for real against
a closed port.

## Known limits

These are real, and a review tool that hides them is worse than useless:

- **Ten rules, all syntactic.** A rule matches a construct, never a data flow,
  so a value that only becomes dangerous three calls away is not followed.
- **SARIF is written, not uploaded.** `--format sarif` produces the document,
  but there is no workflow step that uploads it to GitHub code scanning yet.
- **JSON only.** There is no report a human would read in a terminal (issue #3).
- **R004 is broad.** It fires on any `.execute()` whose argument is built by
  formatting, because the tool cannot see what `execute` belongs to without
  running the code. A codebase that uses `execute()` for something other than
  SQL gets false positives; they can be suppressed per path (see
  [Suppressions](#suppressions)) but the rule cannot tell the difference itself.
- **One file at a time.** There is no data-flow or taint tracking across
  functions and files, so a value that is unsafe three calls away from where it
  is used is not followed.
- **No baseline.** Every run reports everything, so an existing codebase gets
  the full backlog on the first run with no way to say "these are known".

## Roadmap

Tracked as issues on this repository, in the order they will be built:

1. [#1](https://github.com/ar-yan9/appsec-review/issues/1) SARIF 2.1.0 output -
   **output done**, the upload step in CI is still to come.
2. [#2](https://github.com/ar-yan9/appsec-review/issues/2) The remaining
   detectors: `yaml`, weak hashing, `assert` for access checks, `tempfile`, TLS -
   **done**, R006 to R010.
3. [#3](https://github.com/ar-yan9/appsec-review/issues/3) A human-readable text
   report - **done**, `--format text`.
4. [#4](https://github.com/ar-yan9/appsec-review/issues/4) A STRIDE threat model
   generated from an architecture description file - **done**, see
   [Threat model](#threat-model).
5. [#5](https://github.com/ar-yan9/appsec-review/issues/5) Suppressions for
   R004 and for anything else a project wants to wave through, counted rather
   than dropped - **done**, see [Suppressions](#suppressions).
6. [#6](https://github.com/ar-yan9/appsec-review/issues/6) Adaptive rule tuning:
   recorded reviewer verdicts suppress repeat false positives and raise
   confirmed findings, with every automatic decision shown and counted -
   **done**, see [Adaptive rule tuning](#adaptive-rule-tuning).

## Layout

```
appsec_review/
  models.py       Finding, Severity, RuleInfo and the parsed source file
  rules.py        the five detectors, their CWE and OWASP mapping, and the registry
  scanner.py      file walking, parsing, the scan result
  suppressions.py directives, options and the config file, and what they silenced
  tuning.py       verdicts, the store, what they change, and the optional model
  threatmodel.py  the architecture description and the STRIDE model built from it
  cli.py          the command line: scan, rules, threat-model, version
tests/
  test_rules.py     every rule, caught and not caught
  test_scanner.py   discovery, parsing, skipped files, result shape
  test_cli.py          output, filters, exit codes, python -m
  test_threatmodel.py  parsing, validation, applicability per category, rendering
  test_suppressions.py directives, matching, the config file and the counts
  test_tuning.py       fingerprints, the store, adjustments, suggestions, reflection
examples/
  vulnerable_app.py  an insecure sample with a safe counterpart for each pattern
  architecture.json  the system the threat-model example is generated from
.github/workflows/
  ci.yml       tests on Linux and Windows, plus a self-scan job
```

## Licence

MIT. See [LICENSE](LICENSE).
