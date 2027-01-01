"""appsec-review: static security review of Python source.

The package is intentionally small: parse Python with the standard library
``ast`` module, apply a set of explicit detector rules, and report what was
found with a CWE identifier and an OWASP Top 10 category for every finding.
"""

from .models import Finding, RuleInfo, Severity

__all__ = ["Finding", "RuleInfo", "Severity", "__version__"]

__version__ = "0.1.0"
