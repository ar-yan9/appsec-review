"""Allow ``python -m appsec_review``."""

from .cli import main

if __name__ == "__main__":  # pragma: no cover - exercised by the CLI test
    raise SystemExit(main())
