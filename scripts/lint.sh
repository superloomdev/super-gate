#!/usr/bin/env bash
# Form, strict types and code shape. Ends with an error on any finding.
set -euo pipefail
cd "$(dirname "$0")/.."
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked mypy
uv run --locked python scripts/check-code-shape.py src
