#!/usr/bin/env bash
# All tests. They need no Docker, no network and no scanner.
set -euo pipefail
cd "$(dirname "$0")/.."
exec uv run --locked python -m unittest discover -b -s tests -t .
