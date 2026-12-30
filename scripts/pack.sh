#!/usr/bin/env bash
# Packs what a build needs into one archive, for a server without this repository.
set -euo pipefail
cd "$(dirname "$0")/.."
target="${1:?Give the path of the archive}"
tar czf "$target" --exclude=__pycache__ ./src ./Dockerfile ./.dockerignore
echo "packed: $target"
