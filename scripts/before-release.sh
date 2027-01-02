#!/usr/bin/env bash
# Everything that must be true before a version gets its tag. Changes nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== Newest versions of everything"
uv run --locked python scripts/update-versions.py --check

# The oldest Python that is promised, and the one of the image
oldest=$(sed -n 's/^requires-python = ">=\(.*\)"/\1/p' pyproject.toml)
newest=$(sed -n 's/^FROM python:\(.*\)-alpine/\1/p' Dockerfile)
for python in "$oldest" "$newest"; do
  echo "== Checks with Python $python"
  UV_PYTHON=$python bash scripts/lint.sh
  UV_PYTHON=$python bash scripts/test.sh
done
bash scripts/audit.sh

echo "== One version everywhere"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml)
grep -q "^## $version (" CHANGELOG.md || { echo "CHANGELOG.md has no part for $version"; exit 1; }
if [[ -n "$(git status --porcelain)" ]]; then echo "Commit everything first"; exit 1; fi
if [[ -n "$(git ls-remote --tags origin "v$version")" ]]; then
  echo "v$version is published already. Raise the version"
  exit 1
fi

cat <<TEXT
== Ready for v$version. Now the real tests, with a Docker that may be used for it:
   docker build --pull -t super-gate:$version .
   python3 scripts/test-docker.py super-gate:$version
   python3 scripts/test-docker.py super-gate:$version --older-store
   python3 scripts/test-accuracy.py super-gate:$version postgres:18 redis:7-alpine
When all pass: push main, wait until GitHub is green, then set and push the tag v$version
TEXT
