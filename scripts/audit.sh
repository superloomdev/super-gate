#!/usr/bin/env bash
# Looks for em dashes, stray spaces, private addresses, local paths and secrets in all files that
# Git knows or would add. The patterns use character classes, so this file never finds itself.
set -euo pipefail
cd "$(dirname "$0")/.."
status=0
files=$(git ls-files --cached --others --exclude-standard | grep -vE '^uv.lock$|\.png$')
check() {
  local hits
  hits=$(echo "$files" | xargs -r grep -nIE "$2" 2>/dev/null || true)
  if [[ -n "$hits" ]]; then
    echo "audit: $1"
    printf '%s\n' "$hits" | cut -d: -f1,2
    status=1
  fi
}
check "em dash" $'\xe2\x80\x94'
check "trailing whitespace" '[[:space:]]+$'
check "residue" '\b(T[O]DO|F[I]XME|X[X]X|H[A]CK)\b'
check "local home path" '/U[s]ers/[[:alnum:]_.-]+'
check "private address" '\b(10\.[0-9]{1,3}|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]{1,3}\.[0-9]{1,3}\b'
check "secret" '(BEGIN [A-Z ]*PRIVATE KEY|bearer [A-Za-z0-9._-]{20,}|ptr_[A-Za-z0-9+/=]{20,}|gh[pousr]_[A-Za-z0-9]{20,})'
if [[ $status -eq 0 ]]; then echo "audit: clean"; fi
exit $status
