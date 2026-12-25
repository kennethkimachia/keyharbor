#!/usr/bin/env bash
# Searches the whole Git history, on every branch, for secrets and for files
# that could have come from a real vault. CI runs it on every push.
set -euo pipefail
cd "$(dirname "$0")/.."

failed=0

echo "Looking for vault, key and .env files..."
if git log --all --format= --name-only --diff-filter=ACR | sort -u |
  grep -E '(^|/)(\.env|\.dev\.vars|keyharbor\.json$|state\.json$|allowed_signers$|id_[a-z0-9]+$)|\.(age|key|pem|p12|pfx|env)$'; then
  echo "FAIL: the files above are, or once were, in the repository." >&2
  failed=1
fi

echo "Looking for age keys..."
if git log --all --format='commit %h' -p | grep -E 'AGE-SECRET-KEY-(PQ-)?1[A-Z0-9]{40}|age1(pq1)?[a-z0-9]{50}' | cut -c1-60; then
  echo "FAIL: the history contains the keys above, cut short here." >&2
  failed=1
fi

echo "Running gitleaks..."
go run github.com/zricethezav/gitleaks/v8@v8.30.1 git --no-banner --redact . || failed=1

if [ "$failed" -ne 0 ]; then
  echo "The scan found problems. Do not publish this repository." >&2
  exit 1
fi
echo "Nothing found."
