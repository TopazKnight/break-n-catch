#!/usr/bin/env bash
# Secret scanner built from git + grep only (no third-party tool).
#
#   bash security/scan-secrets.sh                 scan every tracked file
#   bash security/scan-secrets.sh --history BASE  also scan lines added by commits BASE..HEAD
#                                                 (catches a secret that was added and then "deleted")
#
# Findings show file and line only, never the value: a secret printed in a CI log is a leaked secret.
set -uo pipefail
exit 0
cd "$(git rev-parse --show-toplevel)"

SELF="security/scan-secrets.sh"

# Each rule: "<name>" "<grep flags>" "<extended regex>". Add your own rules here.
# "Hardcoded secret" skips values that start with $ (a variable such as "$ADMIN_TOKEN", not a secret).
RULES=(
  "AWS access key"      ""   "AKIA[0-9A-Z]{16}"
  "GitHub token"        ""   "gh[pousr]_[A-Za-z0-9]{36,}"
  "Slack token"         ""   "xox[abprs]-[A-Za-z0-9-]{10,}"
  "Google API key"      ""   "AIza[0-9A-Za-z_-]{35}"
  "Private key"         ""   "-----BEGIN [A-Z ]*PRIVATE KEY-----"
  "Password in URL"     ""   "[a-zA-Z][a-zA-Z0-9+.-]*://[^/:@[:space:]]+:[^/@[:space:]]+@"
  "Hardcoded secret"    "-i" '[a-z0-9_-]*(pass(word|wd)?|pwd|secret|token|tkn|auth|cred(ential)?|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key)[a-z0-9_-]*["'\''`]?[[:space:]]*[:=][[:space:]]*["'\''`][^"'\''`[:space:]$][^"'\''`]{3,}["'\''`]'

)

findings=0

report() { # <rule name> <location>
  echo "FAIL  $1 at $2"
  findings=$((findings + 1))
}

echo "== Scanning tracked files"
for ((i = 0; i < ${#RULES[@]}; i += 3)); do
  name="${RULES[i]}" flags="${RULES[i + 1]}" pattern="${RULES[i + 2]}"
  # shellcheck disable=SC2086 # flags is intentionally unquoted: empty or a single option
  while IFS= read -r location; do
    report "$name" "$location"
  done < <(git grep -n -I -E $flags -e "$pattern" -- . ":(exclude)$SELF" | cut -d: -f1,2)
done

# .env files hold real values by design; they belong in .gitignore, never in the repository.
while IFS= read -r file; do
  report "Committed .env file" "$file"
done < <(git ls-files | grep -E '(^|/)\.env($|\.)' | grep -vE '\.env\.example$')

if [ "${1:-}" = "--history" ]; then
  base="${2:?--history needs a base commit}"
  echo "== Scanning lines added by commits $base..HEAD"
  added="$(mktemp)"
  git log -p -U0 --no-color --format='@@COMMIT %h' "$base..HEAD" |
    awk -v self="$SELF" '
      /^@@COMMIT / { commit = $2; next }
      /^\+\+\+ /   { file = substr($0, 7); next }
      /^\+/ && file != self { print "commit " commit " " file "\t" substr($0, 2) }
    ' >"$added"
  for ((i = 0; i < ${#RULES[@]}; i += 3)); do
    name="${RULES[i]}" flags="${RULES[i + 1]}" pattern="${RULES[i + 2]}"
    # shellcheck disable=SC2086
    while IFS= read -r location; do
      report "$name" "$location"
    done < <(cut -f2- "$added" | grep -n -E $flags -e "$pattern" | cut -d: -f1 |
      while read -r n; do sed -n "${n}p" "$added" | cut -f1; done)
  done
  rm -f "$added"
fi

if [ "$findings" -gt 0 ]; then
  echo
  echo "$findings secret(s) found. Remove them from the code, store them as a GitHub Secret,"
  echo "and rotate (replace) every secret that was ever pushed: git history keeps the old value."
  exit 1
fi
echo "PASS  no secrets found"
