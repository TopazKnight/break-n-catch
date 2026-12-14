#!/usr/bin/env bash
# Integration test: talks to the running container over HTTP, the way a real client would.
# Usage: bash scripts/integration-test.sh <base-url> <admin-token>
# R2 extension (Issue #2): response-body assertions, response-derived post ID,
# wrong-token / invalid-title / malformed-JSON rejection, no-mutation check.
set -uo pipefail

BASE_URL="${1:?usage: integration-test.sh <base-url> <admin-token>}"
TOKEN="${2:?usage: integration-test.sh <base-url> <admin-token>}"
failures=0

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT
BODY_FILE="$TMPDIR_WORK/body.json"
HEADERS_FILE="$TMPDIR_WORK/headers.txt"

# request <method> <path> [curl args...] -> prints HTTP status, body in $BODY_FILE
request() {
  local method="$1" path="$2"
  shift 2
  curl -sS --connect-timeout 5 --max-time 15 \
    -o "$BODY_FILE" -D "$HEADERS_FILE" -w '%{http_code}' \
    -X "$method" "$@" "$BASE_URL$path" 2>/dev/null || echo "000"
}

check() { # <name> <expected status> <actual status>
  if [ "$2" = "$3" ]; then
    echo "PASS  $1"
  else
    echo "FAIL  $1 (expected HTTP $2, got HTTP $3)"
    failures=$((failures + 1))
  fi
}

# assert_json <name> <node expression over parsed body `b`>
assert_json() {
  if node -e '
    const fs = require("node:fs");
    const b = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    if (!eval(process.argv[2])) process.exit(1);
  ' "$BODY_FILE" "$2" 2>/dev/null; then
    echo "PASS  $1"
  else
    echo "FAIL  $1 (unexpected response body)"
    failures=$((failures + 1))
  fi
}

echo "Waiting for $BASE_URL/health ..."
ready=0
for _ in $(seq 1 30); do
  if [ "$(request GET /health)" = "200" ]; then ready=1; break; fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "FAIL  server did not become ready within 30s"
  exit 1
fi

# I01/I15: health status, body, content type
check "GET /health" 200 "$(request GET /health)"
assert_json "GET /health body is status ok" 'b.status === "ok"'
if grep -qi '^content-type: application/json' "$HEADERS_FILE"; then
  echo "PASS  GET /health content type is application/json"
else
  echo "FAIL  GET /health content type is application/json"
  failures=$((failures + 1))
fi

# I02: list posts
check "GET /posts" 200 "$(request GET /posts)"
assert_json "GET /posts returns an array" 'Array.isArray(b)'

# Snapshot list size for the no-mutation check (I14)
count_before="$(node -e '
  const fs = require("node:fs");
  const b = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  process.stdout.write(String(Array.isArray(b) ? b.length : -1));
' "$BODY_FILE" 2>/dev/null || echo -1)"

# I03: unauthenticated POST
check "POST /posts without token" 401 \
  "$(request POST /posts -H 'Content-Type: application/json' -d '{"title":"x"}')"
assert_json "POST without token body is unauthorized" 'b.error === "unauthorized"'

# I07: wrong random token (generated at runtime, never logged)
WRONG_TOKEN="$(node -e 'process.stdout.write(require("node:crypto").randomUUID())')"
check "POST /posts with wrong token" 401 \
  "$(request POST /posts -H "Authorization: Bearer $WRONG_TOKEN" \
    -H 'Content-Type: application/json' -d '{"title":"x"}')"
assert_json "POST with wrong token body is unauthorized" 'b.error === "unauthorized"'

# I08: invalid / missing title with valid auth
check "POST /posts without title" 400 \
  "$(request POST /posts -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' -d '{"content":"no title"}')"
assert_json "POST without title body is title error" 'b.error === "title is required"'
check "POST /posts with blank title" 400 \
  "$(request POST /posts -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' -d '{"title":"   "}')"

# I09: malformed JSON with valid auth
check "POST /posts with malformed JSON" 400 \
  "$(request POST /posts -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' -d '{"title": ')"
assert_json "POST malformed JSON body is invalid JSON error" 'b.error === "invalid JSON body"'

# I14: rejected writes above must not have created posts
request GET /posts >/dev/null
count_after_rejects="$(node -e '
  const fs = require("node:fs");
  const b = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  process.stdout.write(String(Array.isArray(b) ? b.length : -1));
' "$BODY_FILE" 2>/dev/null || echo -1)"
if [ "$count_before" != "-1" ] && [ "$count_before" = "$count_after_rejects" ]; then
  echo "PASS  rejected writes did not create posts"
else
  echo "FAIL  rejected writes did not create posts (before=$count_before after=$count_after_rejects)"
  failures=$((failures + 1))
fi

# I04/I10: authenticated POST, parse returned ID/title/content from same response
check "POST /posts with token" 201 \
  "$(request POST /posts -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -d '{"title":"Hello from CI","content":"integration"}')"
assert_json "POST response has numeric id, title and content" \
  'Number.isInteger(b.id) && b.id > 0 && b.title === "Hello from CI" && b.content === "integration"'
POST_ID="$(node -e '
  const fs = require("node:fs");
  const b = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  if (Number.isInteger(b.id) && b.id > 0) process.stdout.write(String(b.id));
' "$BODY_FILE" 2>/dev/null)"

# I05/I11: read back by response-derived ID, identical object
if [ -n "$POST_ID" ]; then
  check "GET /posts/$POST_ID (response-derived id)" 200 "$(request GET "/posts/$POST_ID")"
  assert_json "GET by id returns the created post" \
    "b.id === $POST_ID && b.title === \"Hello from CI\" && b.content === \"integration\""
else
  echo "FAIL  could not parse a positive post id from POST response"
  failures=$((failures + 1))
fi

# I12: list contains the created post
check "GET /posts after write" 200 "$(request GET /posts)"
if [ -n "$POST_ID" ]; then
  assert_json "GET /posts list contains created post" \
    "Array.isArray(b) && b.some((p) => p.id === $POST_ID && p.title === \"Hello from CI\")"
fi

# I06: nonexistent post (derive an unused id above the created one)
MISSING_ID=999999
if [ -n "$POST_ID" ] && [ "$POST_ID" -ge "$MISSING_ID" ]; then
  MISSING_ID=$((POST_ID + 1000))
fi
check "GET /posts/$MISSING_ID (nonexistent)" 404 "$(request GET "/posts/$MISSING_ID")"
assert_json "GET nonexistent body is post not found" 'b.error === "post not found"'

# I13: unknown endpoint
check "GET unknown endpoint" 404 "$(request GET /no-such-route)"
assert_json "GET unknown endpoint body is not found" 'b.error === "not found"'

if [ "$failures" -gt 0 ]; then
  echo "$failures integration test(s) failed"
  exit 1
fi
echo "All integration tests passed"
