#!/usr/bin/env bash
# Container image check built from docker + standard shell tools only (no third-party scanner).
#
#   bash security/check-image.sh <image> [Dockerfile]
#
# Fails when:
#   1. a FROM line uses no tag or the "latest" tag (the build is not reproducible),
#   2. the image runs as root,
#   3. the operating system inside the image is past its end of life (no more security fixes),
#   4. the Node.js runtime inside the image is past its end of life,
#   5. ARG or ENV contains hardcoded secret 
# End-of-life dates live in security/eol-data.txt, known CVEs in security/cve-data.txt.
set -uo pipefail

IMAGE="${1:?usage: check-image.sh <image> [Dockerfile]}"
DOCKERFILE="${2:-Dockerfile}"
EOL_DATA="$(dirname "$0")/eol-data.txt"
TODAY="$(date -u +%F)"
errors=0

pass() { echo "PASS  $*"; }
warn() { echo "WARN  $*"; }
fail() { echo "FAIL  $*"; errors=$((errors + 1)); }

lower() { tr '[:upper:]' '[:lower:]' <<<"$1"; }

# Stop early if the inputs are missing, otherwise the results would be misleading
[ -f "$DOCKERFILE" ] || { echo "ERROR $DOCKERFILE not found" >&2; exit 2; }
docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "ERROR image $IMAGE not found" >&2; exit 2; }

eol_check() { # <kind> <version> <label>
  local eol
  eol="$(awk -v k="$1" -v v="$2" '$1 == k && $2 == v { print $3 }' "$EOL_DATA")"
  if [ -z "$eol" ]; then
    warn "$3: $1 $2 is not listed in $EOL_DATA, add its end-of-life date"
  elif [[ ! "$eol" > "$TODAY" ]]; then
    fail "$3: $1 $2 reached end of life on $eol and no longer gets security fixes"
  else
    pass "$3: $1 $2 is supported until $eol"
  fi
}

# Print one file from the image without starting it
image_file() { # <path>
  local cid
  cid="$(docker create "$IMAGE")" || return 1
  docker cp -L "$cid:$1" - 2>/dev/null | tar -xO 2>/dev/null
  docker rm "$cid" >/dev/null
}

# Print "name source version" for every installed OS package
list_packages() { # <os id>
  case "$1" in
    alpine)
      { image_file /lib/apk/db/installed || image_file /usr/lib/apk/db/installed; } |
        awk -F: '$1 == "P" { p = $2 } $1 == "V" { v = $2 } $1 == "o" { o = $2 }
                 /^$/ { if (p) print p, (o ? o : p), v; p = o = v = "" }
                 END  { if (p) print p, (o ? o : p), v }'
      ;;
    debian | ubuntu)
      image_file /var/lib/dpkg/status |
        awk 'function out() { if (p && ok) print p, (s ? s : p), v; p = s = v = ""; ok = 0 }
             $1 == "Package:" { p = $2 }
             $1 == "Source:"  { s = $2 }
             $1 == "Version:" { v = $2 }
             /^Status: .* installed$/ { ok = 1 }
             /^$/ { out() }
             END  { out() }'
      ;;
  esac
}

# Compare with the image's own package manager, so distro version rules are respected.
# Returns 0 = older than the fix, 1 = already fixed, 2 = could not compare
older_than() { # <os id> <installed> <fixed>
  local out rc
  if [ "$1" = "alpine" ]; then
    out="$(docker run --rm --network none --entrypoint apk "$IMAGE" version -t "$2" "$3")" || return 2
    [ "$out" = "<" ]
  else
    docker run --rm --network none --entrypoint dpkg "$IMAGE" --compare-versions "$2" lt "$3"
    rc=$?
    [ "$rc" -le 1 ] || return 2
    return "$rc"
  fi
}

# ---------------------------------------------------------------------------
# STEP 1: every FROM line must be pinned to a tag or digest
# ---------------------------------------------------------------------------
echo "== 1. Base image tags in $DOCKERFILE"
stages=" "
while read -r line; do
  # FROM [--platform=...] <image> [AS <stage>]
  read -ra words <<<"$line"
  ref="" stage=""
  for ((i = 1; i < ${#words[@]}; i++)); do
    w="${words[i]}"
    [[ "$w" == --* ]] && continue
    if [ -z "$ref" ]; then ref="$w"; elif [ "$(lower "$w")" = "as" ]; then stage="$(lower "${words[i + 1]}")"; break; fi
  done
  if [[ "$stages" == *" $(lower "$ref") "* || "$ref" == "scratch" ]]; then
    : # an earlier build stage or an empty image, nothing to pin
  elif [[ "$ref" == *@sha256:* ]]; then
    pass "FROM $ref is pinned by digest"
  else
    name="${ref##*/}"
    tag=""
    [[ "$name" == *:* ]] && tag="${name##*:}"
    if [ -z "$tag" ] || [ "$tag" = "latest" ]; then
      fail "FROM $ref uses ${tag:-no tag}, pin an explicit version such as node:24-alpine"
    else
      pass "FROM $ref uses tag $tag"
    fi
  fi
  [ -n "$stage" ] && stages+="$stage "
done < <(grep -iE '^[[:space:]]*FROM[[:space:]]' "$DOCKERFILE")

# ---------------------------------------------------------------------------
# STEP 2: the container must not run as root
# ---------------------------------------------------------------------------
echo "== 2. User the container runs as"
user="$(docker image inspect --format '{{.Config.User}}' "$IMAGE")"
case "$user" in
  "" | root | 0 | 0:* | root:*) fail "image runs as root, add a non-root USER (the node images ship a user named node)" ;;
  *) pass "image runs as user '$user'" ;;
esac

# ---------------------------------------------------------------------------
# STEP 3: the operating system must still be supported
# ---------------------------------------------------------------------------
echo "== 3. Operating system inside the image"
os_id="" os_version=""
os_release="$(image_file /etc/os-release)"
if [ -z "$os_release" ]; then
  warn "no /etc/os-release in the image, cannot tell which OS it uses"
else
  os_id="$(sed -n 's/^ID=//p' <<<"$os_release" | tr -d '"')"
  os_version="$(sed -n 's/^VERSION_ID=//p' <<<"$os_release" | tr -d '"')"
  [ "$os_id" = "alpine" ] && os_version="$(cut -d. -f1,2 <<<"$os_version")"
  eol_check "$os_id" "$os_version" "operating system"
fi

# ---------------------------------------------------------------------------
# STEP 4: the Node.js runtime must still be supported
# ---------------------------------------------------------------------------
echo "== 4. Node.js runtime inside the image"
node_version="$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$IMAGE" |
  sed -n 's/^NODE_VERSION=//p')"
if [ -z "$node_version" ]; then
  warn "NODE_VERSION is not set in the image, cannot tell which Node.js it uses"
else
  eol_check node "${node_version%%.*}" "Node.js $node_version"
fi

# ---------------------------------------------------------------------------
# STEP 5: No hardcoded secrets
# ---------------------------------------------------------------------------
# R3 additional rule: disallow non-empty secret-like ARG/ENV assignments.
# Also reject references in secret-like assignments: ENV can persist them in an image.
# Never print the assignment value. This is a static policy, not a full secret scanner.
echo "== 5. Hardcoded secrets in Dockerfile ARG and ENV"
if ! secret_findings="$(awk '
  function sensitive(key, k) {
    k = toupper(key)
    return k ~ /(PASSWORD|PASSWD|TOKEN|SECRET|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CLIENT_?KEY|CREDENTIAL)/ || k ~ /(^|_)PWD($|_)/
  }
  function report(key, value) {
    if (sensitive(key) && length(value) > 0)
      printf "%s %s (line %d)\n", instr, key, start_line
  }
  function assignment(word, pos) {
    pos = index(word, "=")
    if (pos > 0) report(substr(word, 1, pos-1), substr(word, pos+1))
  }
  # Split Dockerfile words while respecting quoted spaces and escaped characters.
  function inspect(text,   i,c,q,escaped,word,n,words,inword) {
    sub(/^[[:space:]]+/, "", text)
    instr = toupper(text)
    sub(/[[:space:]].*$/, "", instr)
    if (instr != "ARG" && instr != "ENV") return
    sub(/^[^[:space:]]+[[:space:]]+/, "", text)
    q = ""; escaped = 0; word = ""; n = 0; inword = 0
    for (i=1; i<=length(text); i++) {
      c = substr(text,i,1)
      if (escaped) { word = word c; escaped = 0; inword = 1; continue }
      if (c == "\\" && q != sprintf("%c",39)) { escaped=1; inword=1; continue }
      if (q != "") { if (c == q) q=""; else word=word c; continue }
      if (c == "\"" || c == sprintf("%c",39)) { q=c; inword=1; continue }
      if (c ~ /[[:space:]]/) {
        if (inword) { words[++n]=word; word=""; inword=0 }
      } else { word=word c; inword=1 }
    }
    if (q != "" || escaped || n == 0 && !inword) { malformed=1; return }
    if (inword) words[++n]=word
    if (instr == "ENV" && index(words[1], "=") == 0) {
      # Legacy form: ENV NAME value (possibly multiple words).
      word=""; for (i=2; i<=n; i++) word=word words[i]
      report(words[1], word)
    } else {
      for (i=1; i<=n; i++) assignment(words[i])
    }
  }
  {
    sub(/\r$/, "")
    if ($0 ~ /^[[:space:]]*#/) next
    if ($0 ~ /^[[:space:]]*$/) next
    if (pending == "") start_line=NR
    line=$0
    if (line ~ /\\[[:space:]]*$/) {
      sub(/\\[[:space:]]*$/, "", line)
      pending=pending line " "
      next
    }
    inspect(pending line)
    pending=""
  }
  END { if (malformed || pending != "") exit 2 }
' "$DOCKERFILE")"; then
  fail "cannot reliably check Dockerfile ARG/ENV instructions"
elif [ -n "$secret_findings" ]; then
  while IFS= read -r finding; do
    fail "Secret-like Dockerfile assignment: $finding; use runtime secret injection"
  done <<< "$secret_findings"
else
  pass "No non-empty secret-like ARG/ENV assignments found"
fi

echo
if [ "$errors" -gt 0 ]; then
  echo "$errors image problem(s) found"
  exit 1
fi
echo "Image check passed"
