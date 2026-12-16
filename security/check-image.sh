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
#   5. ARG or ENV contains a hardcoded secret
#   6. the image contains command outside the whitelist
# Required metadata must be available and parseable.
# End-of-life dates live in security/eol-data.txt.
set -uo pipefail

IMAGE="${1:?usage: check-image.sh <image> [Dockerfile]}"
DOCKERFILE="${2:-Dockerfile}"
EOL_DATA="$(dirname "$0")/eol-data.txt"
ALLOWED_INSTRUCTIONS="${ALLOWED_INSTRUCTIONS:-FROM WORKDIR COPY RUN ENV EXPOSE ENTRYPOINT CMD}"
TODAY="$(date -u +%F)" || exit 2
errors=0

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; errors=$((errors + 1)); }

lower() { tr '[:upper:]' '[:lower:]' <<<"$1"; }

# Stop early if the inputs are missing, otherwise the results would be misleading
[ -f "$DOCKERFILE" ] || { echo "ERROR $DOCKERFILE not found" >&2; exit 2; }
[ -r "$EOL_DATA" ] || { echo "ERROR $EOL_DATA is not readable" >&2; exit 2; }
docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "ERROR image $IMAGE not found" >&2; exit 2; }

eol_check() { # <kind> <version> <label>
  local eol
  if ! eol="$(awk -v k="$1" -v v="$2" '$1 == k && $2 == v { print $3 }' "$EOL_DATA")"; then
    fail "$3: could not read $EOL_DATA"
  elif [[ ! "$eol" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
    fail "$3: $1 $2 needs one valid end-of-life date in $EOL_DATA"
  elif [[ ! "$eol" > "$TODAY" ]]; then
    fail "$3: $1 $2 reached end of life on $eol and no longer gets security fixes"
  else
    pass "$3: $1 $2 is supported until $eol"
  fi
}

# Print one file from the image without starting it
image_file() {
  local cid rc=0

  cid="$(docker create "$IMAGE")" || return 1

  docker cp -L "$cid:$1" - 2>/dev/null |
    tar -xO 2>/dev/null || rc=$?

  docker rm "$cid" >/dev/null || {
    if [ "$rc" -eq 0 ]; then
      rc=1
    fi
  }

  return "$rc"
}

# ---------------------------------------------------------------------------
# STEP 1: every FROM line must be pinned to a tag or digest
# ---------------------------------------------------------------------------
echo "== 1. Base image tags in $DOCKERFILE"
if ! from_lines="$(grep -iE '^[[:space:]]*FROM[[:space:]]' "$DOCKERFILE")"; then
  echo "ERROR could not read FROM instructions in $DOCKERFILE" >&2
  exit 2
fi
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
done <<<"$from_lines"

# ---------------------------------------------------------------------------
# STEP 2: the container must not run as root
# ---------------------------------------------------------------------------
echo "== 2. User the container runs as"
if ! user="$(docker image inspect --format '{{.Config.User}}' "$IMAGE")"; then
  fail "could not inspect the image user"
elif [[ -z "$user" || "$user" =~ ^(root|0+)(:|$) ]]; then
  fail "image runs as root, add a non-root USER (the node images ship a user named node)"
else
  pass "image runs as user '$user'"
fi

# ---------------------------------------------------------------------------
# STEP 3: the operating system must still be supported
# ---------------------------------------------------------------------------
echo "== 3. Operating system inside the image"
os_id="" os_version=""
if ! os_release="$(image_file /etc/os-release)" || [ -z "$os_release" ]; then
  fail "could not read /etc/os-release in the image"
else
  os_id="$(sed -n 's/^ID=//p' <<<"$os_release" | tr -d '"')"
  os_version="$(sed -n 's/^VERSION_ID=//p' <<<"$os_release" | tr -d '"')"
  os_like="$(sed -n 's/^ID_LIKE=//p' <<<"$os_release" | tr -d '"')"
  if [[ "$os_id" == dhi && "$os_like" == alpine ]]; then
    os_id=alpine
  fi
  [ "$os_id" = "alpine" ] && os_version="$(cut -d. -f1,2 <<<"$os_version")"
  eol_check "$os_id" "$os_version" "operating system"
fi

# ---------------------------------------------------------------------------
# STEP 4: the Node.js runtime must still be supported
# ---------------------------------------------------------------------------
echo "== 4. Node.js runtime inside the image"
if ! node_version="$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$IMAGE" |
  sed -n 's/^NODE_VERSION=//p')"; then
  fail "could not inspect the image Node.js version"
elif [[ ! "$node_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][[:alnum:].-]+)?$ ]]; then
  fail "NODE_VERSION is missing or invalid in the image"
else
  eol_check node "${node_version%%.*}" "Node.js $node_version"
fi

# ---------------------------------------------------------------------------
# STEP 5: No hardcoded secrets
# ---------------------------------------------------------------------------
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

# ---------------------------------------------------------------------------
# STEP 6: only whitelisted Dockerfile instructions are allowed
# ---------------------------------------------------------------------------
echo "== 6. Dockerfile instructions (allowed: $ALLOWED_INSTRUCTIONS)"
violations="$(awk -v allowed="$ALLOWED_INSTRUCTIONS" '
  function check(inst) {
    if (!(inst in ok)) printf "%d %s\n", start, inst
  }
  function process(text,    w, inst, t, m) {
    sub(/^[ \t]+/, "", text)
    split(text, w, /[ \t]+/)
    inst = toupper(w[1])
    check(inst)
    if (inst == "ONBUILD") { inst = toupper(w[2]); check(inst) }   # ONBUILD <instruction>
    if (inst == "RUN" || inst == "COPY" || inst == "ADD") {        # heredoc: <<EOF, <<-EOF, <<"EOF"
      t = text
      while (match(t, "<<-?[ \t]*[\"\047]?[A-Za-z_][A-Za-z0-9_]*")) {
        m = substr(t, RSTART, RLENGTH)
        hn++; hs[hn] = (m ~ /^<<-/)
        sub("^<<-?[ \t]*[\"\047]?", "", m); hd[hn] = m
        t = substr(t, RSTART + RLENGTH)
      }
    }
  }
  BEGIN {
    n = split(toupper(allowed), a, " "); for (i = 1; i <= n; i++) ok[a[i]] = 1
    esc = "\\"; header = 1
  }
  {
    sub(/\r$/, "")
    if (header) {   # parser directives at the top, e.g. "# escape=`"
      if ($0 ~ /^#[ \t]*escape[ \t]*=[ \t]*./) { e = $0; sub(/[ \t]+$/, "", e); esc = substr(e, length(e), 1); next }
      if ($0 ~ /^#[ \t]*[A-Za-z]+[ \t]*=/) next
      header = 0
    }
    if (hn > 0) {   # inside a heredoc body
      if (hi == 0) hi = 1
      t = $0; if (hs[hi]) sub(/^\t+/, "", t)
      if (t == hd[hi]) { hi++; if (hi > hn) { hn = 0; hi = 0 } }
      next
    }
    if ($0 ~ /^[ \t]*#/ || $0 ~ /^[ \t]*$/) next   # comment or empty line, also inside a continuation
    tmp = $0; sub(/[ \t]+$/, "", tmp)
    more = (tmp != "" && substr(tmp, length(tmp), 1) == esc)
    if (more) tmp = substr(tmp, 1, length(tmp) - 1)
    if (cont) text = text " " tmp; else { text = tmp; start = NR }
    cont = more
    if (cont) next
    process(text)
  }
  END { if (cont) process(text) }
' "$DOCKERFILE")"

if [ -z "$violations" ]; then
  pass "all Dockerfile instructions are whitelisted"
else
  while read -r lineno inst; do
    fail "$DOCKERFILE line $lineno: $inst is not allowed (allowed: $ALLOWED_INSTRUCTIONS)"
  done <<<"$violations"
fi

echo
if [ "$errors" -gt 0 ]; then
  echo "$errors image problem(s) found"
  exit 1
fi
echo "Image check passed"
