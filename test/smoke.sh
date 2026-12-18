#!/bin/sh
# Smoke tests for the Docker Compose integration stack.
# Runs inside the smoke container and talks to Traefik over the Compose network.
set -eu

BASE_URL="${BASE_URL:-http://traefik}"
VALID_KEY="${VALID_KEY:-test-key}"
UNKNOWN_KEY="${UNKNOWN_KEY:-wrong-key}"
# sha256("wrong-key")
UNKNOWN_KEY_HASH="sha256:5e179de47cd13ded21b125506a6b3a92922a9dcec651c7454f2e4c7012c98806"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

pass() {
  echo "ok - $*"
}

# fetch PATH [curl args...] stores the response in $TMP and prints the status.
fetch() {
  path="$1"
  shift
  curl -sS -o "$TMP/body" -D "$TMP/headers" -w '%{http_code}' "$@" "$BASE_URL$path"
}

headers_clean() {
  tr -d '\r' < "$TMP/headers"
}

header_value() {
  headers_clean | grep -i "^$1:" | head -n 1 | cut -d' ' -f2- | sed 's/^ *//' || true
}

assert_status() {
  want="$1"
  got="$2"
  label="$3"
  [ "$got" = "$want" ] || fail "$label: status = $got, want $want"
}

assert_body() {
  want="$1"
  label="$2"
  got="$(cat "$TMP/body")"
  [ "$got" = "$want" ] || fail "$label: body = '$got', want '$want'"
}

assert_no_hash_header() {
  label="$1"
  value="$(header_value X-API-Key-SHA256)"
  [ -z "$value" ] || fail "$label: unexpected X-API-Key-SHA256 header '$value'"
}

wait_for_traefik() {
  i=0
  while [ "$i" -lt 60 ]; do
    status="$(fetch /strict 2>/dev/null)" || status="000"
    if [ "$status" = "401" ]; then
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  fail "Traefik did not become ready at $BASE_URL"
}

wait_for_traefik
pass "Traefik is ready"

# --- strict router: debug and debugResponse disabled -------------------------

status="$(fetch /strict)"
assert_status 401 "$status" "strict missing key"
assert_body "Unauthorized" "strict missing key"
assert_no_hash_header "strict missing key"
pass "strict rejects a missing key without a hash header"

status="$(fetch /strict -H "X-API-Key: $VALID_KEY")"
assert_status 200 "$status" "strict valid key"
assert_no_hash_header "strict valid key"
pass "strict forwards a valid key"

status="$(fetch /strict -H "X-API-Key: $UNKNOWN_KEY")"
assert_status 401 "$status" "strict unknown key"
assert_body "Unauthorized" "strict unknown key"
assert_no_hash_header "strict unknown key"
pass "strict rejects an unknown key without a hash header"

# --- debug router: debug and debugResponse enabled ---------------------------

status="$(fetch /debug -H "X-API-Key: $UNKNOWN_KEY")"
assert_status 401 "$status" "debug unknown key"
assert_body "Unauthorized" "debug unknown key"
[ "$(header_value X-API-Key-SHA256)" = "$UNKNOWN_KEY_HASH" ] \
  || fail "debug unknown key: X-API-Key-SHA256 = '$(header_value X-API-Key-SHA256)', want '$UNKNOWN_KEY_HASH'"
pass "debug returns the hash of an unknown key in X-API-Key-SHA256"

status="$(fetch /debug -H "X-API-Key: $VALID_KEY")"
assert_status 200 "$status" "debug valid key"
assert_no_hash_header "debug valid key"
pass "debug forwards a valid key without a hash header"

status="$(fetch /debug)"
assert_status 401 "$status" "debug missing key"
assert_no_hash_header "debug missing key"
pass "debug rejects a missing key without a hash header"

status="$(fetch /debug -H 'X-API-Key;')"
assert_status 401 "$status" "debug empty key"
assert_no_hash_header "debug empty key"
pass "debug rejects an empty key without a hash header"

status="$(fetch /debug -H "X-API-Key: $VALID_KEY" -H "X-API-Key: $UNKNOWN_KEY")"
assert_status 401 "$status" "debug repeated header"
assert_body "Unauthorized" "debug repeated header"
assert_no_hash_header "debug repeated header"
pass "debug rejects a repeated header without a hash header"

echo "All smoke tests passed."
