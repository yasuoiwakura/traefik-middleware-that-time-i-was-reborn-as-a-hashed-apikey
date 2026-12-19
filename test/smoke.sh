#!/bin/sh
# Smoke tests for the Docker Compose integration stack.
# Runs inside the smoke container and talks to Traefik over the Compose network.
# It also reads the shared Traefik log file to verify debug logging.
set -eu

BASE_URL="${BASE_URL:-http://traefik}"
LOG_FILE="${LOG_FILE:-/logs/traefik.log}"
VALID_KEY="${VALID_KEY:-test-key}"
VALID_HASH="sha256:62af8704764faf8ea82fc61ce9c4c3908b6cb97d463a634e9e587d7c885db0ef"
OTHER_KEY="wrong-key"
# Authorization values for the /basic router (usernames are ignored):
#   dXNlcjp0ZXN0LWtleQ==    = user:test-key
#   Ym9iOnRlc3Qta2V5        = bob:test-key
#   YWxpY2U6d3Jvbmcta2V5    = alice:wrong-key
#   dXNlcjo=                 = user: (empty password)
BASIC_VALID="Basic dXNlcjp0ZXN0LWtleQ=="
BASIC_VALID_OTHER_USER="Basic Ym9iOnRlc3Qta2V5"
BASIC_UNKNOWN="Basic YWxpY2U6d3Jvbmcta2V5"
BASIC_UNKNOWN_HASH="sha256:5e179de47cd13ded21b125506a6b3a92922a9dcec651c7454f2e4c7012c98806"
BASIC_UNKNOWN_HEX="5e179de47cd13ded21b125506a6b3a92922a9dcec651c7454f2e4c7012c98806"
BASIC_CHALLENGE='Basic realm="The Doors of Durin, Lord of Moria. Speak, friend, and enter."'
# /realm configures basicAuthRealm: 'Say "Mellon" \ now' (YAML single-quoted).
BASIC_CUSTOM_CHALLENGE='Basic realm="Say \"Mellon\" \\ now"'

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 513 'a' characters: one byte above the plugin's 512-byte limit.
LONG_KEY="$(printf '%513s' '' | tr ' ' 'a')"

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

assert_hash_header() {
  want="$1"
  label="$2"
  got="$(header_value X-API-Key-SHA256)"
  [ "$got" = "$want" ] || fail "$label: X-API-Key-SHA256 = '$got', want '$want'"
}

assert_no_www_authenticate() {
  label="$1"
  value="$(header_value WWW-Authenticate)"
  [ -z "$value" ] || fail "$label: unexpected WWW-Authenticate header '$value'"
}

assert_www_authenticate() {
  want="$1"
  label="$2"
  got="$(header_value WWW-Authenticate)"
  [ "$got" = "$want" ] || fail "$label: WWW-Authenticate = '$got', want '$want'"
}

log_mark() {
  wc -l < "$LOG_FILE" | tr -d ' '
}

log_since() {
  tail -n "+$(( $1 + 1 ))" "$LOG_FILE"
}

wait_for_log() {
  mark="$1"
  needle="$2"
  i=0
  while [ "$i" -lt 5 ]; do
    if log_since "$mark" | grep -Fq "$needle"; then
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  return 1
}

wait_for_traefik() {
  i=0
  while [ "$i" -lt 60 ]; do
    if [ -r "$LOG_FILE" ]; then
      status="$(fetch /strict 2>/dev/null)" || status="000"
      if [ "$status" = "401" ]; then
        return 0
      fi
    fi
    i=$((i + 1))
    sleep 1
  done
  fail "Traefik did not become ready at $BASE_URL (log file: $LOG_FILE)"
}

# reject_clean PATH LABEL [curl args...] expects a generic 401 with neither a
# hash header nor any plugin debug log line (used for malformed headers).
reject_clean() {
  path="$1"
  label="$2"
  shift 2
  mark="$(log_mark)"
  status="$(fetch "$path" "$@")"
  assert_status 401 "$status" "$label"
  assert_body "Unauthorized" "$label"
  assert_no_hash_header "$label"
  assert_no_www_authenticate "$label"
  sleep 1
  new="$(log_since "$mark")"
  if printf '%s\n' "$new" | grep -Fq "Unknown API key SHA256:"; then
    fail "$label: unexpected debug log line: $new"
  fi
  pass "$label"
}

wait_for_traefik
[ -r "$LOG_FILE" ] || fail "Traefik log file $LOG_FILE is not readable"
pass "Traefik is ready"

# Every router exercises one combination of debug and debugResponse:
#   strict   -> debug=false, debugResponse=false
#   debug    -> debug=true,  debugResponse=false
#   response -> debug=false, debugResponse=true
#   both     -> debug=true,  debugResponse=true
for router in strict debug response both; do
  path="/$router"
  unknown_key="$OTHER_KEY-$router"
  case "$router" in
    strict)
      want_log=0; want_header=0
      unknown_hash="sha256:7da2e48d5f3336960d0d31cccce594dba7101cbf41dfabe35f57e5c777cde897"
      ;;
    debug)
      want_log=1; want_header=0
      unknown_hash="sha256:eb39536e53a9ca03cfcb6d68015d9e929f142d1a391977d0e618944325b52fc2"
      ;;
    response)
      want_log=0; want_header=1
      unknown_hash="sha256:d1820c7d1002d4bd9c75b23a6b56362cb6d9115c32ad3f63290192ebb9888a8e"
      ;;
    both)
      want_log=1; want_header=1
      unknown_hash="sha256:4020dd70f17dbea682754fd1660b06e287f78d297f8d100dc623174609c94a75"
      ;;
  esac
  unknown_hex="${unknown_hash#sha256:}"
  log_needle="WARN Unknown API key SHA256: $unknown_hex"

  # Unknown key: 401; hash header/log only when the option is enabled.
  mark="$(log_mark)"
  status="$(fetch "$path" -H "X-API-Key: $unknown_key")"
  assert_status 401 "$status" "$router unknown key"
  assert_body "Unauthorized" "$router unknown key"
  if [ "$want_header" = 1 ]; then
    assert_hash_header "$unknown_hash" "$router unknown key"
  else
    assert_no_hash_header "$router unknown key"
  fi
  assert_no_www_authenticate "$router unknown key"
  if [ "$want_log" = 1 ]; then
    wait_for_log "$mark" "$log_needle" \
      || fail "$router unknown key: debug log line '$log_needle' missing"
  else
    sleep 1
  fi
  new="$(log_since "$mark")"
  if [ "$want_log" = 1 ]; then
    printf '%s\n' "$new" | grep -Fq "$log_needle" \
      || fail "$router unknown key: debug log line '$log_needle' missing"
  else
    if printf '%s\n' "$new" | grep -Fq "Unknown API key SHA256:"; then
      fail "$router unknown key: unexpected debug log line: $new"
    fi
  fi
  if printf '%s\n' "$new" | grep -Fq "$unknown_key"; then
    fail "$router unknown key: debug log leaks the plaintext key"
  fi
  pass "$router unknown key: header=$want_header log=$want_log"

  # Valid key: 200, header forwarded, no hash header and no debug log.
  mark="$(log_mark)"
  status="$(fetch "$path" -H "X-API-Key: $VALID_KEY")"
  assert_status 200 "$status" "$router valid key"
  assert_no_hash_header "$router valid key"
  assert_no_www_authenticate "$router valid key"
  grep -qi "^X-API-Key: $VALID_KEY" "$TMP/body" \
    || fail "$router valid key: X-API-Key header was not forwarded"
  sleep 1
  new="$(log_since "$mark")"
  if printf '%s\n' "$new" | grep -Fq "Unknown API key SHA256:"; then
    fail "$router valid key: unexpected debug log line: $new"
  fi
  if printf '%s\n' "$new" | grep -Fq "$VALID_KEY"; then
    fail "$router valid key: debug log leaks the valid plaintext key"
  fi
  pass "$router valid key: forwarded without header or log"

  # Missing header: generic 401, plus the WWW-Authenticate hint exactly when
  # debugResponse is enabled. Never a hash header or a debug log line.
  label="$router missing key"
  mark="$(log_mark)"
  status="$(fetch "$path")"
  assert_status 401 "$status" "$label"
  assert_body "Unauthorized" "$label"
  assert_no_hash_header "$label"
  if [ "$want_header" = 1 ]; then
    assert_www_authenticate 'ApiKey header="X-API-Key"' "$label"
  else
    assert_no_www_authenticate "$label"
  fi
  sleep 1
  new="$(log_since "$mark")"
  if printf '%s\n' "$new" | grep -Fq "Unknown API key SHA256:"; then
    fail "$label: unexpected debug log line: $new"
  fi
  pass "$label: challenge=$want_header"

  # Other malformed headers: always a generic 401, never a hash header,
  # WWW-Authenticate challenge, or log line.
  reject_clean "$path" "$router empty key" -H 'X-API-Key;'
  reject_clean "$path" "$router repeated valid header" \
    -H "X-API-Key: $VALID_KEY" -H "X-API-Key: $VALID_KEY"
  reject_clean "$path" "$router repeated valid and unknown header" \
    -H "X-API-Key: $VALID_KEY" -H "X-API-Key: $OTHER_KEY"
  reject_clean "$path" "$router oversized key" -H "X-API-Key: $LONG_KEY"
done

# /basic: basicAuth=true, debug=true, debugResponse=true.
# Valid Basic credentials: arbitrary username, password = API key.
for credentials in "$BASIC_VALID" "$BASIC_VALID_OTHER_USER" \
  "basic dXNlcjp0ZXN0LWtleQ=="; do
  label="basic valid credentials ($credentials)"
  mark="$(log_mark)"
  status="$(fetch /basic -H "Authorization: $credentials")"
  assert_status 200 "$status" "$label"
  assert_no_hash_header "$label"
  assert_no_www_authenticate "$label"
  grep -qi "^Authorization: $credentials" "$TMP/body" \
    || fail "$label: Authorization header was not forwarded"
  sleep 1
  new="$(log_since "$mark")"
  if printf '%s\n' "$new" | grep -Fq "Unknown API key SHA256:"; then
    fail "$label: unexpected debug log line: $new"
  fi
  pass "$label"
done

# Unknown Basic password: generic 401 with the Basic challenge (so a browser
# shows its login dialog), plus hash header and log because both debug options
# are on. Neither the username nor the password may leak.
label="basic unknown password"
mark="$(log_mark)"
status="$(fetch /basic -H "Authorization: $BASIC_UNKNOWN")"
assert_status 401 "$status" "$label"
assert_body "Unauthorized" "$label"
assert_www_authenticate "$BASIC_CHALLENGE" "$label"
assert_hash_header "$BASIC_UNKNOWN_HASH" "$label"
wait_for_log "$mark" "WARN Unknown API key SHA256: $BASIC_UNKNOWN_HEX" \
  || fail "$label: debug log line is missing"
new="$(log_since "$mark")"
for leaked in "wrong-key" "alice" "d3Jvbmcta2V5" "YWxpY2U"; do
  if printf '%s\n' "$new" | grep -Fq "$leaked"; then
    fail "$label: debug log leaks '$leaked'"
  fi
done
if printf '%s\n' "$new" | grep -Fq "$BASIC_UNKNOWN"; then
  fail "$label: debug log leaks the Authorization header"
fi
pass "$label: Basic challenge, hash header and log hash only"

# A Basic request takes precedence over the regular key header: a valid
# X-API-Key does not rescue an unknown Basic password.
label="basic unknown password with valid key header"
status="$(fetch /basic -H "Authorization: $BASIC_UNKNOWN" -H "X-API-Key: $VALID_KEY")"
assert_status 401 "$status" "$label"
assert_www_authenticate "$BASIC_CHALLENGE" "$label"
pass "$label"

# Malformed Basic credentials still get the Basic challenge, but no hash
# header and no debug log line.
for bad in "Basic !!!not-base64!!!" "Basic dXNlcjo=" "Basic"; do
  label="basic malformed credentials ($bad)"
  mark="$(log_mark)"
  status="$(fetch /basic -H "Authorization: $bad")"
  assert_status 401 "$status" "$label"
  assert_body "Unauthorized" "$label"
  assert_www_authenticate "$BASIC_CHALLENGE" "$label"
  assert_no_hash_header "$label"
  sleep 1
  new="$(log_since "$mark")"
  if printf '%s\n' "$new" | grep -Fq "Unknown API key SHA256:"; then
    fail "$label: unexpected debug log line: $new"
  fi
  pass "$label"
done

# With neither Authorization nor a key header, /basic keeps the old behavior
# (no Basic challenge): debugResponse gives the ApiKey hint.
label="basic router without credentials"
mark="$(log_mark)"
status="$(fetch /basic)"
assert_status 401 "$status" "$label"
assert_body "Unauthorized" "$label"
assert_no_hash_header "$label"
assert_www_authenticate 'ApiKey header="X-API-Key"' "$label"
sleep 1
new="$(log_since "$mark")"
if printf '%s\n' "$new" | grep -Fq "Unknown API key SHA256:"; then
  fail "$label: unexpected debug log line: $new"
fi
pass "$label: ApiKey hint, no Basic challenge"

# A non-Basic Authorization header does not enter the Basic path.
label="basic router with bearer token and valid key header"
status="$(fetch /basic -H "Authorization: Bearer token" -H "X-API-Key: $VALID_KEY")"
assert_status 200 "$status" "$label"
assert_no_hash_header "$label"
assert_no_www_authenticate "$label"
pass "$label"

label="basic router with bearer token only"
status="$(fetch /basic -H "Authorization: Bearer token")"
assert_status 401 "$status" "$label"
assert_www_authenticate 'ApiKey header="X-API-Key"' "$label"
pass "$label"

# On routers without basicAuth, a valid Basic Authorization header is ignored.
label="strict router ignores basic authorization"
status="$(fetch /strict -H "Authorization: $BASIC_VALID")"
assert_status 401 "$status" "$label"
assert_body "Unauthorized" "$label"
assert_no_hash_header "$label"
assert_no_www_authenticate "$label"
pass "$label"

# /realm: custom basicAuthRealm with quotes and a backslash; debug and
# debugResponse are off. Only the Basic challenge text changes.
label="custom realm valid basic credentials"
status="$(fetch /realm -H "Authorization: $BASIC_VALID")"
assert_status 200 "$status" "$label"
assert_no_hash_header "$label"
assert_no_www_authenticate "$label"
pass "$label"

label="custom realm unknown basic password"
mark="$(log_mark)"
status="$(fetch /realm -H "Authorization: $BASIC_UNKNOWN")"
assert_status 401 "$status" "$label"
assert_body "Unauthorized" "$label"
assert_www_authenticate "$BASIC_CUSTOM_CHALLENGE" "$label"
assert_no_hash_header "$label"
sleep 1
new="$(log_since "$mark")"
if printf '%s\n' "$new" | grep -Fq "Unknown API key SHA256:"; then
  fail "$label: unexpected debug log line: $new"
fi
pass "$label"

label="custom realm malformed basic credentials"
status="$(fetch /realm -H "Authorization: Basic !!!")"
assert_status 401 "$status" "$label"
assert_www_authenticate "$BASIC_CUSTOM_CHALLENGE" "$label"
assert_no_hash_header "$label"
pass "$label"

label="custom realm without credentials"
status="$(fetch /realm)"
assert_status 401 "$status" "$label"
assert_body "Unauthorized" "$label"
assert_no_hash_header "$label"
assert_no_www_authenticate "$label"
pass "$label: no Basic challenge without a Basic request"

# /nochallenge: basicAuth=true with basicAuthResponse=false, debug and
# debugResponse on. Basic credentials still authenticate, but no Basic
# challenge is ever sent; hash header, logs, and the ApiKey hint are unchanged.
for credentials in "$BASIC_VALID" "$BASIC_VALID_OTHER_USER"; do
  label="nochallenge valid credentials ($credentials)"
  mark="$(log_mark)"
  status="$(fetch /nochallenge -H "Authorization: $credentials")"
  assert_status 200 "$status" "$label"
  assert_no_hash_header "$label"
  assert_no_www_authenticate "$label"
  grep -qi "^Authorization: $credentials" "$TMP/body" \
    || fail "$label: Authorization header was not forwarded"
  sleep 1
  new="$(log_since "$mark")"
  if printf '%s\n' "$new" | grep -Fq "Unknown API key SHA256:"; then
    fail "$label: unexpected debug log line: $new"
  fi
  pass "$label"
done

label="nochallenge unknown password"
mark="$(log_mark)"
status="$(fetch /nochallenge -H "Authorization: $BASIC_UNKNOWN")"
assert_status 401 "$status" "$label"
assert_body "Unauthorized" "$label"
assert_no_www_authenticate "$label"
assert_hash_header "$BASIC_UNKNOWN_HASH" "$label"
wait_for_log "$mark" "WARN Unknown API key SHA256: $BASIC_UNKNOWN_HEX" \
  || fail "$label: debug log line is missing"
new="$(log_since "$mark")"
if printf '%s\n' "$new" | grep -Fq "$BASIC_UNKNOWN"; then
  fail "$label: debug log leaks the Authorization header"
fi
pass "$label: hash header and log hash, no Basic challenge"

for bad in "Basic !!!not-base64!!!" "Basic dXNlcjo=" "Basic"; do
  reject_clean /nochallenge "nochallenge malformed credentials ($bad)" \
    -H "Authorization: $bad"
done

label="nochallenge without credentials"
mark="$(log_mark)"
status="$(fetch /nochallenge)"
assert_status 401 "$status" "$label"
assert_body "Unauthorized" "$label"
assert_no_hash_header "$label"
assert_www_authenticate 'ApiKey header="X-API-Key"' "$label"
sleep 1
new="$(log_since "$mark")"
if printf '%s\n' "$new" | grep -Fq "Unknown API key SHA256:"; then
  fail "$label: unexpected debug log line: $new"
fi
pass "$label: ApiKey hint, no Basic challenge"

label="nochallenge valid key header"
status="$(fetch /nochallenge -H "X-API-Key: $VALID_KEY")"
assert_status 200 "$status" "$label"
assert_no_hash_header "$label"
assert_no_www_authenticate "$label"
pass "$label"

# Header names are case-insensitive.
status="$(fetch /strict -H "x-api-key: $VALID_KEY")"
assert_status 200 "$status" "lowercase header name"
pass "custom capitalization of X-API-Key is accepted"

# No plaintext key and no configured/valid hash may ever appear in the log.
for secret in "$VALID_KEY" "$OTHER_KEY" \
  "$OTHER_KEY-strict" "$OTHER_KEY-debug" "$OTHER_KEY-response" "$OTHER_KEY-both" \
  "dXNlcjp0ZXN0LWtleQ==" "Ym9iOnRlc3Qta2V5" "YWxpY2U6d3Jvbmcta2V5" \
  "d3Jvbmcta2V5" "alice" "Mellon" "Say \"Mellon\"" \
  "Never shown realm"; do
  if grep -Fq "$secret" "$LOG_FILE"; then
    fail "Traefik log leaks plaintext key '$secret'"
  fi
done
if grep -Fq "${VALID_HASH#sha256:}" "$LOG_FILE"; then
  fail "Traefik log leaks the hash of the valid key"
fi
pass "Traefik log contains no plaintext keys and no valid key hash"

echo "All smoke tests passed."
