#!/usr/bin/env bash
# Интеграционный E2E-тест PCP Server против временной конфигурации и SQLite БД на localhost.
# Проверяет: /health, /_matrix/client/versions, /_matrix/key/v2/server,
# /_matrix/client/v3/register, /_matrix/client/v3/login, /_matrix/client/v3/account/whoami,
# /_matrix/client/v3/createRoom, /_matrix/client/v3/rooms/.../send/m.room.message/...,
# /_matrix/client/v3/sync, /_matrix/metrics и корректное завершение по SIGTERM.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -n "${PCP_SERVER_BIN:-}" ]]; then
  SERVER_BIN="${PCP_SERVER_BIN}"
elif [[ -x "./build/src/pcp-server" ]]; then
  SERVER_BIN="./build/src/pcp-server"
else
  SERVER_BIN="${REPO_ROOT}/build/src/pcp-server"
fi

if [[ ! -x "${SERVER_BIN}" ]]; then
  echo "ERROR: pcp-server binary not found or not executable at: ${SERVER_BIN}" >&2
  exit 1
fi

for cmd in curl python3; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "ERROR: required command '${cmd}' is not installed" >&2
    exit 1
  fi
done

TMPDIR="$(mktemp -d -t pcp-e2e-XXXXXX)"
SERVER_PID=""
SERVER_LOG="${TMPDIR}/pcp-server.log"

cleanup() {
  local exit_code=$?
  if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill -TERM "${SERVER_PID}" 2>/dev/null || true
    for _ in $(seq 1 30); do
      if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
        break
      fi
      sleep 0.2
    done
    if kill -0 "${SERVER_PID}" 2>/dev/null; then
      kill -KILL "${SERVER_PID}" 2>/dev/null || true
    fi
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  if [[ "${exit_code}" -ne 0 ]] && [[ -f "${SERVER_LOG}" ]]; then
    echo "=== PCP Server log (${SERVER_LOG}) ===" >&2
    cat "${SERVER_LOG}" >&2 || true
    echo "=== End of PCP Server log ===" >&2
  fi
  rm -rf "${TMPDIR}"
  exit "${exit_code}"
}
trap cleanup EXIT

# Выбираем свободный локальный TCP-порт для исключения конфликтов в CI.
PORT="$(python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
')"

BASE_URL="http://127.0.0.1:${PORT}"
SERVER_NAME="localhost"
DB_PATH="${TMPDIR}/homeserver.db"
MEDIA_DIR="${TMPDIR}/media_store"
SIGNING_KEY_PATH="${TMPDIR}/${SERVER_NAME}.signing.key"
CONFIG_PATH="${TMPDIR}/homeserver.yaml"

mkdir -p "${MEDIA_DIR}"

# Генерируем валидный 32-байтный Ed25519 signing.key в формате Synapse.
python3 - "${SIGNING_KEY_PATH}" <<'PY'
import base64
import os
import sys

seed = os.urandom(32)
b64_unpadded = base64.b64encode(seed).decode("ascii").rstrip("=")
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write(f"ed25519 a_e2e {b64_unpadded}\n")
os.chmod(sys.argv[1], 0o600)
PY

cat >"${CONFIG_PATH}" <<EOF
server_name: "${SERVER_NAME}"
public_baseurl: "${BASE_URL}/"
report_stats: false
enable_metrics: true
enable_registration: true
enable_registration_without_verification: true
bcrypt_rounds: 4
signing_key_path: "${SIGNING_KEY_PATH}"
macaroon_secret_key: "e2e-macaroon-secret-key-0123456789abcdef"
form_secret: "e2e-form-secret-0123456789abcdef"
registration_shared_secret: "e2e-registration-secret-0123456789abcdef"
media_store_path: "${MEDIA_DIR}"
trusted_key_servers: []
suppress_key_server_warning: true
database:
  name: sqlite3
  args:
    database: "${DB_PATH}"
listeners:
  - port: ${PORT}
    tls: false
    type: http
    x_forwarded: false
    bind_addresses:
      - "127.0.0.1"
    resources:
      - names:
          - client
          - federation
          - keys
          - health
          - metrics
        compress: false
EOF

# Вспомогательная функция HTTP-запроса: сохраняет тело в файл и возвращает HTTP-статус.
RESP_FILE="${TMPDIR}/response.body"
http_request() {
  local method="$1"
  local url="$2"
  local body="${3:-}"
  local token="${4:-}"

  local -a args=(
    -sS
    -X "${method}"
    -o "${RESP_FILE}"
    -w "%{http_code}"
    --max-time 15
  )
  if [[ -n "${token}" ]]; then
    args+=(-H "Authorization: Bearer ${token}")
  fi
  if [[ -n "${body}" ]]; then
    args+=(-H "Content-Type: application/json" --data "${body}")
  fi

  curl "${args[@]}" "${url}"
}

assert_status() {
  local step="$1"
  local expected="$2"
  local actual="$3"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "FAIL [${step}]: expected HTTP ${expected}, got HTTP ${actual}" >&2
    echo "Response body:" >&2
    cat "${RESP_FILE}" >&2 || true
    echo "" >&2
    exit 1
  fi
}

echo "[1/11] Starting ${SERVER_BIN} on ${BASE_URL} (SQLite: ${DB_PATH})..."
"${SERVER_BIN}" -c "${CONFIG_PATH}" >"${SERVER_LOG}" 2>&1 &
SERVER_PID=$!

# Ожидаем готовности /health (до 30 секунд).
READY=0
for _ in $(seq 1 150); do
  if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
    echo "ERROR: pcp-server exited prematurely during startup" >&2
    exit 1
  fi
  STATUS="$(curl -s -o "${RESP_FILE}" -w "%{http_code}" --max-time 2 "${BASE_URL}/health" || true)"
  if [[ "${STATUS}" == "200" ]]; then
    READY=1
    break
  fi
  sleep 0.2
done

if [[ "${READY}" -ne 1 ]]; then
  echo "ERROR: pcp-server did not become healthy on ${BASE_URL}/health within 30s" >&2
  exit 1
fi

HEALTH_BODY="$(cat "${RESP_FILE}")"
if [[ "${HEALTH_BODY}" != *"OK"* ]]; then
  echo "FAIL [/health]: expected body containing 'OK', got '${HEALTH_BODY}'" >&2
  exit 1
fi
echo "PASS [1/11] GET /health -> 200 (${HEALTH_BODY})"

echo "[2/11] Testing GET /_matrix/client/versions..."
STATUS="$(http_request GET "${BASE_URL}/_matrix/client/versions")"
assert_status "GET /_matrix/client/versions" "200" "${STATUS}"
python3 - "${RESP_FILE}" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
versions = data.get("versions")
assert isinstance(versions, list) and len(versions) > 0, f"Invalid versions: {data}"
assert any(v.startswith("v1.") or v.startswith("r0.") for v in versions), f"Unexpected versions: {versions}"
PY
echo "PASS [2/11] GET /_matrix/client/versions"

echo "[3/11] Testing GET /_matrix/key/v2/server..."
STATUS="$(http_request GET "${BASE_URL}/_matrix/key/v2/server")"
assert_status "GET /_matrix/key/v2/server" "200" "${STATUS}"
python3 - "${RESP_FILE}" "${SERVER_NAME}" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
expected_server = sys.argv[2]
assert data.get("server_name") == expected_server, f"Wrong server_name: {data}"
verify_keys = data.get("verify_keys")
assert isinstance(verify_keys, dict) and len(verify_keys) > 0, f"Missing verify_keys: {data}"
signatures = data.get("signatures")
assert isinstance(signatures, dict) and expected_server in signatures, f"Missing signatures: {data}"
PY
echo "PASS [3/11] GET /_matrix/key/v2/server"

echo "[4/11] Testing POST /_matrix/client/v3/register..."
TEST_USER="alice_e2e"
TEST_PASS="SuperSecretPassword123!"
EXPECTED_MXID="@${TEST_USER}:${SERVER_NAME}"

REG_PAYLOAD="{\"username\":\"${TEST_USER}\",\"password\":\"${TEST_PASS}\",\"auth\":{\"type\":\"m.login.dummy\"}}"
STATUS="$(http_request POST "${BASE_URL}/_matrix/client/v3/register" "${REG_PAYLOAD}")"
if [[ "${STATUS}" == "401" ]]; then
  # Поддержка двухшаговой UIAA-регистрации: извлекаем session и завершаем этап m.login.dummy.
  UIAA_SESSION="$(python3 - "${RESP_FILE}" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
session = data.get("session", "")
assert session, f"Expected UIAA session in 401 response: {data}"
print(session)
PY
)"
  REG_PAYLOAD="{\"username\":\"${TEST_USER}\",\"password\":\"${TEST_PASS}\",\"auth\":{\"type\":\"m.login.dummy\",\"session\":\"${UIAA_SESSION}\"}}"
  STATUS="$(http_request POST "${BASE_URL}/_matrix/client/v3/register" "${REG_PAYLOAD}")"
fi
assert_status "POST /_matrix/client/v3/register" "200" "${STATUS}"
REG_TOKEN="$(python3 - "${RESP_FILE}" "${EXPECTED_MXID}" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
assert data.get("user_id") == sys.argv[2], f"Unexpected user_id: {data}"
token = data.get("access_token", "")
device_id = data.get("device_id", "")
assert token, f"Missing access_token: {data}"
assert device_id, f"Missing device_id: {data}"
print(token)
PY
)"
echo "PASS [4/11] POST /_matrix/client/v3/register (${EXPECTED_MXID})"

echo "[5/11] Testing POST /_matrix/client/v3/login..."
LOGIN_PAYLOAD="{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"${TEST_USER}\"},\"password\":\"${TEST_PASS}\"}"
STATUS="$(http_request POST "${BASE_URL}/_matrix/client/v3/login" "${LOGIN_PAYLOAD}")"
assert_status "POST /_matrix/client/v3/login" "200" "${STATUS}"
ACCESS_TOKEN="$(python3 - "${RESP_FILE}" "${EXPECTED_MXID}" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
assert data.get("user_id") == sys.argv[2], f"Unexpected user_id: {data}"
token = data.get("access_token", "")
device_id = data.get("device_id", "")
assert token, f"Missing access_token: {data}"
assert device_id, f"Missing device_id: {data}"
print(token)
PY
)"
if [[ -z "${REG_TOKEN}" || -z "${ACCESS_TOKEN}" ]]; then
  echo "FAIL [login]: empty access token" >&2
  exit 1
fi
echo "PASS [5/11] POST /_matrix/client/v3/login"

echo "[6/11] Testing GET /_matrix/client/v3/account/whoami..."
# Проверяем, что неаутентифицированный запрос отклоняется с HTTP 401.
UNAUTH_STATUS="$(http_request GET "${BASE_URL}/_matrix/client/v3/account/whoami")"
assert_status "GET /_matrix/client/v3/account/whoami (unauthenticated)" "401" "${UNAUTH_STATUS}"

STATUS="$(http_request GET "${BASE_URL}/_matrix/client/v3/account/whoami" "" "${ACCESS_TOKEN}")"
assert_status "GET /_matrix/client/v3/account/whoami" "200" "${STATUS}"
python3 - "${RESP_FILE}" "${EXPECTED_MXID}" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
assert data.get("user_id") == sys.argv[2], f"whoami mismatch: {data}"
PY
echo "PASS [6/11] GET /_matrix/client/v3/account/whoami"

echo "[7/11] Testing POST /_matrix/client/v3/createRoom..."
CREATE_ROOM_PAYLOAD='{"name":"E2E Test Room","topic":"PCP integration test","preset":"private_chat"}'
STATUS="$(http_request POST "${BASE_URL}/_matrix/client/v3/createRoom" "${CREATE_ROOM_PAYLOAD}" "${ACCESS_TOKEN}")"
assert_status "POST /_matrix/client/v3/createRoom" "200" "${STATUS}"
ROOM_ID="$(python3 - "${RESP_FILE}" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
room_id = data.get("room_id", "")
assert room_id.startswith("!"), f"Invalid room_id: {data}"
print(room_id)
PY
)"
ENCODED_ROOM_ID="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "${ROOM_ID}")"
echo "PASS [7/11] POST /_matrix/client/v3/createRoom (${ROOM_ID})"

echo "[8/11] Testing PUT /_matrix/client/v3/rooms/.../send/m.room.message/..."
MSG_BODY="Hello from PCP E2E integration test!"
SEND_PAYLOAD="{\"msgtype\":\"m.text\",\"body\":\"${MSG_BODY}\"}"
STATUS="$(http_request PUT "${BASE_URL}/_matrix/client/v3/rooms/${ENCODED_ROOM_ID}/send/m.room.message/txn_e2e_1" "${SEND_PAYLOAD}" "${ACCESS_TOKEN}")"
assert_status "PUT /_matrix/client/v3/rooms/{roomId}/send/m.room.message/{txnId}" "200" "${STATUS}"
EVENT_ID="$(python3 - "${RESP_FILE}" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
event_id = data.get("event_id", "")
assert event_id.startswith("$"), f"Invalid event_id: {data}"
print(event_id)
PY
)"
echo "PASS [8/11] PUT /_matrix/client/v3/rooms/${ROOM_ID}/send/m.room.message/txn_e2e_1 (${EVENT_ID})"

echo "[9/11] Testing GET /_matrix/client/v3/sync..."
STATUS="$(http_request GET "${BASE_URL}/_matrix/client/v3/sync?timeout=0" "" "${ACCESS_TOKEN}")"
assert_status "GET /_matrix/client/v3/sync" "200" "${STATUS}"
python3 - "${RESP_FILE}" "${ROOM_ID}" "${EVENT_ID}" "${MSG_BODY}" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
room_id, event_id, expected_body = sys.argv[2], sys.argv[3], sys.argv[4]

next_batch = data.get("next_batch", "")
assert isinstance(next_batch, str) and len(next_batch) > 0, f"Missing next_batch: {data}"

joined = data.get("rooms", {}).get("join", {})
assert room_id in joined, f"Created room {room_id} missing from /sync rooms.join: {list(joined.keys())}"

timeline_events = joined[room_id].get("timeline", {}).get("events", [])
matched = [
    ev for ev in timeline_events
    if ev.get("type") == "m.room.message"
    and (ev.get("event_id") == event_id or ev.get("content", {}).get("body") == expected_body)
]
assert len(matched) >= 1, f"Sent message {event_id} not found in timeline: {timeline_events}"
assert matched[0].get("content", {}).get("body") == expected_body, f"Message body mismatch: {matched[0]}"
PY
echo "PASS [9/11] GET /_matrix/client/v3/sync (verified room and message event)"

echo "[10/11] Testing GET /_matrix/metrics..."
STATUS="$(http_request GET "${BASE_URL}/_matrix/metrics")"
assert_status "GET /_matrix/metrics" "200" "${STATUS}"
python3 - "${RESP_FILE}" <<'PY'
import sys

with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
    body = f.read()
assert len(body.strip()) > 0, "Empty /_matrix/metrics response"
assert ("# HELP" in body) or ("# TYPE" in body) or ("_" in body), f"Unexpected metrics payload: {body[:200]}"
PY
echo "PASS [10/11] GET /_matrix/metrics"

echo "[11/11] Testing clean SIGTERM shutdown (PID ${SERVER_PID})..."
kill -TERM "${SERVER_PID}"

EXITED=0
for _ in $(seq 1 100); do
  if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
    EXITED=1
    break
  fi
  sleep 0.15
done

if [[ "${EXITED}" -ne 1 ]]; then
  echo "FAIL [SIGTERM]: pcp-server did not exit within 15s after SIGTERM" >&2
  exit 1
fi

set +e
wait "${SERVER_PID}"
SERVER_EXIT=$?
set -e
SERVER_PID=""

if [[ "${SERVER_EXIT}" -ne 0 ]]; then
  echo "FAIL [SIGTERM]: expected clean exit code 0, got ${SERVER_EXIT}" >&2
  exit 1
fi
echo "PASS [11/11] Clean SIGTERM shutdown (exit code 0)"

echo "ALL PCP SERVER E2E INTEGRATION CHECKS PASSED!"
