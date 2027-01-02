#!/bin/sh
set -eu

STATE_FILE="/var/lib/nexuswan/headless_profiles.json"
SOCK_PATH="/var/run/nexuswan-daemon.sock"

mkdir -p -m 0700 /var/lib/nexuswan
chmod 0700 /var/lib/nexuswan
mkdir -p /var/run
rm -f "${SOCK_PATH}"

/usr/local/sbin/nexuswan-daemon &
DAEMON_PID=$!

cleanup() {
  kill -TERM "${DAEMON_PID}" 2>/dev/null || true
  wait "${DAEMON_PID}" 2>/dev/null || true
  exit 0
}
trap cleanup INT TERM

# Wait up to 6s for IPC socket readiness
i=0
while [ ! -S "${SOCK_PATH}" ] && [ "${i}" -lt 30 ]; do
  sleep 0.2
  i=$((i + 1))
done

# Auto-enroll on first boot if NEXUS_ENROLL_URI is provided and no saved profile exists yet
if [ ! -s "${STATE_FILE}" ] && [ -n "${NEXUS_ENROLL_URI:-}" ]; then
  if [ -n "${NEXUS_DEVICE_NAME:-}" ]; then
    /usr/bin/nexuswan join "${NEXUS_ENROLL_URI}" --name "${NEXUS_DEVICE_NAME}" || true
  else
    /usr/bin/nexuswan join "${NEXUS_ENROLL_URI}" || true
  fi
fi

wait "${DAEMON_PID}"
