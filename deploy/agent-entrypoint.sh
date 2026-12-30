#!/bin/sh
set -eu

if [ ! -c /dev/net/tun ]; then
  echo "[WARN] /dev/net/tun character device not found; attempting to create..."
  mkdir -p /dev/net
  mknod /dev/net/tun c 10 200 || echo "[WARN] Could not mknod /dev/net/tun; ensure container mounts /dev/net/tun"
  chmod 600 /dev/net/tun 2>/dev/null || true
fi

exec "$@"
