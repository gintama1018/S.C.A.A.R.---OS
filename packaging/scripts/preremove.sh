#!/bin/sh
set -e

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  if systemctl is-active --quiet scx_scar 2>/dev/null; then
    systemctl stop scx_scar >/dev/null 2>&1 || true
  fi
  if systemctl is-enabled --quiet scx_scar 2>/dev/null; then
    systemctl disable scx_scar >/dev/null 2>&1 || true
  fi
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
