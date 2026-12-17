#!/bin/sh
set -e

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi

cat <<'EOF'
[scx-scar] Installed standalone scx_scar, scar-ctl, scar-run, and systemd slices.
  Start now   : sudo systemctl enable --now scx_scar
  Check state : sudo scar-ctl status
  Build-Max   : sudo scar-ctl mode build-max
  Isolate app : scar-run browser <app> | scar-run build <cmd>
  Default EEVDF reverts automatically if scx_scar stops or exits.
EOF
