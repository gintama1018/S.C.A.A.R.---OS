export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export XDG_RUNTIME_DIR="/run/user/$(id -u)"
export LIBSEAT_BACKEND="seatd"
export SEATD_SOCK="/run/seatd.sock"
export XDG_CURRENT_DESKTOP="sway"
export MOZ_ENABLE_WAYLAND=1
export WLR_RENDERER_ALLOW_SOFTWARE=1

if [ -f "$HOME/.bashrc" ]; then
  . "$HOME/.bashrc"
fi

if [ -z "${WAYLAND_DISPLAY:-}" ] && [ "$(tty 2>/dev/null || true)" = "/dev/tty1" ] && [ -e /dev/dri/card0 ]; then
  if command -v dbus-run-session >/dev/null 2>&1 && command -v sway >/dev/null 2>&1; then
    exec dbus-run-session -- sway >/tmp/sway.log 2>&1
  fi
fi
