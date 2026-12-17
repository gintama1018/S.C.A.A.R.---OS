umask 027
export PATH="/usr/local/bin:/usr/bin:/bin"
export LANG="C.UTF-8"
export LC_ALL="C.UTF-8"
export XDG_RUNTIME_DIR="/run/user/$(id -u)"
export LIBSEAT_BACKEND="seatd"
export SEATD_SOCK="/run/seatd.sock"
export XDG_CURRENT_DESKTOP="sway"
export GDK_BACKEND="wayland"
export SDL_VIDEODRIVER="wayland"
export QT_QPA_PLATFORM="wayland"
export MOZ_ENABLE_WAYLAND=1
export GTK_THEME="Adwaita:dark"
export WLR_RENDERER_ALLOW_SOFTWARE=1

# Use hardware GLES2 on real Intel/AMD GPUs; use pixman fallback on virtual/QEMU DRM
if ! grep -qE '0x8086|0x1002' /sys/class/drm/card*/device/vendor 2>/dev/null; then
  export WLR_RENDERER=pixman
  export WLR_NO_HARDWARE_CURSORS=1
fi

if [ -f "$HOME/.bashrc" ]; then
  # shellcheck source=/dev/null
  . "$HOME/.bashrc"
fi

if [ -z "${WAYLAND_DISPLAY:-}" ] && [ "$(tty 2>/dev/null || true)" = "/dev/tty1" ] && [ -e /dev/dri/card0 ]; then
  if [ -x /usr/local/bin/scar-session ]; then
    exec /usr/local/bin/scar-session
  elif command -v dbus-run-session >/dev/null 2>&1 && command -v sway >/dev/null 2>&1; then
    exec dbus-run-session -- sway >"${XDG_RUNTIME_DIR}/sway.log" 2>&1
  fi
fi
