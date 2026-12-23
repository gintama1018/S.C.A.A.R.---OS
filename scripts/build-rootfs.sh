#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: scripts/build-rootfs.sh must be run as root (use sudo)." >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$ROOT_DIR/out"
ROOTFS_DIR="$ROOT_DIR/work/rootfs"
DEBIAN_SUITE="${DEBIAN_SUITE:-bookworm}"
DEBIAN_MIRROR="${DEBIAN_MIRROR:-http://deb.debian.org/debian}"
KREL_FILE="$OUT_DIR/kernel/kernel.release"
SCAR_INIT_BIN="${SCAR_INIT_BIN:-$ROOT_DIR/init/target/x86_64-unknown-linux-musl/release/scar-init}"
SCX_SCAR_BIN="${SCX_SCAR_BIN:-$ROOT_DIR/out/scheduler/scx_scar}"
SCAR_CTL_BIN="${SCAR_CTL_BIN:-$ROOT_DIR/out/scheduler/scar-ctl}"

for req in debootstrap mksquashfs depmod; do
  if ! command -v "$req" >/dev/null 2>&1; then
    echo "ERROR: Required tool not found: $req" >&2
    exit 1
  fi
done

if [ ! -f "$KREL_FILE" ]; then
  echo "ERROR: Missing kernel release metadata at $KREL_FILE" >&2
  exit 1
fi
KREL="$(cat "$KREL_FILE")"
MOD_SRC="$OUT_DIR/modules/lib/modules/$KREL"
if [ ! -d "$MOD_SRC" ]; then
  echo "ERROR: Missing kernel modules at $MOD_SRC" >&2
  exit 1
fi

for bin in "$SCAR_INIT_BIN" "$SCX_SCAR_BIN" "$SCAR_CTL_BIN"; do
  if [ ! -x "$bin" ]; then
    echo "ERROR: Missing required static binary at $bin" >&2
    exit 1
  fi

  # Verify binary is statically linked (supports static-PIE and non-PIE static ELFs)
  if command -v readelf >/dev/null 2>&1; then
    if readelf -lW "$bin" | grep -qE '^[[:space:]]*INTERP[[:space:]]' || \
       readelf -dW "$bin" | grep -q '(NEEDED)'; then
      echo "ERROR: $bin requires a dynamic linker or shared libraries; expected static binary." >&2
      readelf -lW "$bin" >&2 || true
      exit 1
    fi
  else
    ldd_out="$(ldd "$bin" 2>&1 || true)"
    if ! printf '%s\n' "$ldd_out" | grep -qE 'statically linked|not a dynamic executable'; then
      echo "ERROR: $bin appears dynamically linked:" >&2
      printf '%s\n' "$ldd_out" >&2
      exit 1
    fi
  fi
done

cleanup_mounts() {
  for m in dev/pts dev sys proc; do
    if mountpoint -q "$ROOTFS_DIR/$m" 2>/dev/null; then
      umount -lf "$ROOTFS_DIR/$m" || true
    fi
  done
}
trap cleanup_mounts EXIT

rm -rf "$ROOTFS_DIR"
mkdir -p "$ROOTFS_DIR" "$OUT_DIR"

echo "[scar-rootfs] Bootstrapping minimal Debian ($DEBIAN_SUITE, --variant=minbase)..."
debootstrap \
  --variant=minbase \
  --arch=amd64 \
  --exclude=systemd,systemd-sysv \
  "$DEBIAN_SUITE" \
  "$ROOTFS_DIR" \
  "$DEBIAN_MIRROR"

# Enable non-free-firmware for Intel/Realtek/Atheros/AMD hardware drivers
cat > "$ROOTFS_DIR/etc/apt/sources.list" <<EOF
deb ${DEBIAN_MIRROR} ${DEBIAN_SUITE} main contrib non-free-firmware
deb ${DEBIAN_MIRROR} ${DEBIAN_SUITE}-updates main contrib non-free-firmware
EOF

# Strictly forbid apt from ever pulling systemd / systemd-sysv / libpam-systemd
mkdir -p "$ROOTFS_DIR/etc/apt/preferences.d"
cat > "$ROOTFS_DIR/etc/apt/preferences.d/00-no-systemd" <<'EOF'
Package: systemd systemd-sysv libpam-systemd
Pin: release *
Pin-Priority: -1
EOF

# Prevent dpkg from writing docs/manpages/info during package installs
mkdir -p "$ROOTFS_DIR/etc/dpkg/dpkg.cfg.d"
cat > "$ROOTFS_DIR/etc/dpkg/dpkg.cfg.d/01-nodoc" <<'EOF'
path-exclude=/usr/share/doc/*
path-exclude=/usr/share/man/*
path-exclude=/usr/share/info/*
path-exclude=/usr/share/lintian/*
path-exclude=/usr/share/linda/*
path-exclude=/usr/share/help/*
path-exclude=/usr/share/locale/*
path-include=/usr/share/locale/en*
path-include=/usr/share/locale/locale.alias
EOF

# Prevent maintainer scripts from starting services inside chroot
cat > "$ROOTFS_DIR/usr/sbin/policy-rc.d" <<'EOF'
#!/bin/sh
exit 101
EOF
chmod 0755 "$ROOTFS_DIR/usr/sbin/policy-rc.d"

cp -L /etc/resolv.conf "$ROOTFS_DIR/etc/resolv.conf" || true
mount --bind /proc "$ROOTFS_DIR/proc"
mount --bind /sys "$ROOTFS_DIR/sys"
mount --bind /dev "$ROOTFS_DIR/dev"
mount --bind /dev/pts "$ROOTFS_DIR/dev/pts"

echo "[scar-rootfs] Installing Phase 4 Chromium, dev toolchain, Mesa/Vulkan, firmware, Wi-Fi, audio, and Wayland packages..."
chroot "$ROOTFS_DIR" /usr/bin/env DEBIAN_FRONTEND=noninteractive apt-get update
chroot "$ROOTFS_DIR" /usr/bin/env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  nftables \
  netbase \
  procps \
  util-linux \
  kmod \
  iproute2 \
  udev \
  dbus \
  sudo \
  ca-certificates \
  curl \
  chrony \
  openssh-client \
  libgl1-mesa-dri \
  libegl-mesa0 \
  libgbm1 \
  libgles2 \
  mesa-vulkan-drivers \
  mesa-va-drivers \
  libdrm2 \
  network-manager \
  wpasupplicant \
  wireless-tools \
  iw \
  rfkill \
  firmware-iwlwifi \
  firmware-realtek \
  firmware-atheros \
  firmware-amd-graphics \
  seatd \
  sway \
  swaybg \
  waybar \
  foot \
  fuzzel \
  wl-clipboard \
  brightnessctl \
  grim \
  slurp \
  fonts-dejavu-core \
  fontconfig \
  fonts-ebgaramond \
  fonts-jetbrains-mono \
  alsa-utils \
  pipewire \
  pipewire-alsa \
  pipewire-pulse \
  wireplumber \
  chromium \
  thunar \
  thunar-volman \
  udisks2 \
  gvfs \
  dosfstools \
  xdg-user-dirs \
  galculator \
  gsimplecal \
  ncal \
  bc \
  pavucontrol \
  pulseaudio-utils \
  mako-notifier \
  libnotify-bin \
  wdisplays \
  wlr-randr \
  wlsunset \
  imv \
  mousepad \
  swaylock \
  swayidle \
  xarchiver \
  unzip \
  zip \
  adwaita-icon-theme \
  hicolor-icon-theme \
  shared-mime-info \
  xdg-utils \
  git \
  build-essential \
  cmake \
  python3 \
  nodejs \
  npm \
  ripgrep \
  neovim \
  nano \
  tmux

echo "[scar-rootfs] Creating unprivileged dev user and hardware groups..."
chroot "$ROOTFS_DIR" /bin/sh -c '
  for g in scar seat video render input audio netdev sudo; do
    groupadd -f "$g"
  done
  if ! id dev >/dev/null 2>&1; then
    useradd -m -u 1000 -s /bin/bash -G scar,seat,video,render,input,audio,netdev,sudo dev
  fi
  echo "dev:scar" | chpasswd
'
mkdir -p "$ROOTFS_DIR/etc/sudoers.d"
printf 'dev ALL=(ALL) NOPASSWD: ALL\n' > "$ROOTFS_DIR/etc/sudoers.d/dev-nopasswd"
chown 0:0 "$ROOTFS_DIR/etc/sudoers.d/dev-nopasswd"
chmod 0440 "$ROOTFS_DIR/etc/sudoers.d/dev-nopasswd"

# Strictly enforce: systemd must NOT be installed as PID 1
if [ -e "$ROOTFS_DIR/lib/systemd/systemd" ] || [ -e "$ROOTFS_DIR/usr/lib/systemd/systemd" ]; then
  echo "ERROR: systemd binary found in rootfs; systemd must not be used." >&2
  exit 1
fi
for forbidden_pkg in systemd systemd-sysv; do
  if chroot "$ROOTFS_DIR" dpkg-query -W -f='${Status}\n' "$forbidden_pkg" 2>/dev/null | grep -qx 'install ok installed'; then
    echo "ERROR: $forbidden_pkg package was pulled into rootfs; aborting." >&2
    exit 1
  fi
done

chroot "$ROOTFS_DIR" apt-get clean
rm -f "$ROOTFS_DIR/usr/sbin/policy-rc.d"
# Remove pam_elogind/pam_systemd and D-Bus login1 activation to prevent 25s su/login hangs
find "$ROOTFS_DIR/etc/pam.d" -type f -exec sed -i '/pam_elogind\.so/d;/pam_systemd\.so/d' {} +
rm -f \
  "$ROOTFS_DIR"/usr/share/dbus-1/system-services/org.freedesktop.login1*.service \
  "$ROOTFS_DIR"/usr/share/dbus-1/system-services/org.freedesktop.elogind*.service
cleanup_mounts

echo "[scar-rootfs] Installing scar-init (PID 1), scx_scar, scar-ctl, and control symlinks..."
mkdir -p "$ROOTFS_DIR/usr/sbin" "$ROOTFS_DIR/usr/bin"
install -o 0 -g 0 -m 0755 "$SCAR_INIT_BIN" "$ROOTFS_DIR/sbin/scar-init"
install -o 0 -g 0 -m 0755 "$SCX_SCAR_BIN" "$ROOTFS_DIR/sbin/scx_scar"
install -o 0 -g 0 -m 0755 "$SCAR_CTL_BIN" "$ROOTFS_DIR/usr/bin/scar-ctl"
rm -f "$ROOTFS_DIR/sbin/init" "$ROOTFS_DIR/sbin/poweroff" "$ROOTFS_DIR/sbin/reboot" "$ROOTFS_DIR/sbin/halt"
rm -f "$ROOTFS_DIR/usr/sbin/init" "$ROOTFS_DIR/usr/sbin/poweroff" "$ROOTFS_DIR/usr/sbin/reboot" "$ROOTFS_DIR/usr/sbin/halt"
ln -sf /sbin/scar-init "$ROOTFS_DIR/sbin/init"
ln -sf /sbin/scar-init "$ROOTFS_DIR/sbin/poweroff"
ln -sf /sbin/scar-init "$ROOTFS_DIR/sbin/reboot"
ln -sf /sbin/scar-init "$ROOTFS_DIR/sbin/halt"
chown -h 0:0 "$ROOTFS_DIR/sbin/init" "$ROOTFS_DIR/sbin/poweroff" "$ROOTFS_DIR/sbin/reboot" "$ROOTFS_DIR/sbin/halt"

echo "[scar-rootfs] Installing kernel modules for $KREL and running depmod..."
mkdir -p "$ROOTFS_DIR/lib/modules"
rm -rf "$ROOTFS_DIR/lib/modules/$KREL"
cp -a --no-preserve=ownership "$MOD_SRC" "$ROOTFS_DIR/lib/modules/$KREL"
chown -R 0:0 "$ROOTFS_DIR/lib/modules/$KREL"
rm -f "$ROOTFS_DIR/lib/modules/$KREL/build" "$ROOTFS_DIR/lib/modules/$KREL/source"
depmod -b "$ROOTFS_DIR" "$KREL"

echo "[scar-rootfs] Applying rootfs-overlay..."
cp -a --no-preserve=ownership "$ROOT_DIR/rootfs-overlay/." "$ROOTFS_DIR/"
find "$ROOTFS_DIR" -name '.gitkeep' -delete 2>/dev/null || true
while IFS= read -r rel; do
  chown -h 0:0 "$ROOTFS_DIR/$rel"
done < <(cd "$ROOT_DIR/rootfs-overlay" && find . -mindepth 1 ! -name '.gitkeep' -printf '%P\n')
chmod 0755 "$ROOTFS_DIR/etc/nftables.conf"
if [ -f "$ROOTFS_DIR/usr/share/scar-os/control-center/server.py" ]; then
  chmod 0755 "$ROOTFS_DIR/usr/share/scar-os/control-center/server.py"
fi
if [ -d "$ROOTFS_DIR/usr/share/fonts/truetype/sahara" ]; then
  chmod 0644 "$ROOTFS_DIR/usr/share/fonts/truetype/sahara"/* 2>/dev/null || true
fi
chroot "$ROOTFS_DIR" fc-cache -f >/dev/null 2>&1 || true
printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$ROOTFS_DIR/etc/resolv.conf"
chown 0:0 "$ROOTFS_DIR/etc/resolv.conf"
: > "$ROOTFS_DIR/etc/motd"
chown 0:0 "$ROOTFS_DIR/etc/motd"
chmod 0644 "$ROOTFS_DIR/etc/motd"

SCAR_TZ="${SCAR_TIMEZONE:-Asia/Kolkata}"
if [ -f "$ROOTFS_DIR/usr/share/zoneinfo/$SCAR_TZ" ]; then
  printf '%s\n' "$SCAR_TZ" > "$ROOTFS_DIR/etc/timezone"
  ln -sf "/usr/share/zoneinfo/$SCAR_TZ" "$ROOTFS_DIR/etc/localtime"
  chown 0:0 "$ROOTFS_DIR/etc/timezone"
  chown -h 0:0 "$ROOTFS_DIR/etc/localtime"
fi

if [ -d "$ROOTFS_DIR/home/dev" ]; then
  chown -R 1000:1000 "$ROOTFS_DIR/home/dev"
fi
for chkpwd in "$ROOTFS_DIR/sbin/unix_chkpwd" "$ROOTFS_DIR/usr/sbin/unix_chkpwd"; do
  if [ -e "$chkpwd" ]; then
    chown 0:0 "$chkpwd"
    chmod 4755 "$chkpwd"
  fi
done
if [ -d "$ROOTFS_DIR/usr/local/bin" ]; then
  chmod 0755 "$ROOTFS_DIR/usr/local/bin"/* 2>/dev/null || true
  ln -sf /usr/local/bin/scar-chromium "$ROOTFS_DIR/usr/local/bin/dev-chromium"
  chown -h 0:0 "$ROOTFS_DIR/usr/local/bin/dev-chromium"
  if [ -x "$ROOTFS_DIR/usr/bin/imv-wayland" ] && [ ! -e "$ROOTFS_DIR/usr/bin/imv" ]; then
    ln -sf /usr/bin/imv-wayland "$ROOTFS_DIR/usr/local/bin/imv"
    chown -h 0:0 "$ROOTFS_DIR/usr/local/bin/imv"
  elif [ -x "$ROOTFS_DIR/usr/libexec/imv/imv" ] && [ ! -e "$ROOTFS_DIR/usr/bin/imv" ]; then
    ln -sf /usr/libexec/imv/imv "$ROOTFS_DIR/usr/local/bin/imv"
    chown -h 0:0 "$ROOTFS_DIR/usr/local/bin/imv"
  fi
fi

echo "[scar-rootfs] Hiding duplicate stock launcher entries from fuzzel..."
mkdir -p "$ROOTFS_DIR/usr/local/share/applications"
for dup_desktop in chromium.desktop footclient.desktop foot-server.desktop; do
  if [ -e "$ROOTFS_DIR/usr/share/applications/$dup_desktop" ]; then
    printf '[Desktop Entry]\nType=Application\nName=%s\nNoDisplay=true\n' "${dup_desktop%.desktop}" \
      > "$ROOTFS_DIR/usr/local/share/applications/$dup_desktop"
    chown 0:0 "$ROOTFS_DIR/usr/local/share/applications/$dup_desktop"
    chmod 0644 "$ROOTFS_DIR/usr/local/share/applications/$dup_desktop"
  fi
done

# Mountpoints used during switch_root from initramfs
mkdir -p "$ROOTFS_DIR/live/medium" "$ROOTFS_DIR/live/lower" "$ROOTFS_DIR/live/overlay"
mkdir -p "$ROOTFS_DIR/proc" "$ROOTFS_DIR/sys" "$ROOTFS_DIR/dev" "$ROOTFS_DIR/run" "$ROOTFS_DIR/tmp"
chmod 1777 "$ROOTFS_DIR/tmp"

echo "[scar-rootfs] Stripping apt caches, docs, manpages, non-English locales, and logs..."
rm -rf "$ROOTFS_DIR/var/cache/apt"/* "$ROOTFS_DIR/var/lib/apt/lists"/*
rm -rf "$ROOTFS_DIR/usr/share/doc"/* "$ROOTFS_DIR/usr/share/man"/* "$ROOTFS_DIR/usr/share/info"/*
rm -rf "$ROOTFS_DIR/usr/share/lintian"/* "$ROOTFS_DIR/usr/share/linda"/*
rm -rf "$ROOTFS_DIR/usr/share/help"/*
if [ -d "$ROOTFS_DIR/usr/share/locale" ]; then
  find "$ROOTFS_DIR/usr/share/locale" -mindepth 1 -maxdepth 1 \
    ! -name 'en*' ! -name 'locale.alias' -exec rm -rf {} + 2>/dev/null || true
fi
find "$ROOTFS_DIR/var/log" -type f -delete 2>/dev/null || true
rm -rf "$ROOTFS_DIR/tmp"/* "$ROOTFS_DIR/run"/*

echo "[scar-rootfs] Verifying PID 1, sched_ext, Wayland/Mesa, desktop apps, and network invariants..."
chroot "$ROOTFS_DIR" /usr/bin/env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin /bin/sh -c '
  for cmd in \
    /sbin/scar-init /sbin/scx_scar scar-ctl \
    sway swaybg waybar foot fuzzel chromium \
    scar-chromium scar-build scar-audit scar-settings scar-power scar-volumebar scar-help scar-session scar-greeter scar-about scar-center scar-frozen-status \
    fc-cache thunar galculator gsimplecal cal ncal bc pavucontrol pactl mako notify-send \
    wdisplays wlr-randr wlsunset xdg-user-dirs-update imv mousepad swaylock swayidle xarchiver unzip zip \
    gcc git node nvim nano rg seatd NetworkManager; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      echo "ERROR: Missing required executable inside rootfs: $cmd" >&2
      exit 1
    fi
  done
'
test -s "$ROOTFS_DIR/usr/share/backgrounds/scar-wallpaper.png"
test -s "$ROOTFS_DIR/usr/share/fonts/truetype/sahara/Manrope.ttf"
test -s "$ROOTFS_DIR/usr/share/scar-os/control-center/index.html"
test -s "$ROOTFS_DIR/usr/share/scar-os/control-center/server.py"
test -s "$ROOTFS_DIR/usr/share/scar-os/startpage/index.html"
test -s "$ROOTFS_DIR/etc/chromium/policies/managed/sahara.json"
test -s "$ROOTFS_DIR/home/dev/.config/foot/foot-dark.ini"
test -s "$ROOTFS_DIR/home/dev/.config/gtk-4.0/settings.ini"
test -s "$ROOTFS_DIR/etc/pam.d/swaylock"
test -s "$ROOTFS_DIR/etc/polkit-1/rules.d/50-scar-udisks.rules"
test -s "$ROOTFS_DIR/etc/ssl/certs/ca-certificates.crt"
test "$(readlink "$ROOTFS_DIR/sbin/init")" = "/sbin/scar-init"
test "$(readlink "$ROOTFS_DIR/sbin/poweroff")" = "/sbin/scar-init"
test "$(readlink "$ROOTFS_DIR/sbin/reboot")" = "/sbin/scar-init"
test -s "$ROOTFS_DIR/etc/protocols"
grep -qE '^ipv6-icmp[[:space:]]+58' "$ROOTFS_DIR/etc/protocols"
grep -q '^dev:' "$ROOTFS_DIR/etc/passwd"
grep -qx "${SCAR_TZ}" "$ROOTFS_DIR/etc/timezone" || true

OUT_SQUASHFS="$OUT_DIR/rootfs.squashfs"
echo "[scar-rootfs] Packing $OUT_SQUASHFS (zstd)..."
rm -f "$OUT_SQUASHFS"
mksquashfs "$ROOTFS_DIR" "$OUT_SQUASHFS" -comp zstd -b 262144 -Xcompression-level 19 -noappend

ls -lh "$OUT_SQUASHFS"
rm -rf "$ROOTFS_DIR"
if [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ]; then
  chown -R "${SUDO_UID}:${SUDO_GID}" "$ROOT_DIR/work" "$OUT_DIR"
fi
echo "[scar-rootfs] Done."
