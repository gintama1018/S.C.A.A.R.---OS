#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$ROOT_DIR/work/initramfs"
OUT_DIR="$ROOT_DIR/out"

mkdir -p "$OUT_DIR"
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR"/{bin,sbin,usr/bin,usr/sbin,etc,proc,sys,dev,run,tmp,mnt/root}

BUSYBOX_BIN="$(command -v busybox || true)"
if [ -z "$BUSYBOX_BIN" ] || [ ! -x "$BUSYBOX_BIN" ]; then
  echo "ERROR: busybox binary not found. Install 'busybox-static'." >&2
  exit 1
fi

# Ensure BusyBox is statically linked so zero shared libraries are needed in Phase 0
if ldd "$BUSYBOX_BIN" >/dev/null 2>&1; then
  echo "ERROR: $BUSYBOX_BIN appears dynamically linked; install 'busybox-static'." >&2
  ldd "$BUSYBOX_BIN" >&2 || true
  exit 1
fi

echo "[scar-initramfs] Using static BusyBox: $BUSYBOX_BIN"
cp "$BUSYBOX_BIN" "$WORK_DIR/bin/busybox"
chmod 0755 "$WORK_DIR/bin/busybox"

echo "[scar-initramfs] Installing BusyBox applet symlinks..."
while IFS= read -r applet; do
  [ -n "$applet" ] || continue
  case "$applet" in
    busybox|init|linuxrc|poweroff|reboot|halt)
      continue
      ;;
  esac
  ln -sf /bin/busybox "$WORK_DIR/bin/$applet"
done < <("$BUSYBOX_BIN" --list)

# Provide explicit forced poweroff/reboot/halt wrappers because BusyBox sh is PID 1
cat > "$WORK_DIR/sbin/poweroff" <<'EOF'
#!/bin/sh
echo "[scar-initramfs] Executing poweroff..."
sync
/bin/busybox poweroff -f || true
if [ -w /proc/sysrq-trigger ]; then
  echo "[scar-initramfs] Fallback sysrq poweroff..."
  echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true
  echo o > /proc/sysrq-trigger
fi
EOF
chmod 0755 "$WORK_DIR/sbin/poweroff"

for cmd in reboot halt; do
  cat > "$WORK_DIR/sbin/$cmd" <<EOF
#!/bin/sh
echo "[scar-initramfs] Executing $cmd..."
sync
exec /bin/busybox $cmd -f
EOF
  chmod 0755 "$WORK_DIR/sbin/$cmd"
done

cat > "$WORK_DIR/etc/profile" <<'EOF'
export PS1='scar-initramfs:\w# '
poweroff() { /sbin/poweroff "$@"; }
reboot() { /sbin/reboot "$@"; }
halt() { /sbin/halt "$@"; }
EOF
chmod 0644 "$WORK_DIR/etc/profile"

cp "$ROOT_DIR/initramfs/init" "$WORK_DIR/init"
chmod 0755 "$WORK_DIR/init"

OUT_INITRAMFS="$OUT_DIR/initramfs.cpio.zst"
echo "[scar-initramfs] Packing $OUT_INITRAMFS..."

pack_cpio() {
  if [ "$(id -u)" -eq 0 ]; then
    mknod -m 0622 "$WORK_DIR/dev/console" c 5 1
    mknod -m 0666 "$WORK_DIR/dev/null" c 1 3
  fi
  (
    cd "$WORK_DIR"
    find . -print0 | LC_ALL=C sort -z | \
      cpio --null --create --format=newc --owner=+0:+0 --quiet | \
      zstd -19 -T0 -q -o "$OUT_INITRAMFS"
  )
}

if [ "$(id -u)" -eq 0 ]; then
  pack_cpio
elif command -v fakeroot >/dev/null 2>&1; then
  fakeroot bash -c '
    set -euo pipefail
    mknod -m 0622 "$1/dev/console" c 5 1
    mknod -m 0666 "$1/dev/null" c 1 3
    cd "$1"
    find . -print0 | LC_ALL=C sort -z | \
      cpio --null --create --format=newc --owner=+0:+0 --quiet | \
      zstd -19 -T0 -q -o "$2"
  ' _ "$WORK_DIR" "$OUT_INITRAMFS"
else
  pack_cpio
fi

ls -lh "$OUT_INITRAMFS"
echo "[scar-initramfs] Done."
