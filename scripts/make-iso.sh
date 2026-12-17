#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_ISO="$ROOT_DIR/work/iso"
OUT_DIR="$ROOT_DIR/out"
KERNEL_IMG="$OUT_DIR/kernel/bzImage"
INITRAMFS_IMG="$OUT_DIR/initramfs.cpio.zst"
ROOTFS_SQUASHFS="$OUT_DIR/rootfs.squashfs"
ISO_NAME="scar-os-amd64.iso"
ISO_PATH="$OUT_DIR/$ISO_NAME"
LIVE_LABEL="SCAR_LIVE"

# Phase 4 budget: Chromium + dev toolchain + Mesa/Vulkan + firmware + Wayland < 1.2 GB
MAX_ISO_BYTES=$((1250 * 1024 * 1024))

for req in grub-mkrescue xorriso mformat; do
  if ! command -v "$req" >/dev/null 2>&1; then
    echo "ERROR: Missing required ISO tool: $req" >&2
    exit 1
  fi
done

for artifact in "$KERNEL_IMG" "$INITRAMFS_IMG" "$ROOTFS_SQUASHFS"; do
  if [ ! -f "$artifact" ]; then
    echo "ERROR: Required build artifact missing: $artifact" >&2
    exit 1
  fi
done

for grub_mod_dir in /usr/lib/grub/i386-pc /usr/lib/grub/x86_64-efi; do
  if [ ! -d "$grub_mod_dir" ]; then
    echo "ERROR: Missing GRUB platform directory: $grub_mod_dir" >&2
    exit 1
  fi
done

rm -rf "$WORK_ISO"
mkdir -p "$WORK_ISO/boot/grub" "$WORK_ISO/live"

cp "$KERNEL_IMG" "$WORK_ISO/boot/bzImage"
cp "$INITRAMFS_IMG" "$WORK_ISO/boot/initramfs.cpio.zst"
cp "$ROOTFS_SQUASHFS" "$WORK_ISO/live/rootfs.squashfs"

KREL="$(cat "$OUT_DIR/kernel/kernel.release" 2>/dev/null || echo '6.12.122-gintama')"

cat > "$WORK_ISO/boot/grub/grub.cfg" <<EOF
set default=0
set timeout=3

set menu_color_normal=light-gray/black
set menu_color_highlight=white/blue
set color_normal=light-gray/black
set color_highlight=light-cyan/black

serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial

menuentry "S.C.A.A.R. OS (Linux ${KREL} - Wayland Desktop)" {
    linux /boot/bzImage console=tty0 console=ttyS0,115200 loglevel=6
    initrd /boot/initramfs.cpio.zst
}

menuentry "S.C.A.A.R. OS (Safe Graphics - Nomodeset)" {
    linux /boot/bzImage console=tty0 console=ttyS0,115200 loglevel=6 nomodeset
    initrd /boot/initramfs.cpio.zst
}

menuentry "S.C.A.A.R. OS (Verbose Debug Serial)" {
    linux /boot/bzImage console=tty0 console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 ignore_loglevel
    initrd /boot/initramfs.cpio.zst
}
EOF

echo "[scar-iso] Building hybrid BIOS+UEFI ISO (volid=${LIVE_LABEL}): $ISO_PATH"
rm -f "$ISO_PATH"
grub-mkrescue -o "$ISO_PATH" "$WORK_ISO" -- -volid "$LIVE_LABEL"

ISO_BYTES="$(stat -c '%s' "$ISO_PATH")"
ISO_MB="$(( (ISO_BYTES + 1024 * 1024 - 1) / (1024 * 1024) ))"
echo "[scar-iso] ISO size: ${ISO_BYTES} bytes (~${ISO_MB} MiB)"

if [ "$ISO_BYTES" -le 0 ] || [ "$ISO_BYTES" -ge "$MAX_ISO_BYTES" ]; then
  echo "ERROR: Phase 5 ISO size gate failed (${ISO_BYTES} bytes >= ${MAX_ISO_BYTES} bytes)" >&2
  exit 1
fi

(
  cd "$OUT_DIR"
  sha256sum "$ISO_NAME" > SHA256SUMS
)
cat "$OUT_DIR/SHA256SUMS"
echo "[scar-iso] Done."
