#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_ISO="$ROOT_DIR/work/iso"
OUT_DIR="$ROOT_DIR/out"
KERNEL_IMG="$OUT_DIR/kernel/bzImage"
INITRAMFS_IMG="$OUT_DIR/initramfs.cpio.zst"
ISO_NAME="scar-os-amd64.iso"
ISO_PATH="$OUT_DIR/$ISO_NAME"

# Phase 0 exit gate: < 150 MB
MAX_ISO_BYTES=$((150 * 1024 * 1024))

for req in grub-mkrescue xorriso mformat; do
  if ! command -v "$req" >/dev/null 2>&1; then
    echo "ERROR: Missing required ISO tool: $req" >&2
    exit 1
  fi
done

if [ ! -f "$KERNEL_IMG" ]; then
  echo "ERROR: Kernel image not found at $KERNEL_IMG" >&2
  exit 1
fi
if [ ! -f "$INITRAMFS_IMG" ]; then
  echo "ERROR: Initramfs not found at $INITRAMFS_IMG" >&2
  exit 1
fi

for grub_mod_dir in /usr/lib/grub/i386-pc /usr/lib/grub/x86_64-efi; do
  if [ ! -d "$grub_mod_dir" ]; then
    echo "ERROR: Missing GRUB platform directory: $grub_mod_dir" >&2
    exit 1
  fi
done

rm -rf "$WORK_ISO"
mkdir -p "$WORK_ISO/boot/grub"

cp "$KERNEL_IMG" "$WORK_ISO/boot/bzImage"
cp "$INITRAMFS_IMG" "$WORK_ISO/boot/initramfs.cpio.zst"

KREL="$(cat "$OUT_DIR/kernel/kernel.release" 2>/dev/null || echo '6.12-gintama')"

cat > "$WORK_ISO/boot/grub/grub.cfg" <<EOF
set default=0
set timeout=1

serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial

menuentry "S.C.A.R. OS (Phase 0 - Linux ${KREL})" {
    linux /boot/bzImage console=tty0 console=ttyS0,115200 loglevel=6
    initrd /boot/initramfs.cpio.zst
}

menuentry "S.C.A.R. OS (Verbose Debug Serial)" {
    linux /boot/bzImage console=tty0 console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 ignore_loglevel
    initrd /boot/initramfs.cpio.zst
}
EOF

echo "[scar-iso] Building hybrid BIOS+UEFI ISO: $ISO_PATH"
rm -f "$ISO_PATH"
grub-mkrescue -o "$ISO_PATH" "$WORK_ISO" -- -volid "SCAR_OS_AMD64"

ISO_BYTES="$(stat -c '%s' "$ISO_PATH")"
ISO_MB="$(( (ISO_BYTES + 1024 * 1024 - 1) / (1024 * 1024) ))"
echo "[scar-iso] ISO size: ${ISO_BYTES} bytes (~${ISO_MB} MiB)"

if [ "$ISO_BYTES" -le 0 ] || [ "$ISO_BYTES" -ge "$MAX_ISO_BYTES" ]; then
  echo "ERROR: Phase 0 ISO size gate failed (${ISO_BYTES} bytes >= ${MAX_ISO_BYTES} bytes)" >&2
  exit 1
fi

(
  cd "$OUT_DIR"
  sha256sum "$ISO_NAME" > SHA256SUMS
)
cat "$OUT_DIR/SHA256SUMS"
echo "[scar-iso] Done."
