#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/kernel/version.env"

DL_DIR="$ROOT_DIR/build/downloads"
SRC_PARENT="$ROOT_DIR/build/src"
SRC_DIR="$SRC_PARENT/linux-${KERNEL_VERSION}"
OBJ_DIR="$ROOT_DIR/build/kernel-obj"
OUT_KERNEL_DIR="$ROOT_DIR/out/kernel"
OUT_MOD_DIR="$ROOT_DIR/out/modules"
PATCH_DIR="$ROOT_DIR/kernel/patches"

mkdir -p "$DL_DIR" "$SRC_PARENT" "$OBJ_DIR" "$OUT_KERNEL_DIR" "$OUT_MOD_DIR"

TARBALL_PATH="$DL_DIR/$KERNEL_TARBALL"

echo "[scar-kernel] Checking Linux ${KERNEL_VERSION} tarball..."
if [ ! -f "$TARBALL_PATH" ]; then
  echo "[scar-kernel] Downloading $KERNEL_URL"
  curl -fL --retry 3 --retry-delay 5 -o "$TARBALL_PATH" "$KERNEL_URL"
fi

echo "[scar-kernel] Verifying SHA-256 checksum..."
ACTUAL_SHA256="$(sha256sum "$TARBALL_PATH" | awk '{print $1}')"
if [ "$ACTUAL_SHA256" != "$KERNEL_SHA256" ]; then
  echo "ERROR: Checksum mismatch for $TARBALL_PATH" >&2
  echo "  Expected: $KERNEL_SHA256" >&2
  echo "  Actual:   $ACTUAL_SHA256" >&2
  rm -f "$TARBALL_PATH"
  exit 1
fi

if [ ! -f "$SRC_DIR/Makefile" ]; then
  echo "[scar-kernel] Extracting $KERNEL_TARBALL..."
  tar -xf "$TARBALL_PATH" -C "$SRC_PARENT"
fi

# Apply optional custom patches once using a stamp file
PATCH_STAMP="$SRC_DIR/.scar_patches_applied"
if [ -d "$PATCH_DIR" ] && [ ! -f "$PATCH_STAMP" ]; then
  shopt -s nullglob
  PATCHES=("$PATCH_DIR"/*.patch)
  shopt -u nullglob
  if [ "${#PATCHES[@]}" -gt 0 ]; then
    echo "[scar-kernel] Applying ${#PATCHES[@]} patch(es)..."
    for p in "${PATCHES[@]}"; do
      echo "  -> $(basename "$p")"
      patch -d "$SRC_DIR" -p1 < "$p"
    done
  fi
  touch "$PATCH_STAMP"
fi

# Verify pahole exists for BTF split support
if ! command -v pahole >/dev/null 2>&1; then
  echo "ERROR: 'pahole' (dwarves) not found; required for CONFIG_DEBUG_INFO_BTF=y" >&2
  exit 1
fi
echo "[scar-kernel] Using pahole: $(pahole --version)"

CC_BIN="gcc"
HOSTCC_BIN="gcc"
if command -v ccache >/dev/null 2>&1; then
  CC_BIN="ccache gcc"
  HOSTCC_BIN="ccache gcc"
  echo "[scar-kernel] ccache enabled"
fi

echo "[scar-kernel] Generating x86_64_defconfig + merging kernel/scar.config..."
make -C "$SRC_DIR" O="$OBJ_DIR" ARCH=x86_64 CC="$CC_BIN" HOSTCC="$HOSTCC_BIN" x86_64_defconfig
"$SRC_DIR/scripts/kconfig/merge_config.sh" -m -O "$OBJ_DIR" "$OBJ_DIR/.config" "$ROOT_DIR/kernel/scar.config"
make -C "$SRC_DIR" O="$OBJ_DIR" ARCH=x86_64 CC="$CC_BIN" HOSTCC="$HOSTCC_BIN" olddefconfig

# Strictly verify mandatory Kconfig options survived olddefconfig
REQUIRED_CONFIGS=(
  'CONFIG_LOCALVERSION="-gintama"'
  'CONFIG_SCHED_CLASS_EXT=y'
  'CONFIG_BPF_SYSCALL=y'
  'CONFIG_BPF_JIT_ALWAYS_ON=y'
  'CONFIG_DEBUG_INFO_BTF=y'
  'CONFIG_PREEMPT=y'
  'CONFIG_HZ_1000=y'
  'CONFIG_ZRAM=y'
  'CONFIG_ZRAM_BACKEND_ZSTD=y'
  'CONFIG_ZRAM_DEF_COMP_ZSTD=y'
  'CONFIG_OVERLAY_FS=y'
  'CONFIG_SQUASHFS=y'
  'CONFIG_SQUASHFS_ZSTD=y'
  'CONFIG_CGROUPS=y'
  'CONFIG_MEMCG=y'
  'CONFIG_CGROUP_SCHED=y'
  'CONFIG_BLK_CGROUP=y'
  'CONFIG_USER_NS=y'
  'CONFIG_SECCOMP_FILTER=y'
  'CONFIG_NF_TABLES=y'
  'CONFIG_DRM_VIRTIO_GPU=y'
  'CONFIG_SERIAL_8250_CONSOLE=y'
  'CONFIG_DEVTMPFS_MOUNT=y'
  'CONFIG_EFI_STUB=y'
)

echo "[scar-kernel] Auditing merged .config..."
for cfg in "${REQUIRED_CONFIGS[@]}"; do
  if ! grep -Fxq "$cfg" "$OBJ_DIR/.config"; then
    echo "ERROR: Mandatory Kconfig symbol missing or altered after olddefconfig: $cfg" >&2
    grep -E "^#? ?${cfg%%=*}" "$OBJ_DIR/.config" || true
    exit 1
  fi
done

echo "[scar-kernel] Compiling bzImage and modules with $(nproc) cores..."
make -C "$SRC_DIR" O="$OBJ_DIR" ARCH=x86_64 \
  CC="$CC_BIN" HOSTCC="$HOSTCC_BIN" \
  -j"$(nproc)" bzImage modules

KREL="$(make -C "$SRC_DIR" O="$OBJ_DIR" -s kernelrelease)"
echo "[scar-kernel] Built kernelrelease: $KREL"
if [[ "$KREL" != *"$KERNEL_LOCALVERSION" ]]; then
  echo "ERROR: Expected kernelrelease ending with '$KERNEL_LOCALVERSION', got '$KREL'" >&2
  exit 1
fi

cp -v "$OBJ_DIR/arch/x86/boot/bzImage" "$OUT_KERNEL_DIR/bzImage"
cp -v "$OBJ_DIR/.config" "$OUT_KERNEL_DIR/config"
cp -v "$OBJ_DIR/System.map" "$OUT_KERNEL_DIR/System.map"
printf '%s\n' "$KREL" > "$OUT_KERNEL_DIR/kernel.release"

rm -rf "$OUT_MOD_DIR"
mkdir -p "$OUT_MOD_DIR"
make -C "$SRC_DIR" O="$OBJ_DIR" ARCH=x86_64 \
  INSTALL_MOD_PATH="$OUT_MOD_DIR" INSTALL_MOD_STRIP=1 \
  modules_install

echo "[scar-kernel] Done. Kernel image at $OUT_KERNEL_DIR/bzImage"
