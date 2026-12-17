#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/kernel/version.env"

SRC_DIR="$ROOT_DIR/build/src/linux-${KERNEL_VERSION}"
VMLINUX="$ROOT_DIR/build/kernel-obj/vmlinux"
BPFTOOL_DIR="$ROOT_DIR/build/bpftool"
BPFTOOL_BIN="$BPFTOOL_DIR/bpftool"
SCHED_BUILD="$ROOT_DIR/build/scheduler"
OUT_SCHED="$ROOT_DIR/out/scheduler"

for req in clang pkg-config gcc readelf cargo; do
  if ! command -v "$req" >/dev/null 2>&1; then
    echo "ERROR: Required build tool not found: $req" >&2
    exit 1
  fi
done

if [ ! -f "$VMLINUX" ]; then
  echo "ERROR: Missing kernel ELF at $VMLINUX (run scripts/build-kernel.sh first)" >&2
  exit 1
fi
if [ ! -d "$SRC_DIR/tools/sched_ext/include" ]; then
  echo "ERROR: Missing Linux sched_ext headers at $SRC_DIR/tools/sched_ext/include" >&2
  exit 1
fi

mkdir -p "$BPFTOOL_DIR" "$SCHED_BUILD" "$OUT_SCHED"

# Build kernel-matched bpftool directly from our extracted Linux 6.12 tree
if [ ! -x "$BPFTOOL_BIN" ]; then
  echo "[scar-sched] Building bpftool from Linux ${KERNEL_VERSION} source tree..."
  make -C "$SRC_DIR/tools/bpf/bpftool" OUTPUT="$BPFTOOL_DIR/" -j"$(nproc)"
fi

if [ ! -x "$BPFTOOL_BIN" ]; then
  echo "ERROR: Failed to build bpftool at $BPFTOOL_BIN" >&2
  exit 1
fi
"$BPFTOOL_BIN" --version

echo "[scar-sched] Generating vmlinux.h directly from $VMLINUX..."
"$BPFTOOL_BIN" btf dump file "$VMLINUX" format c > "$SCHED_BUILD/vmlinux.h"
test -s "$SCHED_BUILD/vmlinux.h"

echo "[scar-sched] Compiling scx_scar.bpf.c for target=bpf..."
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -mcpu=v3 \
  -Wall -Werror -Wno-unused-parameter -Wno-unused-value -Wno-pointer-sign -Wno-compare-distinct-pointer-types \
  -I"$SCHED_BUILD" \
  -I"$ROOT_DIR/scheduler/bpf" \
  -I"$SRC_DIR/tools/sched_ext/include" \
  -c "$ROOT_DIR/scheduler/bpf/scx_scar.bpf.c" \
  -o "$SCHED_BUILD/scx_scar.bpf.o"

echo "[scar-sched] Generating BPF skeleton scx_scar.skel.h..."
"$BPFTOOL_BIN" gen skeleton "$SCHED_BUILD/scx_scar.bpf.o" > "$SCHED_BUILD/scx_scar.skel.h"

LIBBPF_INC="$BPFTOOL_DIR/libbpf/include"
LIBBPF_A="$BPFTOOL_DIR/libbpf/libbpf.a"
if [ ! -d "$LIBBPF_INC" ] || [ ! -f "$LIBBPF_A" ]; then
  echo "ERROR: Expected libbpf v1.5 headers/archive in $BPFTOOL_DIR/libbpf" >&2
  exit 1
fi

echo "[scar-sched] Building static userspace loader scx_scar (against libbpf v1.5)..."
gcc -O2 -Wall -Werror -Wno-unused-parameter -static \
  -I"$LIBBPF_INC" \
  -I"$SCHED_BUILD" \
  -I"$ROOT_DIR/scheduler/bpf" \
  -I"$SRC_DIR/tools/sched_ext/include" \
  "$ROOT_DIR/scheduler/src/scx_scar.c" \
  -o "$OUT_SCHED/scx_scar" \
  -Wl,--start-group "$LIBBPF_A" -lelf -lz -lzstd -Wl,--end-group -pthread
strip "$OUT_SCHED/scx_scar"

echo "[scar-sched] Running scar-ctl unit tests & building static musl CLI..."
(
  cd "$ROOT_DIR/scheduler"
  cargo test --locked
  cargo build --locked --release --target x86_64-unknown-linux-musl
)
SCAR_CTL_BIN="$ROOT_DIR/target/x86_64-unknown-linux-musl/release/scar-ctl"
if [ ! -f "$SCAR_CTL_BIN" ]; then
  SCAR_CTL_BIN="$ROOT_DIR/scheduler/target/x86_64-unknown-linux-musl/release/scar-ctl"
fi
cp -f "$SCAR_CTL_BIN" "$OUT_SCHED/scar-ctl"
chmod 0755 "$OUT_SCHED/scx_scar" "$OUT_SCHED/scar-ctl"

for bin in "$OUT_SCHED/scx_scar" "$OUT_SCHED/scar-ctl"; do
  if readelf -lW "$bin" | grep -qE '^[[:space:]]*INTERP[[:space:]]' || \
     readelf -dW "$bin" | grep -q '(NEEDED)'; then
    echo "ERROR: $bin is not statically linked!" >&2
    readelf -lW "$bin" >&2 || true
    exit 1
  fi
  file "$bin"
done

echo "[scar-sched] Done. Outputs in $OUT_SCHED"
