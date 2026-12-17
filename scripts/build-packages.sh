#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_SCHED="$ROOT_DIR/out/scheduler"
PKG_DIR="$ROOT_DIR/out/packages"

RAW_VERSION="${SCAR_PKG_VERSION:-0.6.0}"
export SCAR_PKG_VERSION="${RAW_VERSION#v}"
export ROOT_DIR

SCX_SCAR_BIN="$OUT_SCHED/scx_scar"
if [ -x "$ROOT_DIR/target/x86_64-unknown-linux-musl/release/scar-ctl" ]; then
  SCAR_CTL_BIN="$ROOT_DIR/target/x86_64-unknown-linux-musl/release/scar-ctl"
elif [ -x "$OUT_SCHED/scar-ctl" ]; then
  SCAR_CTL_BIN="$OUT_SCHED/scar-ctl"
else
  SCAR_CTL_BIN="$ROOT_DIR/target/release/scar-ctl"
fi
SCAR_BUILD_BIN="$ROOT_DIR/rootfs-overlay/usr/local/bin/scar-build"
SCAR_RUN_BIN="$ROOT_DIR/packaging/bin/scar-run"

for bin in "$SCX_SCAR_BIN" "$SCAR_CTL_BIN" "$SCAR_BUILD_BIN" "$SCAR_RUN_BIN"; do
  if [ ! -x "$bin" ]; then
    echo "ERROR: Missing required executable at $bin (run scripts/build-scheduler.sh first)" >&2
    exit 1
  fi
done
"$SCAR_RUN_BIN" --help >/dev/null

rm -rf "$PKG_DIR"
mkdir -p "$PKG_DIR"

TAR_NAME="scx-scar-${SCAR_PKG_VERSION}-linux-x86_64"
STAGE_DIR="$ROOT_DIR/work/pkg-tar/${TAR_NAME}"
rm -rf "$ROOT_DIR/work/pkg-tar"
mkdir -p "$STAGE_DIR/bin" "$STAGE_DIR/systemd/user" "$STAGE_DIR/licenses"

install -m 0755 "$SCX_SCAR_BIN" "$STAGE_DIR/bin/scx_scar"
install -m 0755 "$SCAR_CTL_BIN" "$STAGE_DIR/bin/scar-ctl"
install -m 0755 "$SCAR_BUILD_BIN" "$STAGE_DIR/bin/scar-build"
install -m 0755 "$SCAR_RUN_BIN" "$STAGE_DIR/bin/scar-run"
install -m 0644 "$ROOT_DIR/packaging/systemd/scx_scar.service" "$STAGE_DIR/systemd/scx_scar.service"
install -m 0644 "$ROOT_DIR/packaging/systemd/scx_scar.default" "$STAGE_DIR/systemd/scx_scar.default"
install -m 0644 "$ROOT_DIR/packaging/systemd/scar-bgbrowser.slice" "$STAGE_DIR/systemd/user/scar-bgbrowser.slice"
install -m 0644 "$ROOT_DIR/packaging/systemd/scar-devbuild.slice" "$STAGE_DIR/systemd/user/scar-devbuild.slice"
install -m 0644 "$ROOT_DIR/packaging/systemd/scar-interactive.slice" "$STAGE_DIR/systemd/user/scar-interactive.slice"
install -m 0644 "$ROOT_DIR/packaging/systemd/scx_loader.toml.example" "$STAGE_DIR/systemd/scx_loader.toml.example"
install -m 0644 "$ROOT_DIR/README.md" "$STAGE_DIR/README.md"
install -m 0644 "$ROOT_DIR/LICENSE" "$STAGE_DIR/licenses/LICENSE"
install -m 0644 "$ROOT_DIR/LICENSE-GPL-2.0" "$STAGE_DIR/licenses/LICENSE-GPL-2.0"
install -m 0644 "$ROOT_DIR/LICENSE-MIT" "$STAGE_DIR/licenses/LICENSE-MIT"

cat > "$STAGE_DIR/install.sh" <<'EOF'
#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo ./install.sh" >&2
  exit 1
fi

DIR="$(cd "$(dirname "$0")" && pwd)"
install -Dm755 "$DIR/bin/scx_scar" /usr/bin/scx_scar
install -Dm755 "$DIR/bin/scar-ctl" /usr/bin/scar-ctl
install -Dm755 "$DIR/bin/scar-build" /usr/bin/scar-build
install -Dm755 "$DIR/bin/scar-run" /usr/bin/scar-run
install -Dm644 "$DIR/systemd/user/scar-bgbrowser.slice" /usr/lib/systemd/user/scar-bgbrowser.slice
install -Dm644 "$DIR/systemd/user/scar-devbuild.slice" /usr/lib/systemd/user/scar-devbuild.slice
install -Dm644 "$DIR/systemd/user/scar-interactive.slice" /usr/lib/systemd/user/scar-interactive.slice
install -Dm644 "$DIR/systemd/scx_loader.toml.example" /usr/share/doc/scx-scar/scx_loader.toml.example
install -Dm644 "$DIR/licenses/LICENSE" /usr/share/licenses/scx-scar/LICENSE
install -Dm644 "$DIR/licenses/LICENSE-GPL-2.0" /usr/share/licenses/scx-scar/LICENSE-GPL-2.0
install -Dm644 "$DIR/licenses/LICENSE-MIT" /usr/share/licenses/scx-scar/LICENSE-MIT

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  install -Dm644 "$DIR/systemd/scx_scar.service" /usr/lib/systemd/system/scx_scar.service
  if [ ! -e /etc/default/scx_scar ]; then
    install -Dm644 "$DIR/systemd/scx_scar.default" /etc/default/scx_scar
  fi
  systemctl daemon-reload >/dev/null 2>&1 || true
fi

echo "[scx-scar] Installed /usr/bin/{scx_scar,scar-ctl,scar-build,scar-run} and user slices."
echo "[scx-scar] Start with systemd: sudo systemctl enable --now scx_scar"
echo "[scx-scar] Isolate apps    : scar-run browser <app> | scar-run build <cmd>"
echo "[scx-scar] Or run directly : sudo scx_scar --mode auto"
EOF
chmod 0755 "$STAGE_DIR/install.sh"

TAR_PATH="$PKG_DIR/${TAR_NAME}.tar.gz"
tar -C "$ROOT_DIR/work/pkg-tar" -czf "$TAR_PATH" "$TAR_NAME"
echo "[scar-pkg] Built tarball: $TAR_PATH"
tar -tzf "$TAR_PATH" >/dev/null

if command -v nfpm >/dev/null 2>&1; then
  echo "[scar-pkg] Building .deb and .rpm (version=${SCAR_PKG_VERSION})..."
  NFPM_CFG="$ROOT_DIR/work/nfpm.rendered.yaml"
  mkdir -p "$ROOT_DIR/work"
  sed "s/^version: .*/version: \"${SCAR_PKG_VERSION}\"/" \
    "$ROOT_DIR/packaging/nfpm/nfpm.yaml" > "$NFPM_CFG"

  (
    cd "$ROOT_DIR"
    nfpm package -f "$NFPM_CFG" -p deb --target "$PKG_DIR/"
    nfpm package -f "$NFPM_CFG" -p rpm --target "$PKG_DIR/"
  )
  rm -f "$NFPM_CFG"

  DEB_FILE="$(find "$PKG_DIR" -maxdepth 1 -name '*.deb' | head -n1)"
  RPM_FILE="$(find "$PKG_DIR" -maxdepth 1 -name '*.rpm' | head -n1)"
  if [ -z "$DEB_FILE" ] || [ -z "$RPM_FILE" ]; then
    echo "ERROR: nFPM did not produce both .deb and .rpm packages in $PKG_DIR" >&2
    exit 1
  fi
  if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb -I "$DEB_FILE"
    DEB_CONTENTS="$(dpkg-deb -c "$DEB_FILE")"
    printf '%s\n' "$DEB_CONTENTS"
    for expected in \
      usr/bin/scx_scar \
      usr/bin/scar-ctl \
      usr/bin/scar-run \
      usr/lib/systemd/user/scar-bgbrowser.slice \
      usr/share/doc/scx-scar/scx_loader.toml.example; do
      if ! printf '%s\n' "$DEB_CONTENTS" | grep -q "$expected"; then
        echo "ERROR: Missing expected path '$expected' inside $DEB_FILE" >&2
        exit 1
      fi
    done
  fi
else
  echo "ERROR: nfpm is required to build standalone .deb and .rpm packages." >&2
  exit 1
fi

(
  cd "$PKG_DIR"
  sha256sum ./* > SHA256SUMS.packages
)
ls -lh "$PKG_DIR"
cat "$PKG_DIR/SHA256SUMS.packages"
echo "[scar-pkg] Done."
