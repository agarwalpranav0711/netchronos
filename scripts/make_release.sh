#!/usr/bin/env bash
# Builds the embedded-UI NetChronos Linux x86_64 release tarball + SHA256SUMS.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="${1:-v0.1.0-rc1}"
TARGET_BASE="${CARGO_TARGET_DIR:-$ROOT/target}"
STAGE_DIR="$TARGET_BASE/dist/netchronos-${VERSION}-x86_64-linux"
TAR_PATH="$TARGET_BASE/dist/netchronos-${VERSION}-x86_64-linux.tar.gz"

echo "==> 1. Building Canvas2D web bundle"
(cd web && npm ci && npm run typecheck && npm test && npm run build)

echo "==> 2. Building netchronos (--release)"
cargo build --release -p nc-app --bin netchronos

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"
cp "$TARGET_BASE/release/netchronos" "$STAGE_DIR/netchronos"
if command -v strip >/dev/null 2>&1; then
  strip "$STAGE_DIR/netchronos"
fi
cp "$ROOT/LICENSE-MIT" "$ROOT/LICENSE-APACHE" "$ROOT/README.md" "$ROOT/CHANGELOG.md" "$STAGE_DIR/"

(cd "$STAGE_DIR" && sha256sum netchronos LICENSE-MIT LICENSE-APACHE README.md CHANGELOG.md > SHA256SUMS)
tar -C "$TARGET_BASE/dist" -czf "$TAR_PATH" "netchronos-${VERSION}-x86_64-linux"
(cd "$TARGET_BASE/dist" && sha256sum "$(basename "$TAR_PATH")" > SHA256SUMS)

echo "==> Built: $TAR_PATH"
ls -lh "$STAGE_DIR/netchronos" "$TAR_PATH"
"$STAGE_DIR/netchronos" --version

