#!/usr/bin/env bash
# Print the exact inputs to build.rs and the matching Linux build metadata.
# Recompute from a fixed list even on cache hits. Never read paths from a cache.
set -euo pipefail
cd "$1"
inputs=(
  board-el2.dtb board-kvm-v2.dtb board-kvm-v3.dtb board.dtb format guest-init
  kakuji-display kernel.release kernel.rs linux.bin linux.config observation.rs operands.bin sites.bin
)
for file in "${inputs[@]}"; do
  [[ -f "$file" && ! -L "$file" && -s "$file" ]] || { echo "Invalid guest file $file" >&2; exit 1; }
done
if command -v sha256sum >/dev/null; then
  sha256sum "${inputs[@]}"
else
  shasum -a 256 "${inputs[@]}"
fi
