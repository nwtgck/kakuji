#!/usr/bin/env bash
# Record the raw upload and the executable actually extracted by the build job.
set -euo pipefail
hash() {
  if command -v sha256sum >/dev/null; then sha256sum < "$1"; else shasum -a 256 < "$1"; fi | cut -d' ' -f1
}
upload=$1
revisions=$2
sha=$(hash "$upload")
[[ "$sha" == "${UPLOAD_DIGEST#sha256:}" ]] || { echo "Upload digest mismatch for $upload" >&2; exit 1; }
[[ "$UPLOAD_ID" =~ ^[1-9][0-9]*$ ]]
target=null
executable=null
if [[ $# == 3 ]]; then
  binary=$3
  binary_sha=$(hash "$binary")
  target=$(jq -n --arg target "$TARGET" '$target')
  executable=$(jq -n --arg path "$ASSET/$EXECUTABLE" --arg sha256 "$binary_sha" \
    --argjson size "$(wc -c < "$binary")" '{path: $path, size: $size, sha256: $sha256}')
fi
revisions_sha=$(hash "$revisions")
jq -n --arg repository "$GITHUB_REPOSITORY" --arg git_ref "$GITHUB_REF" --arg commit "$GITHUB_SHA" \
  --arg run_id "$GITHUB_RUN_ID" --argjson attempt "$GITHUB_RUN_ATTEMPT" \
  --arg inventory "$GUEST_SHA256" --arg revisions "$revisions_sha" \
  --argjson artifact_id "$UPLOAD_ID" --arg name "$(basename "$upload")" \
  --argjson size "$(wc -c < "$upload")" --arg sha256 "$sha" \
  --argjson target "$target" --argjson executable "$executable" '$ARGS.named'
