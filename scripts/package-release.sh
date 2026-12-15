#!/usr/bin/env bash
# Linux counterpart of package-release.ps1. Produces
#   astra-credential-broker-<version>-<rid>.tar.gz  (files at the archive root, modes kept)
#   release.json                                     (same schema as the Windows job)
#   scripts/package-release.sh <publish-dir> [output-dir] [tag]
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
publish="$(realpath "${1:?publish directory required}")"
output="$(realpath -m "${2:-$repo/artifacts/release}")"
tag="${3:-}"
manifest="$publish/component.json"
component="$(jq -er .component "$manifest")"
version="$(jq -er .version "$manifest")"
rid="$(jq -er .rid "$manifest")"
project_version="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$repo/Directory.Build.props")"
if [[ "$component" != astra-credential-broker || "$version" != "$project_version" ]] || [[ "$rid" != linux-x64 && "$rid" != linux-arm64 ]]; then
  echo "The published component does not match the release project." >&2; exit 1
fi
if [[ -n "$tag" && "$tag" != "v$version" ]]; then echo "Expected tag v$version, got $tag." >&2; exit 1; fi
[[ -x "$publish/brokerctl" ]] || { echo "brokerctl is not executable" >&2; exit 1; }
mkdir -p "$output"
if [[ -n "$(ls -A "$output")" ]]; then echo "Release output must be empty: $output" >&2; exit 1; fi
name="$component-$version-$rid.tar.gz"
archive="$output/$name"
# Regular files at the archive root (no ./ prefix), numeric root ownership, permissions kept.
(cd "$publish" && find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort | \
  tar --create --gzip --file "$archive" --owner=0 --group=0 --numeric-owner --no-recursion --verbatim-files-from --files-from -)
jq -n --arg component "$component" --arg version "$version" --arg rid "$rid" --arg name "$name" \
  --argjson size "$(stat -c %s "$archive")" --arg sha256 "$(sha256sum "$archive" | cut -d' ' -f1)" --slurpfile m "$manifest" \
  '{schemaVersion: 1, component: $component, version: $version, apiRevision: $m[0].apiRevision,
    protocolMin: $m[0].protocolMin, protocolMax: $m[0].protocolMax, storageMin: $m[0].storageMin, storageMax: $m[0].storageMax,
    assets: [{rid: $rid, name: $name, size: $size, sha256: $sha256}]}' > "$output/release.json"
echo "Packaged $archive"
