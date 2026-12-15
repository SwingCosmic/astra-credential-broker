#!/usr/bin/env bash
# Linux counterpart of publish.ps1: self-contained component + offline smoke tool.
#   scripts/publish.sh [linux-x64|linux-arm64] [output]
# make-manifest runs the published brokerctl, so the RID must match the build host
# (CI uses native x64 and arm64 runners).
set -euo pipefail
rid="${1:-}"
if [[ -z "$rid" ]]; then
  case "$(uname -m)" in x86_64) rid=linux-x64 ;; aarch64|arm64) rid=linux-arm64 ;; *) echo "unsupported-architecture: $(uname -m)" >&2; exit 2 ;; esac
fi
case "$rid" in linux-x64|linux-arm64) ;; *) echo "unsupported-rid: $rid (expected linux-x64 or linux-arm64)" >&2; exit 2 ;; esac
[[ "$(uname -s)" == Linux ]] || { echo "unsupported-platform: Linux publishing requires a Linux host" >&2; exit 2; }
repo="$(cd "$(dirname "$0")/.." && pwd)"
output="$(realpath -m "${2:-$repo/artifacts/publish/$rid}")"
tools="$repo/artifacts/smoke-tools/$rid"
cd "$repo"
dotnet restore --locked-mode
dotnet publish src/Brokerctl/Brokerctl.csproj -c Release --no-restore -r "$rid" -o "$output"
"$output/brokerctl" make-manifest --source "$output" >/dev/null
[[ "$(jq -r .rid "$output/component.json")" == "$rid" ]] || { echo "manifest-rid-mismatch: build on a $rid host" >&2; exit 1; }
dotnet publish test/Broker.Smoke/Broker.Smoke.csproj -c Release --no-restore -r "$rid" -o "$tools"
echo "Self-contained component: $output"
echo "Offline validation tool: $tools/broker-smoke"
