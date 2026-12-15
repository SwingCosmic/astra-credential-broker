#!/usr/bin/env bash
# Linux counterpart of verify-local.ps1: runs the published offline smoke tool against a
# published component. Needs a Secret Service (desktop session, or wrap the command in
# scripts/with-secret-service.sh for an isolated throwaway keyring).
#   scripts/verify-local.sh [publish-dir] [smoke-tools-dir] [root]
set -euo pipefail
[[ "$(uname -s)" == Linux ]] || { echo "unsupported-platform: Linux validation requires a Linux host" >&2; exit 2; }
repo="$(cd "$(dirname "$0")/.." && pwd)"
case "$(uname -m)" in x86_64) rid=linux-x64 ;; aarch64|arm64) rid=linux-arm64 ;; *) echo "unsupported-architecture" >&2; exit 2 ;; esac
publish="$(realpath "${1:-$repo/artifacts/publish/$rid}")"
tools="$(realpath "${2:-$repo/artifacts/smoke-tools/$rid}")"
root="${3:-${XDG_STATE_HOME:-$HOME/.local/state}/AstraBrokerValidation/$(cat /proc/sys/kernel/random/uuid | tr -d -)}"
# Uses published executables directly. Neither dotnet, node, pnpm nor network access is needed.
if ! "$tools/broker-smoke" --publish "$publish" --root "$(realpath -m "$root")"; then
  echo "Validation failed; retained diagnostics in $root" >&2; exit 1
fi
