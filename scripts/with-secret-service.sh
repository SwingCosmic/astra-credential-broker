#!/usr/bin/env bash
# Runs a command inside a private D-Bus session bus with a throwaway, unlocked
# gnome-keyring Secret Service. Intended for CI and local integration tests only:
# it never touches the caller's real session bus or login keyring.
#
#   scripts/with-secret-service.sh dotnet test -c Release
#
# Requires: dbus-run-session (dbus-daemon or dbus-broker) and gnome-keyring.
set -euo pipefail
if [[ -z "${ASTRA_SECRET_SERVICE_SESSION:-}" ]]; then
  command -v dbus-run-session >/dev/null || { echo "dbus-run-session not found (install dbus)" >&2; exit 2; }
  command -v gnome-keyring-daemon >/dev/null || { echo "gnome-keyring-daemon not found (install gnome-keyring)" >&2; exit 2; }
  exec env ASTRA_SECRET_SERVICE_SESSION=1 dbus-run-session -- "$0" "$@"
fi
keyring_home="$(mktemp -d)"
trap 'rm -rf "$keyring_home"' EXIT
chmod 700 "$keyring_home"
# A fixed throwaway password creates and unlocks a fresh "login" keyring under the temporary
# directory; gnome-keyring makes it the default collection.
printf 'astra-ci-only' | XDG_DATA_HOME="$keyring_home" gnome-keyring-daemon --unlock --components=secrets >/dev/null
"$@"
