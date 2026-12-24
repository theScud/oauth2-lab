#!/usr/bin/env bash
# Bootstrap the OAuth Lab on a fresh (or existing) macOS/Linux machine.
#
#   ./scripts/bootstrap.sh
#
# What it does:
#   1. Installs mise if it is missing (via the official installer).
#   2. Installs the pinned tools from mise.toml (Node 22, Temurin 17, Tuist, Postgres 18).
#   3. Checks the platform-specific tools that mise cannot install
#      (Xcode for iOS, Android SDK for Android) and tells you what is missing.
#   4. Starts the local Postgres and runs `npm test` to confirm the lab works.
#
# Safe to re-run: every step is idempotent.

set -euo pipefail

cd "$(dirname "$0")/.."

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# 1. mise ---------------------------------------------------------------------
if ! command -v mise >/dev/null 2>&1; then
  if [ -x "$HOME/.local/bin/mise" ]; then
    export PATH="$HOME/.local/bin:$PATH"
  else
    info "Installing mise"
    command -v curl >/dev/null 2>&1 || die "curl is required to install mise"
    curl -fsSL https://mise.run | sh
    export PATH="$HOME/.local/bin:$PATH"
  fi
fi
command -v mise >/dev/null 2>&1 || die "mise installed but not on PATH; add ~/.local/bin to PATH and re-run"
info "mise $(mise --version)"

# Trust this repo's mise.toml so mise will read it without prompting.
mise trust --yes mise.toml >/dev/null 2>&1 || mise trust mise.toml >/dev/null 2>&1 || true

# 2. Pinned tools -------------------------------------------------------------
info "Installing tools from mise.toml"
mise install

# 3. Platform checks (not installable by mise) --------------------------------
case "$(uname -s)" in
  Darwin)
    if xcode-select -p >/dev/null 2>&1 && [ -d "/Applications/Xcode.app" ]; then
      info "Xcode found"
    else
      warn "Xcode is missing. Needed for the iOS apps (ios/, auth-sample/ios/). Install it from the App Store, then run: sudo xcodebuild -runFirstLaunch"
    fi
    ;;
esac

# Gradle finds the SDK through local.properties (git-ignored, per machine).
ANDROID_SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
for candidate in "$ANDROID_SDK_DIR" "$HOME/Library/Android/sdk" "$HOME/Android/Sdk"; do
  if [ -n "$candidate" ] && [ -d "$candidate/platforms" ]; then
    ANDROID_SDK_DIR="$candidate"
    break
  fi
  ANDROID_SDK_DIR=""
done

if [ -n "$ANDROID_SDK_DIR" ]; then
  info "Android SDK found at $ANDROID_SDK_DIR"
  for project in android auth-sample/android; do
    if [ ! -f "$project/local.properties" ]; then
      printf 'sdk.dir=%s\n' "$ANDROID_SDK_DIR" > "$project/local.properties"
      info "Wrote $project/local.properties"
    fi
  done
else
  warn "Android SDK not found. Needed only for android/ and auth-sample/android/. Install Android Studio, or skip Android if you only want the web lab."
fi

# 4. Smoke test ----------------------------------------------------------------
info "Starting the local Postgres (data in .data/pg)"
mise run db-start

info "Running npm test"
mise exec -- npm test

info "Bootstrap complete. Next steps:"
cat <<'EOF'
  mise run start      # start the auth server, resource server and demo client
  mise run ios        # generate the iOS workspace (needs Xcode)
  mise run android    # build the Android app (needs Android SDK)
EOF
