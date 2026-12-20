#!/usr/bin/env bash
# Installs bridge-mail-mcp and connects it to Claude Desktop. Safe to run again to update.
set -euo pipefail
cd "$(dirname "$0")"

BIN_DIR="$HOME/.local/bin"
BIN="$BIN_DIR/bridge-mail-mcp"
CONFIG="$HOME/.config/bridge-mail-mcp/config.toml"
BRIDGE_APP="/Applications/Proton Mail Bridge.app"

step() { printf '\n\033[1m%s\033[0m\n' "$1"; }
fail() { printf 'Error: %s\n' "$1" >&2; exit 1; }
ask() {
  local reply
  read -r -p "$1 [y/N] " reply
  [[ "$reply" =~ ^[Yy] ]]
}

[[ "$(uname)" == "Darwin" ]] || fail "this only works on macOS."
command -v brew >/dev/null || fail "Homebrew is needed. Install it from https://brew.sh, then run this again."
BREW="$(brew --prefix)"

step "1/6 Rust"
if ! cargo --version >/dev/null 2>&1; then
  if command -v rustup >/dev/null; then
    ask "Rust has no default version set. Set it to stable?" || fail "Rust is needed to build."
    rustup default stable
  else
    ask "Rust isn't installed. Install it with Homebrew?" || fail "Rust is needed to build."
    brew install rust
  fi
fi
echo "OK"

step "2/6 Proton Mail Bridge"
if [[ ! -d "$BRIDGE_APP" ]]; then
  ask "Proton Mail Bridge isn't installed. Install it with Homebrew?" || fail "Bridge is needed."
  brew install --cask protonmail-bridge
fi
if ! pgrep -qf "Proton Mail Bridge|bridge-gui|proton-bridge"; then
  open "$BRIDGE_APP" || true
  echo "Bridge is opening. Sign in to your Proton account in it (a paid plan is needed)."
  read -r -p "Press Enter once you're signed in. "
fi
echo "OK"

step "3/6 ClamAV (virus scanning for attachments)"
if ! command -v clamscan >/dev/null && [[ ! -x "$BREW/bin/clamscan" ]]; then
  if ask "ClamAV isn't installed. Install it with Homebrew?"; then
    brew install clamav
  else
    echo "Skipped. Attachments can't be saved until ClamAV is installed."
  fi
fi
FRESHCLAM_CONF="$BREW/etc/clamav/freshclam.conf"
if [[ -x "$BREW/bin/freshclam" ]]; then
  if [[ ! -f "$FRESHCLAM_CONF" ]]; then
    sed 's/^Example/#Example/' "$FRESHCLAM_CONF.sample" > "$FRESHCLAM_CONF"
  fi
  echo "Updating virus definitions..."
  "$BREW/bin/freshclam" --quiet || echo "Couldn't update virus definitions. Try running freshclam later."
fi
echo "OK"

step "4/6 Building"
cargo build --release --quiet
mkdir -p "$BIN_DIR"
cp target/release/bridge-mail-mcp "$BIN"
echo "Installed to $BIN"

step "5/6 Connecting to Bridge"
if [[ -f "$CONFIG" ]] && ! ask "Already set up. Set up again (e.g. new password or account)?"; then
  echo "Keeping the existing setup."
else
  echo "In Bridge, click your account, then \"Configure email client\" (or \"Mailbox details\")"
  echo "to see the IMAP username, password and port. The password is Bridge's, not your Proton one."
  "$BIN" setup
fi

step "6/6 Adding to Claude Desktop"
"$BIN" connect-claude

step "Checking everything"
"$BIN" check || true

cat <<EOF

Done. Restart Claude Desktop, then ask it something like "summarise my unread Proton Mail".
If macOS asks whether bridge-mail-mcp may use the Keychain, choose "Always Allow".
EOF
