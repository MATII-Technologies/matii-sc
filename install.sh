#!/bin/sh
# Installs the adera CLI on macOS and Linux: a single binary, no Go or other runtime needed.
#
#   curl -fsSL https://github.com/MATII-Technologies/matii-sc/releases/latest/download/install.sh | sh
#   curl -fsSL https://secrets.example.com/cli/install.sh | sh     # from your console (uses its mirror, if any)
#
# Windows: use install.ps1 (irm .../install.ps1 | iex).
#
# Environment:
#   ADERA_CLI_DOWNLOAD_URL  https mirror holding adera_<os>_<arch> and SHA256SUMS (default: GitHub releases)
#   ADERA_VERSION           release to install, e.g. v1.0.1 (default: latest; ignored with a mirror)
#   ADERA_INSTALL_DIR       target folder (default /usr/local/bin if writable, else ~/.local/bin)
#   ADERA_RELEASES_URL      releases root laid out like GitHub's (latest/download/…, download/<tag>/…);
#                           a console sets it to its own /cli/releases so downloads come from the console
#   ADERA_CONSOLE_HOST      console address shown in the sign-in hint (set by a console)
set -eu

releases="${ADERA_RELEASES_URL:-https://github.com/MATII-Technologies/matii-sc/releases}"
releases="${releases%/}"
console="${ADERA_CONSOLE_HOST:-}"
base="${ADERA_CLI_DOWNLOAD_URL:-}"
if [ -z "$base" ]; then
  if [ -n "${ADERA_VERSION:-}" ]; then
    case "$ADERA_VERSION" in v*) tag="$ADERA_VERSION" ;; *) tag="v$ADERA_VERSION" ;; esac
    base="$releases/download/$tag"
  else
    base="$releases/latest/download"
  fi
fi
case "$base" in https://*) ;; *) echo "adera install: the download address must be https" >&2; exit 1 ;; esac
base="${base%/}"

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  MINGW* | MSYS* | CYGWIN*)
    echo "adera install: on Windows run: powershell -c \"irm ${console:-$base}${console:+/cli}/install.ps1 | iex\"" >&2
    exit 1 ;;
  *) echo "adera install: unsupported OS $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "adera install: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --proto '=https' --tlsv1.2 -o "$1" "$2"; }
elif command -v wget >/dev/null 2>&1; then
  # GNU wget refuses a redirect to plain http with --https-only; BusyBox wget lacks the option.
  if wget --help 2>&1 | grep -q -- --https-only; then wopt="--https-only"; else wopt=""; fi
  fetch() { wget -q $wopt -O "$1" "$2"; }
else
  echo "adera install: need curl or wget" >&2; exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then sha="sha256sum"
elif command -v shasum >/dev/null 2>&1; then sha="shasum -a 256"
else echo "adera install: need sha256sum or shasum to verify the download" >&2; exit 1; fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
name="adera_${os}_${arch}"
echo "Downloading adera for $os/$arch"
fetch "$tmp/$name" "$base/$name" || { echo "adera install: download failed ($name)" >&2; exit 1; }
fetch "$tmp/SHA256SUMS" "$base/SHA256SUMS" || { echo "adera install: download failed (SHA256SUMS)" >&2; exit 1; }
expected="$(grep " $name\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)"
actual="$(cd "$tmp" && $sha "$name" | cut -d' ' -f1)"
[ -n "$expected" ] && [ "$expected" = "$actual" ] || { echo "adera install: checksum mismatch for $name" >&2; exit 1; }

dir="${ADERA_INSTALL_DIR:-}"
if [ -z "$dir" ]; then
  if [ -w /usr/local/bin ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
fi
mkdir -p "$dir"
# Write next to the target and rename, so a running adera (adera update) is replaced atomically.
cp "$tmp/$name" "$dir/.adera.new"
chmod 0755 "$dir/.adera.new"
mv -f "$dir/.adera.new" "$dir/adera"
echo "Installed $("$dir/adera" version) to $dir/adera"
case ":$PATH:" in
  *":$dir:"*) echo "Next: adera auth login --host ${console:-https://<your console>}" ;;
  *)
    case "${SHELL:-}" in
      */zsh) rc="$HOME/.zshrc" ;;
      */bash) rc="$HOME/.bashrc" ;;
      *) rc="your shell profile" ;;
    esac
    echo "$dir is not on your PATH. Add it, e.g.:"
    echo "  echo 'export PATH=\"$dir:\$PATH\"' >> $rc && export PATH=\"$dir:\$PATH\""
    ;;
esac
