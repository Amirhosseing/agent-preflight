#!/usr/bin/env sh
# Install Agent Preflight from GitHub release assets.
set -eu

REPO="Amirhosseing/agent-preflight"
BIN="agent-preflight"
VERSION="${AGENT_PREFLIGHT_VERSION:-latest}"
INSTALL_DIR="${AGENT_PREFLIGHT_INSTALL_DIR:-$HOME/.local/bin}"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$os" in
  linux|darwin) ;;
  *) echo "unsupported OS: $os" >&2; exit 1 ;;
esac

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac

resolve_latest_version() {
  # Follow the releases/latest redirect first; this avoids unauthenticated
  # GitHub API rate limits on shared CI and NAT addresses.
  resolved="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" 2>/dev/null || true)"
  case "$resolved" in
    */releases/tag/*) printf '%s\n' "${resolved##*/}"; return 0 ;;
  esac
  token="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
  if [ -n "$token" ]; then
    curl -fsSL -H "Authorization: Bearer $token" "https://api.github.com/repos/$REPO/releases/latest"
  else
    curl -fsSL "https://api.github.com/repos/$REPO/releases/latest"
  fi | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1
}

if [ "$VERSION" = "latest" ]; then
  VERSION="$(resolve_latest_version)"
fi
if [ -z "$VERSION" ]; then echo "could not determine latest version" >&2; exit 1; fi
ver="${VERSION#v}"
asset="${BIN}_${ver}_${os}_${arch}"
base="https://github.com/$REPO/releases/download/${VERSION}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Downloading $asset ($VERSION)..."
curl -fsSL "$base/$asset" -o "$tmp/$asset"
curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
if ! grep -Eq '^[0-9a-f]{64}[[:space:]]{2}' "$tmp/SHA256SUMS"; then
  echo "downloaded SHA256SUMS is not a checksum file; the release asset may still be uploading" >&2
  exit 1
fi
expected="$(awk -v f="$asset" '$2 == f {print $1}' "$tmp/SHA256SUMS")"
if [ -z "$expected" ]; then echo "checksum entry not found for $asset" >&2; exit 1; fi
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$tmp/$asset" | awk '{print $1}')"
else
  actual="$(shasum -a 256 "$tmp/$asset" | awk '{print $1}')"
fi
if [ "$expected" != "$actual" ]; then
  echo "checksum verification failed for $asset" >&2
  exit 1
fi
mkdir -p "$INSTALL_DIR"
install -m 0755 "$tmp/$asset" "$INSTALL_DIR/$BIN"
echo "Installed $BIN $VERSION to $INSTALL_DIR/$BIN"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "Add $INSTALL_DIR to PATH to run $BIN from any shell." ;;
esac
