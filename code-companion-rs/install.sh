#!/bin/sh
set -eu

# Standalone HTTPS installer for prebuilt code-companion release binaries.
# Usage:
#   CODE_COMPANION_REPO=owner/repo ./install.sh [VERSION]
#   CODE_COMPANION_REPO=owner/repo curl -fsSL https://... | sh
# Environment variables:
#   CODE_COMPANION_REPO     Required GitHub owner/repo hosting release archives and SHA256SUMS.txt.
#   CODE_COMPANION_VERSION  Optional version/tag (e.g. v0.1.0 or 0.1.0); defaults to latest release.
#   CODE_COMPANION_INSTALL_DIR  Optional install directory (defaults to "$HOME/.local/bin").

die() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command '$1' not found"
}

REPO="${CODE_COMPANION_REPO:-}"
VERSION="${1:-${CODE_COMPANION_VERSION:-}}"
INSTALL_DIR="${CODE_COMPANION_INSTALL_DIR:-${HOME}/.local/bin}"

if [ -z "$REPO" ]; then
  die "set CODE_COMPANION_REPO=owner/repo to specify the GitHub repository hosting releases"
fi

case "$REPO" in
  */*)
    if ! printf '%s\n' "$REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'; then
      die "invalid CODE_COMPANION_REPO format '$REPO': expected owner/repo"
    fi
    ;;
  *)
    die "invalid CODE_COMPANION_REPO format '$REPO': expected owner/repo"
    ;;
esac

need_cmd curl
need_cmd tar
need_cmd uname
need_cmd mktemp
need_cmd awk
need_cmd chmod

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64|amd64)
    ARCH_TRIPLE="x86_64"
    ;;
  aarch64|arm64)
    ARCH_TRIPLE="aarch64"
    ;;
  *)
    die "unsupported CPU architecture: $ARCH"
    ;;
esac

case "$OS" in
  Linux)
    TARGET="${ARCH_TRIPLE}-unknown-linux-musl"
    ;;
  Darwin)
    TARGET="${ARCH_TRIPLE}-apple-darwin"
    ;;
  *)
    die "unsupported OS '$OS'; on Windows use install.ps1"
    ;;
esac

if [ -z "$VERSION" ]; then
  API_URL="https://api.github.com/repos/${REPO}/releases/latest"
  LATEST_JSON="$(curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --retry-delay 2 \
    -H 'Accept: application/vnd.github+json' "$API_URL")" || die "failed to query latest release from ${API_URL}"
  VERSION="$(printf '%s' "$LATEST_JSON" | tr ',' '\n' | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "$VERSION" ]; then
    die "could not determine latest release tag_name from ${API_URL}"
  fi
fi

case "$VERSION" in
  v*)
    TAG="$VERSION"
    VER="${VERSION#v}"
    ;;
  *)
    TAG="v${VERSION}"
    VER="$VERSION"
    ;;
esac

case "$VER" in
  ""|*..*)
    die "invalid version '${VERSION}'"
    ;;
esac
if ! printf '%s\n' "$VER" | grep -Eq '^[A-Za-z0-9._+-]+$'; then
  die "invalid version '${VERSION}'"
fi

ARCHIVE="code-companion-${VER}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/code-companion-install.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM
EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"

printf 'Downloading %s and SHA256SUMS.txt from %s@%s...\n' "$ARCHIVE" "$REPO" "$TAG"
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --retry-delay 2 \
  -o "${TMP_DIR}/SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt"
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --retry-delay 2 \
  -o "${TMP_DIR}/${ARCHIVE}" "${BASE_URL}/${ARCHIVE}"

EXPECTED_COUNT="$(awk -v f="$ARCHIVE" '{ sub(/\r$/, "", $2); if ($2 == f || $2 == "*" f) c++ } END { print c + 0 }' "${TMP_DIR}/SHA256SUMS.txt")"
if [ "$EXPECTED_COUNT" -ne 1 ]; then
  die "expected exactly 1 checksum entry for ${ARCHIVE} in SHA256SUMS.txt (found ${EXPECTED_COUNT})"
fi
EXPECTED_SHA="$(awk -v f="$ARCHIVE" '{ sub(/\r$/, "", $2); if ($2 == f || $2 == "*" f) print tolower($1) }' "${TMP_DIR}/SHA256SUMS.txt")"
if ! printf '%s\n' "$EXPECTED_SHA" | grep -Eq '^[0-9a-f]{64}$'; then
  die "invalid SHA-256 hash format for ${ARCHIVE} in SHA256SUMS.txt"
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{ print tolower($1) }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{ print tolower($1) }')"
else
  die "neither sha256sum nor shasum is available to verify ${ARCHIVE}"
fi

if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  die "SHA-256 verification failed for ${ARCHIVE}: expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}"
fi
printf 'Verified SHA-256: %s\n' "$ACTUAL_SHA"

if ! tar -tzf "${TMP_DIR}/${ARCHIVE}" | awk '/^\// || /\\/ || /(^|\/)\.\.(\/|$)/ { bad=1 } END { exit bad ? 1 : 0 }'; then
  die "refusing to extract ${ARCHIVE}: archive contains unsafe path entries"
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$EXTRACT_DIR"

BIN_SRC="${EXTRACT_DIR}/code-companion"
if [ ! -f "$BIN_SRC" ] || [ -L "$BIN_SRC" ]; then
  die "expected regular file 'code-companion' not found in ${ARCHIVE}"
fi

mkdir -p "$INSTALL_DIR"
DEST="${INSTALL_DIR}/code-companion"
STAGE_DEST="${INSTALL_DIR}/.code-companion.install.$$"
cp "$BIN_SRC" "$STAGE_DEST"
chmod 0755 "$STAGE_DEST"
mv -f "$STAGE_DEST" "$DEST"

printf 'Installed code-companion %s to %s\n' "$TAG" "$DEST"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf 'Note: %s is not in your PATH. Add it with:\n' "$INSTALL_DIR"
    printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
    ;;
esac
printf 'Run `code-companion doctor` to verify toolchain and sandbox availability.\n'
