#!/bin/sh
set -eu

# Official tacive installer (macOS & Linux).
# Usage:
#   curl -fsSL https://tacive.com/install.sh | sh
#   curl -fsSL https://tacive.com/install | sh
#   curl -fsSL https://tacive.com/install.sh | sh -s -- --version v0.2.0 --no-modify-path

TACIVE_REPO="${TACIVE_REPO:-tacive/tacive}"
INSTALL_DIR="${TACIVE_INSTALL_DIR:-${HOME}/.tacive/bin}"
VERSION="${TACIVE_VERSION:-}"
NO_MODIFY_PATH=0

usage() {
  cat <<'EOF'
Install the tacive CLI binary from GitHub Releases.

Usage:
  install.sh [OPTIONS]

Options:
  --version <TAG>     Install a specific release tag (e.g. v0.1.0)
  --dir <DIR>         Target directory (default: $HOME/.tacive/bin)
  --no-modify-path    Do not update shell startup files to add PATH
  -h, --help          Show this help message

Environment variables:
  TACIVE_VERSION      Same as --version
  TACIVE_INSTALL_DIR  Same as --dir
  TACIVE_REPO         Override GitHub repo (default: tacive/tacive)
EOF
}

log() {
  printf '%s\n' "$*"
}

err() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    err "required command '$1' was not found on PATH"
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || err "--version requires an argument"
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      shift
      ;;
    --dir)
      [ "$#" -ge 2 ] || err "--dir requires an argument"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --dir=*)
      INSTALL_DIR="${1#*=}"
      shift
      ;;
    --no-modify-path)
      NO_MODIFY_PATH=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      err "unknown option: $1 (run with --help for usage)"
      ;;
  esac
done

case "$TACIVE_REPO" in
  */*)
    ;;
  *)
    err "invalid TACIVE_REPO '$TACIVE_REPO' (expected owner/repo)"
    ;;
esac

if ! printf '%s' "$TACIVE_REPO" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
  err "invalid TACIVE_REPO '$TACIVE_REPO'"
fi

need_cmd curl
need_cmd tar
need_cmd uname
need_cmd mktemp

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"

  case "$os" in
    Darwin)
      if [ "$arch" = "x86_64" ] && command -v sysctl >/dev/null 2>&1; then
        if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || printf '0')" = "1" ]; then
          arch="arm64"
        fi
      fi
      case "$arch" in
        arm64|aarch64) printf 'aarch64-apple-darwin' ;;
        x86_64) printf 'x86_64-apple-darwin' ;;
        *) err "unsupported macOS architecture '$arch' — install via: cargo install tacive" ;;
      esac
      ;;
    Linux)
      case "$arch" in
        x86_64|amd64) printf 'x86_64-unknown-linux-musl' ;;
        aarch64|arm64) printf 'aarch64-unknown-linux-musl' ;;
        *) err "unsupported Linux architecture '$arch' — install via: cargo install tacive" ;;
      esac
      ;;
    *)
      err "unsupported OS '$os' — install via: cargo install tacive"
      ;;
  esac
}

resolve_latest_tag() {
  latest_url="https://github.com/${TACIVE_REPO}/releases/latest"
  effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
    --proto '=https' --tlsv1.2 \
    "$latest_url" 2>/dev/null || true)"

  case "$effective_url" in
    *"/releases/tag/"*)
      tag="${effective_url##*/releases/tag/}"
      tag="${tag%%\?*}"
      tag="${tag%%#*}"
      tag="${tag%/}"
      if [ -n "$tag" ]; then
        printf '%s' "$tag"
        return 0
      fi
      ;;
  esac

  api_url="https://api.github.com/repos/${TACIVE_REPO}/releases/latest"
  response="$(curl -fsSL \
    --proto '=https' --tlsv1.2 \
    -H "Accept: application/vnd.github+json" \
    -H "User-Agent: tacive-installer" \
    "$api_url")" || err "failed to query latest release from $api_url"

  tag="$(printf '%s' "$response" \
    | tr -d '\r\n' \
    | awk '{
        if (match($0, /"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
          s = substr($0, RSTART, RLENGTH)
          sub(/^"tag_name"[[:space:]]*:[[:space:]]*"/, "", s)
          sub(/"$/, "", s)
          print s
          exit
        }
      }')"
  [ -n "$tag" ] || err "could not parse tag_name from GitHub Releases response"
  printf '%s' "$tag"
}

compute_sha256() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    err "neither 'sha256sum' nor 'shasum' is available to verify download integrity"
  fi
}

TARGET="$(detect_target)"

if [ -z "$VERSION" ]; then
  TAG="$(resolve_latest_tag)"
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *) TAG="v${VERSION}" ;;
  esac
fi

if ! printf '%s' "$TAG" | grep -Eq '^v[0-9A-Za-z._-]+$'; then
  err "invalid release tag '$TAG'"
fi

ARCHIVE="tacive-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${TACIVE_REPO}/releases/download/${TAG}"
ARCHIVE_URL="${BASE_URL}/${ARCHIVE}"
SUMS_URL="${BASE_URL}/SHA256SUMS.txt"

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t tacive-install)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

log "Installing tacive ${TAG} (${TARGET})..."

curl -fsSL --proto '=https' --tlsv1.2 -o "${TMP_DIR}/${ARCHIVE}" "$ARCHIVE_URL" \
  || err "failed to download ${ARCHIVE_URL}"
curl -fsSL --proto '=https' --tlsv1.2 -o "${TMP_DIR}/SHA256SUMS.txt" "$SUMS_URL" \
  || err "failed to download ${SUMS_URL}"

EXPECTED_SHA="$(awk -v file="$ARCHIVE" '
  {
    name = $2
    sub(/^\*/, "", name)
    sub(/^\.\//, "", name)
    if (name == file) {
      print tolower($1)
      exit
    }
  }
' "${TMP_DIR}/SHA256SUMS.txt")"

[ -n "$EXPECTED_SHA" ] || err "checksum for ${ARCHIVE} not found in SHA256SUMS.txt"
printf '%s' "$EXPECTED_SHA" | grep -Eq '^[0-9a-f]{64}$' \
  || err "malformed SHA-256 checksum for ${ARCHIVE}"

ACTUAL_SHA="$(compute_sha256 "${TMP_DIR}/${ARCHIVE}" | tr '[:upper:]' '[:lower:]')"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  err "SHA-256 mismatch for ${ARCHIVE} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})"
fi

mkdir -p "${TMP_DIR}/extract"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}/extract" tacive \
  || err "failed to extract tacive binary from ${ARCHIVE}"

[ -f "${TMP_DIR}/extract/tacive" ] || err "extracted archive did not contain 'tacive'"
[ ! -L "${TMP_DIR}/extract/tacive" ] || err "refusing symlinked 'tacive' entry from archive"

mkdir -p "$INSTALL_DIR"
STAGED="${INSTALL_DIR}/.tacive.install.$$"
cp "${TMP_DIR}/extract/tacive" "$STAGED"
chmod 0755 "$STAGED"
mv -f "$STAGED" "${INSTALL_DIR}/tacive"

INSTALLED_VER="$("${INSTALL_DIR}/tacive" --version 2>/dev/null || printf 'tacive %s' "$TAG")"
log "Installed ${INSTALLED_VER} to ${INSTALL_DIR}/tacive"

path_contains_dir() {
  case ":${PATH:-}:" in
    *":${1}:"*) return 0 ;;
    *) return 1 ;;
  esac
}

append_line_if_missing() {
  rc_file="$1"
  line="$2"
  rc_dir="$(dirname "$rc_file")"
  mkdir -p "$rc_dir"
  if [ -f "$rc_file" ] && grep -Fq "$line" "$rc_file" 2>/dev/null; then
    return 0
  fi
  printf '\n# tacive\n%s\n' "$line" >> "$rc_file"
  log "Updated PATH in ${rc_file}"
}

if ! path_contains_dir "$INSTALL_DIR"; then
  if [ "$NO_MODIFY_PATH" -eq 0 ]; then
    shell_name="$(basename "${SHELL:-sh}")"
    case "$INSTALL_DIR" in
      "${HOME}"/*)
        pretty_dir="\$HOME/${INSTALL_DIR#"${HOME}/"}"
        ;;
      *)
        pretty_dir="$INSTALL_DIR"
        ;;
    esac

    case "$shell_name" in
      zsh)
        append_line_if_missing "${HOME}/.zshrc" "export PATH=\"${pretty_dir}:\$PATH\""
        ;;
      bash)
        if [ -f "${HOME}/.bashrc" ] || [ ! -f "${HOME}/.bash_profile" ]; then
          append_line_if_missing "${HOME}/.bashrc" "export PATH=\"${pretty_dir}:\$PATH\""
        else
          append_line_if_missing "${HOME}/.bash_profile" "export PATH=\"${pretty_dir}:\$PATH\""
        fi
        ;;
      fish)
        append_line_if_missing "${HOME}/.config/fish/config.fish" "fish_add_path \"${INSTALL_DIR}\""
        ;;
      *)
        append_line_if_missing "${HOME}/.profile" "export PATH=\"${pretty_dir}:\$PATH\""
        ;;
    esac
    log "Restart your shell or run: export PATH=\"${INSTALL_DIR}:\$PATH\""
  else
    log "Add tacive to your PATH: export PATH=\"${INSTALL_DIR}:\$PATH\""
  fi
fi

log "Run 'tacive init' (self-hosted) or 'tacive cloud login' (tacive Cloud) to get started."
