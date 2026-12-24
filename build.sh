#!/usr/bin/env bash
# ==============================================================================
# AgentOmniGuard release build script (Linux / macOS / Git Bash)
# Usage:
#   ./build.sh                     -> builds v1.0.0 (runs tests + all 4 archives)
#   ./build.sh 1.2.3               -> builds v1.2.3
#   ./build.sh 1.2.3 --skip-tests
#   VERSION=1.2.3 ./build.sh --skip-tests
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-1.0.0}"
SKIP_TESTS=0

for arg in "$@"; do
  case "$arg" in
    --skip-tests)
      SKIP_TESTS=1
      ;;
    -h|--help)
      echo "Usage: ./build.sh [version] [--skip-tests]"
      echo "  Example: ./build.sh 1.0.0"
      exit 0
      ;;
    *)
      VERSION="$arg"
      ;;
  esac
done

export CGO_ENABLED=0
AOG_BUILD_TAGS="grammar_subset,grammar_subset_java,grammar_subset_c_sharp,grammar_subset_python,grammar_subset_rust,grammar_subset_typescript,grammar_subset_tsx,grammar_subset_javascript,grammar_subset_angular,grammar_subset_html,grammar_subset_sql"
LDFLAGS="-s -w -X github.com/dev-codeforge-labs/agentomniguard/internal/cli.Version=${VERSION}"
DIST_DIR="${ROOT_DIR}/dist"
STAGE_DIR="${DIST_DIR}/stage"

echo "[AgentOmniGuard] Building release deliverables v${VERSION} (CGO_ENABLED=0)..."

if [[ "$SKIP_TESTS" -eq 0 ]]; then
  echo "[1/3] Running test suite..."
  go test -count=1 -tags "$AOG_BUILD_TAGS" ./...
else
  echo "[1/3] Skipping tests (--skip-tests)."
fi

echo "[2/3] Cross-compiling and packaging 4 targets..."
rm -rf "$DIST_DIR"
mkdir -p "$STAGE_DIR"

build_target() {
  local goos="$1"
  local goarch="$2"
  local ext="$3"
  local archive_ext="$4"
  local pkg_name="agentomniguard-${VERSION}-${goos}-${goarch}"
  local pkg_dir="${STAGE_DIR}/${pkg_name}"

  echo "  -> ${goos}/${goarch} (${pkg_name}.${archive_ext})"
  mkdir -p "${pkg_dir}/docs"

  GOOS="$goos" GOARCH="$goarch" go build \
    -tags "$AOG_BUILD_TAGS" \
    -ldflags "$LDFLAGS" \
    -o "${pkg_dir}/agentomniguard${ext}" \
    ./cmd/agentomniguard

  if [[ -z "$ext" ]]; then
    chmod 0755 "${pkg_dir}/agentomniguard"
  fi

  cp "${ROOT_DIR}/README.md" "${pkg_dir}/"
  cp "${ROOT_DIR}/LICENSE" "${pkg_dir}/"
  cp "${ROOT_DIR}/NOTICE" "${pkg_dir}/"
  cp "${ROOT_DIR}/docs/USAGE.md" "${pkg_dir}/docs/"
  cp "${ROOT_DIR}/docs/RULES.md" "${pkg_dir}/docs/"

  if [[ "$archive_ext" == "zip" ]]; then
    if command -v zip >/dev/null 2>&1; then
      (cd "$STAGE_DIR" && zip -qr "${DIST_DIR}/${pkg_name}.zip" "$pkg_name")
    elif command -v python3 >/dev/null 2>&1; then
      python3 -c "import shutil; shutil.make_archive('${DIST_DIR}/${pkg_name}', 'zip', '${STAGE_DIR}', '${pkg_name}')"
    else
      tar -a -cf "${DIST_DIR}/${pkg_name}.zip" -C "$STAGE_DIR" "$pkg_name"
    fi
  else
    tar -czf "${DIST_DIR}/${pkg_name}.tar.gz" -C "$STAGE_DIR" "$pkg_name"
  fi
}

build_target windows amd64 ".exe" zip
build_target linux   amd64 ""     tar.gz
build_target linux   arm64 ""     tar.gz
build_target darwin  arm64 ""     tar.gz

rm -rf "$STAGE_DIR"

echo "[3/3] Generating SHA256SUMS.txt..."
(
  cd "$DIST_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum agentomniguard-* > SHA256SUMS.txt
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 agentomniguard-* > SHA256SUMS.txt
  else
    echo "WARNING: neither sha256sum nor shasum found; skipping SHA256SUMS.txt" >&2
  fi
)

echo ""
echo "Release deliverables ready in ${DIST_DIR}:"
ls -lh "$DIST_DIR"
if [[ -f "${DIST_DIR}/SHA256SUMS.txt" ]]; then
  echo ""
  cat "${DIST_DIR}/SHA256SUMS.txt"
fi
