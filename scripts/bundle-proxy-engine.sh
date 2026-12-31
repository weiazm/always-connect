#!/bin/bash
# Builds and bundles the pinned, minimal managed proxy engine (based on
# SagerNet/sing-box v1.14.10, GPL-3.0-or-later) for AlwaysConnect
# (spec/sing-box-proxy.md §6).
#
#   scripts/bundle-proxy-engine.sh <out-dir> [sign-identity]
#
# Modes / env vars:
#   PROXY_ENGINE_ARCH         target arch (arm64|x86_64|amd64; default: host uname -m)
#   PROXY_ENGINE_OS           target OS (darwin|linux; default: host uname -s lower)
#   PROXY_ENGINE_CACHE_DIR    cache dir for verified upstream tarball & compiled binary
#   PROXY_ENGINE_RUN_TESTS=1  run Go unit tests for the compatibility patches
#   PROXY_ENGINE_BUILD_TEST_SERVER=<path>  also build a test-only full sing-box binary
#                             at <path> (never bundled into the App) for loopback interop tests
#   PROXY_ENGINE_EXPORT_MODCACHE=<tar.gz>  create a reproducible offline Go module
#                             proxy cache tarball (only modules actually compiled by
#                             ./cmd/alwaysconnect-proxy) for GPL-3.0 corresponding source delivery
#
# Outputs under <out-dir>:
#   bin/alwaysconnect-proxy
#   VERSIONS
#   SOURCES                   (consumed by fetch-third-party-sources.sh / package-sources.sh)
#   licenses/sing-box/LICENSE
#   licenses/GPL-3.0.txt
#   patches/*.patch
#   README-GPL.txt
set -euo pipefail

OUT=${1:?out dir}
IDENTITY=${2:--}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=../third_party/sing-box/VERSION
. "$ROOT/third_party/sing-box/VERSION"

HOST_OS=$(uname -s | tr '[:upper:]' '[:lower:]')
TARGET_OS=${PROXY_ENGINE_OS:-$HOST_OS}
RAW_ARCH=${PROXY_ENGINE_ARCH:-$(uname -m)}
case "$RAW_ARCH" in
    arm64|aarch64) GOARCH=arm64; MAC_ARCH=arm64 ;;
    x86_64|amd64)  GOARCH=amd64; MAC_ARCH=x86_64 ;;
    *) echo "unsupported architecture for proxy engine: $RAW_ARCH" >&2; exit 2 ;;
esac

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print tolower($1)}'
    else
        shasum -a 256 "$1" | awk '{print tolower($1)}'
    fi
}

command -v go >/dev/null 2>&1 || { echo "go toolchain is required to build the proxy engine" >&2; exit 1; }
GO_ACTUAL=$(go version | awk '{print $3}' | sed 's/^go//')
if [ "${PROXY_ENGINE_STRICT_GO:-0}" = "1" ] && [ "$GO_ACTUAL" != "$GO_VERSION" ]; then
    echo "error: pinned Go version is $GO_VERSION (third_party/sing-box/VERSION), found go$GO_ACTUAL" >&2
    exit 1
fi

CACHE_DIR=${PROXY_ENGINE_CACHE_DIR:-"$ROOT/.local-build/sing-box-cache"}
mkdir -p "$CACHE_DIR"
TARBALL="$CACHE_DIR/sing-box-${UPSTREAM_VERSION}.tar.gz"
TMP_DL=""
WORK=""
DONE=0
cleanup_bundle() {
    local rc=$?
    set +e
    [ -n "$TMP_DL" ] && rm -f "$TMP_DL" 2>/dev/null || true
    [ -n "$WORK" ] && rm -rf "$WORK" 2>/dev/null || true
    [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1
    exit "$rc"
}
trap cleanup_bundle EXIT

if [ ! -f "$TARBALL" ] || [ "$(sha256_of "$TARBALL")" != "$UPSTREAM_SHA256" ]; then
    TMP_DL=$(mktemp "$CACHE_DIR/.download.XXXXXX")
    echo "downloading sing-box ${UPSTREAM_TAG} source..."
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 20 -o "$TMP_DL" "$UPSTREAM_URL"
    GOT=$(sha256_of "$TMP_DL")
    if [ "$GOT" != "$UPSTREAM_SHA256" ]; then
        echo "SHA-256 mismatch for sing-box ${UPSTREAM_TAG}: got $GOT, expected $UPSTREAM_SHA256" >&2
        exit 1
    fi
    mv -f "$TMP_DL" "$TARBALL"
    TMP_DL=""
fi

PATCH_HASH=$(
    {
        cat "$ROOT/third_party/sing-box/VERSION"
        for p in "$ROOT/third_party/sing-box/patches/"*.patch; do
            cat "$p"
        done
    } | { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi; } | awk '{print substr($1, 1, 16)}'
)

CACHED_BIN="$CACHE_DIR/alwaysconnect-proxy-${UPSTREAM_VERSION}-${TARGET_OS}-${GOARCH}-go${GO_ACTUAL}-${PATCH_HASH}"
NEED_BUILD=1
if [ -x "$CACHED_BIN" ] && [ "${PROXY_ENGINE_RUN_TESTS:-0}" != "1" ] && \
   [ -z "${PROXY_ENGINE_BUILD_TEST_SERVER:-}" ] && [ -z "${PROXY_ENGINE_EXPORT_MODCACHE:-}" ]; then
    NEED_BUILD=0
fi

if [ "$NEED_BUILD" = 1 ]; then
    WORK=$(mktemp -d)
    tar -xzf "$TARBALL" -C "$WORK"
    SRCDIR="$WORK/sing-box-${UPSTREAM_VERSION}"
    for p in "$ROOT/third_party/sing-box/patches/"*.patch; do
        patch -d "$SRCDIR" -p1 -s < "$p"
    done
    if [ "${PROXY_ENGINE_RUN_TESTS:-0}" = "1" ]; then
        echo "running proxy-engine compatibility patch tests..."
        (cd "$SRCDIR" && CGO_ENABLED=0 go test -tags "$GO_BUILD_TAGS" \
            ./common/tls -run TestCertificateSHA256Pinning)
        (cd "$SRCDIR" && CGO_ENABLED=0 go test -tags "$GO_BUILD_TAGS" \
            ./protocol/trojan -run TestTrojanSparePoolReuseAndExpiry)
        (cd "$SRCDIR" && CGO_ENABLED=0 go test -tags "$GO_BUILD_TAGS" \
            ./protocol/socks)
        (cd "$SRCDIR" && CGO_ENABLED=0 go test -tags "$GO_BUILD_TAGS" \
            ./cmd/alwaysconnect-proxy ./transport/v2raywebsocket)
    fi
    if [ -n "${PROXY_ENGINE_EXPORT_SOURCE:-}" ]; then
        mkdir -p "$(dirname "$PROXY_ENGINE_EXPORT_SOURCE")"
        cp "$TARBALL" "$PROXY_ENGINE_EXPORT_SOURCE"
    fi
    if [ -n "${PROXY_ENGINE_EXPORT_MODCACHE:-}" ]; then
        echo "collecting exact Go module dependencies for corresponding source archive..."
        MOD_OUT="$WORK/gomod-proxy"
        mkdir -p "$MOD_OUT"
        (
            cd "$SRCDIR"
            GOMODCACHE_DIR=$(go env GOMODCACHE)
            # Collect exact external modules referenced by ./cmd/alwaysconnect-proxy
            # (and its patch unit tests) across both macOS architectures, plus .mod/.info
            # metadata for all modules in go.mod so offline `go build` and `go test`
            # succeed with an empty GOMODCACHE.
            ALL_MODS="$WORK/all-mods.txt"
            DEP_MODS="$WORK/dep-mods.txt"
            go list -m -f '{{if not .Main}}{{.Path}}@{{.Version}}{{end}}' all | sed '/^$/d' | sort -u > "$ALL_MODS"
            {
                CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go list -tags "$GO_BUILD_TAGS" -deps -f '{{if and .Module (not .Module.Main)}}{{.Module.Path}}@{{.Module.Version}}{{end}}' ./cmd/alwaysconnect-proxy
                CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go list -tags "$GO_BUILD_TAGS" -deps -f '{{if and .Module (not .Module.Main)}}{{.Module.Path}}@{{.Module.Version}}{{end}}' ./cmd/alwaysconnect-proxy
                CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go list -tags "$GO_BUILD_TAGS" -test -deps -f '{{if and .Module (not .Module.Main)}}{{.Module.Path}}@{{.Module.Version}}{{end}}' ./cmd/alwaysconnect-proxy ./common/tls ./protocol/trojan ./protocol/socks ./transport/v2raywebsocket
            } | sed '/^$/d' | sort -u > "$DEP_MODS"
            # Batch-download required dep modules in one parallel `go mod download` call.
            if [ -s "$DEP_MODS" ]; then
                xargs go mod download < "$DEP_MODS"
            fi
            python3 - "$GOMODCACHE_DIR" "$MOD_OUT" "$ALL_MODS" "$DEP_MODS" <<'PY'
import os, re, shutil, sys

cache_dir, out_dir, all_path, dep_path = sys.argv[1:5]
def esc(path):
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), path)

def copy_mods(list_path, exts):
    with open(list_path, "r", encoding="utf-8") as fh:
        for line in fh:
            mod = line.strip()
            if not mod or "@" not in mod:
                continue
            path, ver = mod.rsplit("@", 1)
            e = esc(path)
            src_dir = os.path.join(cache_dir, "cache", "download", e, "@v")
            dst_dir = os.path.join(out_dir, e, "@v")
            copied = False
            for ext in exts:
                src = os.path.join(src_dir, f"{ver}.{ext}")
                if os.path.isfile(src):
                    if not copied:
                        os.makedirs(dst_dir, exist_ok=True)
                        copied = True
                    shutil.copy2(src, os.path.join(dst_dir, f"{ver}.{ext}"))

copy_mods(all_path, ("info", "mod"))
copy_mods(dep_path, ("info", "mod", "zip", "ziphash"))
PY
        )
        mkdir -p "$(dirname "$PROXY_ENGINE_EXPORT_MODCACHE")"
        if [ "$HOST_OS" = "darwin" ]; then
            /usr/bin/tar --uid 0 --gid 0 --uname root --gname wheel --no-mac-metadata \
                --no-xattrs --no-acls --no-fflags \
                -czf "$PROXY_ENGINE_EXPORT_MODCACHE" -C "$WORK" gomod-proxy
        else
            tar --owner=0 --group=0 -czf "$PROXY_ENGINE_EXPORT_MODCACHE" -C "$WORK" gomod-proxy
        fi
    fi
    TMP_BIN="$WORK/alwaysconnect-proxy"
    echo "building alwaysconnect-proxy (${TARGET_OS}/${GOARCH}, sing-box ${UPSTREAM_VERSION}, go${GO_ACTUAL})..."
    (cd "$SRCDIR" && CGO_ENABLED=0 GOOS="$TARGET_OS" GOARCH="$GOARCH" \
        go build -buildvcs=false -trimpath -tags "$GO_BUILD_TAGS" \
        -ldflags="-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=${UPSTREAM_VERSION}" \
        -o "$TMP_BIN" ./cmd/alwaysconnect-proxy)
    cp "$TMP_BIN" "$CACHED_BIN"
    chmod 755 "$CACHED_BIN"
    if [ -n "${PROXY_ENGINE_BUILD_TEST_SERVER:-}" ]; then
        mkdir -p "$(dirname "$PROXY_ENGINE_BUILD_TEST_SERVER")"
        echo "building test-only reference server (${TARGET_OS}/${GOARCH})..."
        (cd "$SRCDIR" && CGO_ENABLED=0 GOOS="$TARGET_OS" GOARCH="$GOARCH" \
            go build -buildvcs=false -trimpath -tags "$GO_BUILD_TAGS" \
            -ldflags="-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=${UPSTREAM_VERSION}" \
            -o "$PROXY_ENGINE_BUILD_TEST_SERVER" ./cmd/sing-box)
        chmod 755 "$PROXY_ENGINE_BUILD_TEST_SERVER"
    fi
    rm -rf "$WORK"
    WORK=""
fi

rm -rf "$OUT"
mkdir -p "$OUT/bin" "$OUT/licenses/sing-box" "$OUT/patches"
cp "$CACHED_BIN" "$OUT/bin/alwaysconnect-proxy"
chmod 755 "$OUT/bin/alwaysconnect-proxy"
if [ "$TARGET_OS" = "darwin" ] && [ "$HOST_OS" = "darwin" ]; then
    codesign --force --sign "$IDENTITY" --timestamp=none "$OUT/bin/alwaysconnect-proxy" >/dev/null 2>&1
    codesign --verify --strict "$OUT/bin/alwaysconnect-proxy"
fi

cp "$ROOT/third_party/licenses/sing-box-GPL-3.0.txt" "$OUT/licenses/sing-box/LICENSE"
cp "$ROOT/third_party/licenses/GPL-3.0.txt" "$OUT/licenses/GPL-3.0.txt"
cp "$ROOT/third_party/sing-box/VERSION" "$OUT/VERSION"
cp "$ROOT/third_party/sing-box/patches/"*.patch "$OUT/patches/"

cat > "$OUT/VERSIONS" <<EOF
proxy-engine alwaysconnect-proxy
upstream ${UPSTREAM_PROJECT} ${UPSTREAM_TAG}
arch ${MAC_ARCH}
go ${GO_ACTUAL}
tags ${GO_BUILD_TAGS}
patch_hash ${PATCH_HASH}
sha256 ${UPSTREAM_SHA256}
EOF

cat > "$OUT/SOURCES" <<EOF
# Upstream corresponding source for the GPL-3.0-or-later managed proxy engine
sing-box ${UPSTREAM_VERSION} ${UPSTREAM_URL} ${UPSTREAM_SHA256}
EOF

cat > "$OUT/README-GPL.txt" <<EOF
alwaysconnect-proxy is built as a standalone executable from upstream sing-box
${UPSTREAM_TAG} (GPL-3.0-or-later) with the minimal compatibility patches in
patches/ in this directory. AlwaysConnect does not link sing-box into the App
or background service; it invokes this binary as an unprivileged child process.

To rebuild from the corresponding source archive (works completely offline):
  1. Unpack sing-box-${UPSTREAM_VERSION}.tar.gz (verified against SOURCES).
  2. Apply patches/*.patch in order with: patch -p1 < <patch>
  3. Unpack sing-box-${UPSTREAM_VERSION}-gomod-proxy.tar.gz to /tmp/gomod-proxy, then run:
     CGO_ENABLED=0 GOPROXY=file:///tmp/gomod-proxy GOSUMDB=off \\
       go build -buildvcs=false -trimpath \\
       -tags "${GO_BUILD_TAGS}" \\
       -ldflags="-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=${UPSTREAM_VERSION}" \\
       -o alwaysconnect-proxy ./cmd/alwaysconnect-proxy
  4. Replace Contents/Resources/proxy-engine/bin/alwaysconnect-proxy inside the
     App bundle, re-sign alwaysconnect-proxy, the background service, and the
     App bundle with your own signing identity (scripts/dev-signing-identity.sh
     or scripts/build-local.sh), then launch the App and install or update the
     background service through the App's own administrator authorization
     prompt (PrivilegedBundle copies and verifies a root-private snapshot
     before installing; never run sudo directly on scripts inside a
     user-writable .app bundle).
EOF

echo "bundled proxy-engine ${UPSTREAM_TAG} (${TARGET_OS}/${GOARCH}) into $OUT ($(du -sh "$OUT" | cut -f1))"
DONE=1
