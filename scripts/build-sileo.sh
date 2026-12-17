#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# Prepares the rootless Procursus bootstrap (dpkg, apt, coreutils, dash/bash, tar, zstd,
# etc.) together with Sileo (org.coolstar.sileo) into build/guest-sileo/jb.tar.gz so
# scripts/build-apk.sh bundles it in the APK and GuestFiles.java extracts it into
# /private/var/jb when opted in by the user.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOOTSTRAP_URL="${PROCURSUS_BOOTSTRAP_URL:-https://apt.procurs.us/bootstraps/1900/bootstrap-iphoneos-arm64.tar.zst}"
SILEO_URL="${SILEO_DEB_URL:-https://github.com/Sileo/Sileo/releases/download/2.5.1/org.coolstar.sileo_2.5.1_iphoneos-arm64.deb}"
CURL_UA="iDroid bootstrap builder (https://github.com/tiann/iDroid)"

CACHE="$REPO/work/cache/sileo"
OUT="$REPO/build/guest-sileo"
STAGE="$OUT/stage"

mkdir -p "$CACHE" "$OUT"
rm -rf "$STAGE"
mkdir -p "$STAGE"

BOOTSTRAP_ZST="$CACHE/bootstrap-iphoneos-arm64.tar.zst"
SILEO_DEB="$CACHE/org.coolstar.sileo_iphoneos-arm64.deb"

if [ ! -f "$BOOTSTRAP_ZST" ]; then
    echo "build-sileo.sh: downloading Procursus rootless bootstrap..."
    curl --proto "=https" -fSL -A "$CURL_UA" --retry 3 "$BOOTSTRAP_URL" -o "$BOOTSTRAP_ZST.part"
    mv "$BOOTSTRAP_ZST.part" "$BOOTSTRAP_ZST"
fi

if [ ! -f "$SILEO_DEB" ]; then
    echo "build-sileo.sh: downloading Sileo rootless package..."
    curl --proto "=https" -fSL -A "$CURL_UA" --retry 3 "$SILEO_URL" -o "$SILEO_DEB.part"
    mv "$SILEO_DEB.part" "$SILEO_DEB"
fi

# Pin both upstream inputs, including previously cached files and mirrors.
verify_input() {
    if command -v sha256sum >/dev/null; then
        actual=$(sha256sum "$1" | cut -d ' ' -f1)
    else
        actual=$(shasum -a 256 "$1" | cut -d ' ' -f1)
    fi
    if [ "$actual" != "$2" ]; then
        echo "build-sileo.sh: SHA-256 mismatch for $1" >&2
        exit 1
    fi
}
verify_input "$BOOTSTRAP_ZST" 8354c3aa1ecdad8ebc47d9a76dfca6f830a2b757278068bd33b98bf1d638a9cb
verify_input "$SILEO_DEB" 8e3c90e5a7d32f4ca207a0ac30d3cfa8a13dca86a2b4e11cb3f9e5c68d7bc97a

if ! command -v zstd >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1 && command -v sudo >/dev/null 2>&1; then
        sudo apt-get update -q && sudo apt-get install -y -q zstd
    elif command -v brew >/dev/null 2>&1; then
        brew install zstd
    else
        echo "build-sileo.sh: zstd is required to unpack $BOOTSTRAP_ZST" >&2
        exit 1
    fi
fi

# 1. Unpack Procursus bootstrap (contains ./var/jb/...).
zstd -dc "$BOOTSTRAP_ZST" | tar -xf - -C "$STAGE"

# 2. Unpack Sileo .deb data and control archives using portable ar + tar.
DEB_TMP="$STAGE/.sileo-deb"
mkdir -p "$DEB_TMP/control"
(cd "$DEB_TMP" && ar x "$SILEO_DEB")
DATA_TAR="$(ls "$DEB_TMP"/data.tar.* | head -1)"
CTRL_TAR="$(ls "$DEB_TMP"/control.tar.* | head -1)"
tar -xf "$DATA_TAR" -C "$STAGE"
tar -xf "$CTRL_TAR" -C "$DEB_TMP/control"

if [ -d "$STAGE/private/var/jb" ] && [ ! -d "$STAGE/var/jb" ]; then
    mkdir -p "$STAGE/var"
    mv "$STAGE/private/var/jb" "$STAGE/var/jb"
fi
JB="$STAGE/var/jb"
[ -d "$JB" ] || { echo "build-sileo.sh: unpacked bootstrap missing var/jb" >&2; exit 1; }
[ -d "$JB/Applications/Sileo.app" ] || { echo "build-sileo.sh: Sileo.app missing after unpack" >&2; exit 1; }

# 3. Record org.coolstar.sileo and virtual system packages in dpkg's status database, ensuring
#    blank-line separation between every stanza so apt/dpkg never merge or drop trailing entries.
DPKG_DIR="$JB/Library/dpkg"
mkdir -p "$DPKG_DIR/info" "$DPKG_DIR/updates" "$DPKG_DIR/triggers"
tar -tf "$DATA_TAR" | sed 's|^\./|/|; s|/$||' | grep -v '^$' > "$DPKG_DIR/info/org.coolstar.sileo.list"

ensure_status_blank_line() {
    if [ -s "$DPKG_DIR/status" ] && [ -n "$(tail -n 1 "$DPKG_DIR/status")" ]; then
        printf '\n' >> "$DPKG_DIR/status"
    fi
}

if [ -f "$DPKG_DIR/status" ] && ! grep -q '^Package: org\.coolstar\.sileo$' "$DPKG_DIR/status"; then
    ensure_status_blank_line
    awk '
        /^Package:/ { print; print "Status: install ok installed"; next }
        { print }
    ' "$DEB_TMP/control/control" >> "$DPKG_DIR/status"
    printf '\n' >> "$DPKG_DIR/status"
fi

if [ -f "$DPKG_DIR/status" ]; then
    append_virtual_pkg() {
        local pkg="$1" ver="$2" desc="$3"
        if ! grep -qxF "Package: ${pkg}" "$DPKG_DIR/status"; then
            ensure_status_blank_line
            printf 'Package: %s\nStatus: install ok installed\nPriority: required\nSection: System\nMaintainer: iDroid\nArchitecture: iphoneos-arm64\nVersion: %s\nDescription: %s\n\n' \
                "$pkg" "$ver" "$desc" >> "$DPKG_DIR/status"
        fi
    }
    append_virtual_pkg "firmware" "27.2.1" "Virtual iOS firmware version package"
    append_virtual_pkg "cy+os.ios" "27.2.1" "Virtual iOS operating system package"
    append_virtual_pkg "cy+cpu.arm64" "0" "Virtual arm64 CPU architecture package"
    append_virtual_pkg "org.swift.libswift" "5.0" "Virtual Swift runtime package"
    append_virtual_pkg "libkrw0-plugin" "1.0" "Virtual libkrw plugin placeholder"
fi

# 4. Ensure default rootless APT sources include Procursus and Chariz/Havoc if absent.
APT_SOURCES_D="$JB/etc/apt/sources.list.d"
mkdir -p "$APT_SOURCES_D"
if [ ! -f "$APT_SOURCES_D/procursus.sources" ]; then
    cat > "$APT_SOURCES_D/procursus.sources" << 'EOF'
Types: deb
URIs: https://apt.procurs.us/
Suites: 1900
Components: main
EOF
fi
if [ ! -f "$APT_SOURCES_D/sileo.sources" ]; then
    cat > "$APT_SOURCES_D/sileo.sources" << 'EOF'
Types: deb
URIs: https://repo.chariz.com/
Suites: ./
Components:

Types: deb
URIs: https://havoc.app/
Suites: ./
Components:
EOF
fi

# 5. Replace stock uicache, launchctl, sbreload, ldrestart, and reboot with iOS 27-compatible shims.
#    Stock uikittools uicache calls LSApplicationWorkspace directly on /var/jb/Applications/*.app,
#    which iOS 27 installd rejects; waking idroid-installd registers bundles via MCMAppContainer.
mkdir -p "$JB/usr/bin" "$JB/sbin"
cat > "$JB/usr/bin/uicache" << 'EOF'
#!/var/jb/bin/sh
if [ -p /private/var/mobile/Media/iDroidInbox/.wake ]; then
  printf '1' > /private/var/mobile/Media/iDroidInbox/.wake 2>/dev/null || true
fi
exit 0
EOF
chmod 0755 "$JB/usr/bin/uicache"

cat > "$JB/usr/bin/sbreload" << 'EOF'
#!/var/jb/bin/sh
export PATH="/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:$PATH"
kill_proc() {
  name="$1"
  hit=0
  if command -v killall >/dev/null 2>&1; then
    killall -9 "$name" 2>/dev/null && hit=1 || true
  fi
  if [ "$hit" = "0" ] && command -v pkill >/dev/null 2>&1; then
    pkill -9 -x "$name" 2>/dev/null && hit=1 || true
  fi
  if [ "$hit" = "0" ]; then
    for pid in $(ps -ax -o pid=,comm= 2>/dev/null | awk -v n="$name" '$2 == n || $2 ~ ("/" n "$") { print $1 }'); do
      kill -9 "$pid" 2>/dev/null || true
    done
  fi
}
kill_proc SpringBoard
exit 0
EOF
chmod 0755 "$JB/usr/bin/sbreload"

cat > "$JB/usr/bin/ldrestart" << 'EOF'
#!/var/jb/bin/sh
export PATH="/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:$PATH"
kill_proc() {
  name="$1"
  hit=0
  if command -v killall >/dev/null 2>&1; then
    killall -9 "$name" 2>/dev/null && hit=1 || true
  fi
  if [ "$hit" = "0" ] && command -v pkill >/dev/null 2>&1; then
    pkill -9 -x "$name" 2>/dev/null && hit=1 || true
  fi
  if [ "$hit" = "0" ]; then
    for pid in $(ps -ax -o pid=,comm= 2>/dev/null | awk -v n="$name" '$2 == n || $2 ~ ("/" n "$") { print $1 }'); do
      kill -9 "$pid" 2>/dev/null || true
    done
  fi
}
kill_proc Preferences
kill_proc SpringBoard
kill_proc Sileo
exit 0
EOF
chmod 0755 "$JB/usr/bin/ldrestart"
cp "$JB/usr/bin/ldrestart" "$JB/sbin/reboot"
chmod 0755 "$JB/sbin/reboot"

cat > "$JB/usr/bin/launchctl" << 'EOF'
#!/var/jb/bin/sh
export PATH="/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:$PATH"
case "${1:-}" in
  reboot)
    exec /var/jb/usr/bin/ldrestart
    ;;
  kickstart|stop)
    if printf '%s' "$*" | grep -qi "SpringBoard"; then
      exec /var/jb/usr/bin/sbreload
    fi
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
EOF
chmod 0755 "$JB/usr/bin/launchctl"
if [ -f "$DPKG_DIR/status" ]; then
    awk '
        BEGIN { in_launchctl = 0 }
        /^Package: launchctl$/ { in_launchctl = 1; print; next }
        /^Package: / { in_launchctl = 0; print; next }
        in_launchctl && /^Status: install ok installed$/ { print "Status: hold ok installed"; next }
        in_launchctl && /^Version: / { print "Version: 99:1.2.0-idroid"; next }
        { print }
    ' "$DPKG_DIR/status" > "$DPKG_DIR/status.tmp" && mv "$DPKG_DIR/status.tmp" "$DPKG_DIR/status"
fi

# 5b. Prepare APT and Sileo runtime directories while preserving stock locked root and PAM policy.

for d in var/lib/apt/lists/partial var/lib/apt/sileolists/partial var/cache/apt/archives/partial var/log/apt tmp; do
    mkdir -p "$JB/$d"
done
chmod 0755 "$JB/var/lib/apt" "$JB/var/lib/apt/lists" "$JB/var/lib/apt/lists/partial" \
           "$JB/var/cache/apt" "$JB/var/cache/apt/archives" "$JB/var/cache/apt/archives/partial" \
           "$JB/var/log/apt" "$JB/etc/apt/sources.list.d" "$JB/Library/dpkg" \
           "$JB/Library/dpkg/info" "$JB/Library/dpkg/updates" "$JB/Library/dpkg/triggers" 2>/dev/null || true
chmod 0777 "$JB/var/lib/apt/sileolists" "$JB/var/lib/apt/sileolists/partial" "$JB/tmp" 2>/dev/null || true

touch "$JB/.installed_dopamine"
chmod 0644 "$JB/.installed_dopamine" 2>/dev/null || true
chmod 0644 "$APT_SOURCES_D"/*.sources 2>/dev/null || true

# Keep the upstream executable and its signature intact on every build host.
rm -rf "$DEB_TMP"

# 6. Pack var/jb contents into build/guest-sileo/jb.tar.gz using POSIX ustar/PAX tar.
if tar --version 2>/dev/null | grep -q "GNU tar"; then
    COPYFILE_DISABLE=1 tar --owner=0 --group=0 -cf - -C "$JB" . | gzip -n > "$OUT/jb.tar.gz.part"
else
    COPYFILE_DISABLE=1 tar -cf - -C "$JB" . | gzip -n > "$OUT/jb.tar.gz.part"
fi
mv "$OUT/jb.tar.gz.part" "$OUT/jb.tar.gz"
rm -rf "$STAGE"
ls -lh "$OUT/jb.tar.gz"
