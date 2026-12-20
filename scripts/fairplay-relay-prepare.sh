#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Prepares the arm64e FairPlay relay bundle (/tmp/fp_out + /tmp/fp_out.tar) on an
# Intel x86_64 macOS 15.8.3 (24H241) host/VM for one-time personal credential.bin
# extraction alongside iDroid.
#
# Wraps a user-provided checkout of GIT-LINCC/nx789j-hakios-ios26 and applies all
# workarounds needed for native Apple clang, iPhoneOS27.2.sdk, and standalone
# libikernel.so (--scratch, no launchd) execution. No Apple binaries, account IDs,
# or device identifiers are stored or hardcoded.

set -euo pipefail

REPO_DIR="${HOME}/nx789j-hakios-ios26"
SDK_DIR=""
SLICES_DIR="/tmp/vm_slices"
OUT_DIR="/tmp/fp_out"
TAR_OUT="/tmp/fp_out.tar"
TIMEOUT_SEC=600
CC_BIN="clang"

usage() {
  cat <<'EOF'
Usage: scripts/fairplay-relay-prepare.sh [options]

Options:
  --repo DIR        Path to nx789j-hakios-ios26 checkout (default: ~/nx789j-hakios-ios26)
  --sdk DIR         Path to iPhoneOS*.sdk (default: xcrun iphoneos, else /tmp/sdks/iPhoneOS*.sdk)
  --slices-dir DIR  Directory for extracted arm64e slices (default: /tmp/vm_slices)
  --out-dir DIR     Output directory for relay artifacts (default: /tmp/fp_out)
  --tar FILE        Output tar archive path (default: /tmp/fp_out.tar)
  --timeout SEC     Wait timeout in e2e_arm64e_wait (default: 600)
  --cc BIN          C compiler command (default: clang)
  -h, --help        Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO_DIR="$2"; shift 2 ;;
    --sdk) SDK_DIR="$2"; shift 2 ;;
    --slices-dir) SLICES_DIR="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --tar) TAR_OUT="$2"; shift 2 ;;
    --timeout) TIMEOUT_SEC="$2"; shift 2 ;;
    --cc) CC_BIN="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$TIMEOUT_SEC" in
  ''|*[!0-9]*) echo "ERROR: --timeout must be a positive integer" >&2; exit 2 ;;
esac
if [ "$TIMEOUT_SEC" -lt 60 ]; then
  echo "ERROR: --timeout must be >= 60" >&2
  exit 2
fi

RELAY_PY="${REPO_DIR}/scripts/fairplay/prepare_arm64e_relay.py"
if [ ! -f "$RELAY_PY" ]; then
  echo "ERROR: prepare_arm64e_relay.py not found at $RELAY_PY" >&2
  echo "Clone https://github.com/GIT-LINCC/nx789j-hakios-ios26 or pass --repo DIR." >&2
  exit 1
fi

if [ -z "$SDK_DIR" ]; then
  if SDK_DIR="$(xcrun --sdk iphoneos --show-sdk-path 2>/dev/null)" && [ -d "$SDK_DIR" ]; then
    :
  else
    SDK_DIR="$(ls -d /tmp/sdks/iPhoneOS*.sdk 2>/dev/null | sort -V | tail -n 1 || true)"
  fi
fi
if [ -z "$SDK_DIR" ] || [ ! -d "$SDK_DIR" ]; then
  echo "ERROR: iPhoneOS.sdk not found. Pass --sdk DIR (e.g. from xybp888/iOS-SDKs)." >&2
  exit 1
fi

echo "=== Host pre-check ==="
sw_vers
echo "arch: $(uname -m)"
csrutil status || true
EN0_MAC="$(ifconfig en0 2>/dev/null | awk '/ether/{gsub(":",""); print $2}' || true)"
echo "en0 mac: ${EN0_MAC:-unknown}"
echo "sdk: $SDK_DIR"
PROD_VER="$(sw_vers -productVersion)"
if [ "$PROD_VER" != "15.8.3" ]; then
  echo "WARNING: reference offsets target macOS 15.8.3 (24H241); got $PROD_VER." >&2
fi

# 1. Extract the 5 arm64e slices from local macOS if not already present.
mkdir -p "$SLICES_DIR"
COREFP_SRC="/System/Library/PrivateFrameworks/CoreFP.framework/Versions/A/CoreFP"
FPD_SRC="/System/Library/PrivateFrameworks/CoreFP.framework/Versions/A/fairplayd"
SD_SRC="/System/Library/PrivateFrameworks/CommerceKit.framework/Versions/A/Resources/storedownloadd"
AMP_SRC="/System/Library/PrivateFrameworks/AMPLibrary.framework/Versions/A/Support/AMPLibraryAgent"
ICXS_SRC="/System/Library/PrivateFrameworks/CoreFP.framework/Versions/A/Resources/CoreFP.icxs"

[ -f "$SLICES_DIR/CoreFP_arm64e.bin" ] || lipo -thin arm64e "$COREFP_SRC" -output "$SLICES_DIR/CoreFP_arm64e.bin"
[ -f "$SLICES_DIR/fairplayd_arm64e.bin" ] || lipo -thin arm64e "$FPD_SRC" -output "$SLICES_DIR/fairplayd_arm64e.bin"
[ -f "$SLICES_DIR/storedownloadd_arm64e" ] || lipo -thin arm64e "$SD_SRC" -output "$SLICES_DIR/storedownloadd_arm64e"
[ -f "$SLICES_DIR/AMPLibraryAgent_arm64e" ] || lipo -thin arm64e "$AMP_SRC" -output "$SLICES_DIR/AMPLibraryAgent_arm64e"
[ -f "$SLICES_DIR/CoreFP.icxs" ] || cp "$ICXS_SRC" "$SLICES_DIR/CoreFP.icxs"

# 2. Pitfall fix: newer iOS SDK .tbd files (e.g. 27.2) ship read-only and include
#    arm64e.x1-ios which older Apple tapi/ld rejects as an unknown architecture.
chmod -R u+w "$SDK_DIR"
SDK_DIR="$SDK_DIR" python3 - <<'PY'
import os, pathlib, re

root = pathlib.Path(os.environ["SDK_DIR"])
patched = 0
for p in root.rglob("*.tbd"):
    if p.is_symlink():
        continue
    s = p.read_text(errors="ignore")
    if "arm64e.x1" not in s:
        continue
    s2 = re.sub(r",\s*arm64e\.x1(?:-[A-Za-z0-9_]+)?", "", s)
    s2 = re.sub(r"arm64e\.x1(?:-[A-Za-z0-9_]+)?,\s*", "", s2)
    s2 = re.sub(r"arm64e\.x1(-[A-Za-z0-9_]+)?", lambda m: "arm64e" + (m.group(1) or ""), s2)
    if s2 != s:
        p.write_text(s2)
        patched += 1
if patched:
    print(f"Patched {patched} .tbd files (removed arm64e.x1)")
PY

# 3. Pitfall fix: native Apple clang requires -Wl,-reexport_framework,<fw> (no space).
RELAY_PY="$RELAY_PY" python3 - <<'PY'
import os, pathlib

p = pathlib.Path(os.environ["RELAY_PY"])
s = p.read_text()
old = '["-Wl,-reexport_framework", fw]'
new = '[f"-Wl,-reexport_framework,{fw}"]'
if old in s:
    p.write_text(s.replace(old, new))
    print("Patched -Wl,-reexport_framework comma syntax in prepare_arm64e_relay.py")
PY

# 4. Run upstream preparation script.
python3 "$RELAY_PY" \
  --slices-dir "$SLICES_DIR" \
  --out-dir "$OUT_DIR" \
  --sdk "$SDK_DIR" \
  --cc "$CC_BIN"

# 5. Pitfall fix: CoreFP_ios.dylib still references macOS CoreFoundation Versions/A path.
OLD_CF="/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
NEW_CF="/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
if otool -L "$OUT_DIR/CoreFP_ios.dylib" | grep -q "$OLD_CF"; then
  install_name_tool -change "$OLD_CF" "$NEW_CF" "$OUT_DIR/CoreFP_ios.dylib"
  codesign -f -s - "$OUT_DIR/CoreFP_ios.dylib"
  echo "Rewrote CoreFoundation install path in CoreFP_ios.dylib"
fi

# 6. Pitfall fix: rebuild storedownloadd/AMPLibraryAgent stubs to reexport libSystem.B.tbd
#    and all 4 frameworks so _AuthorizationCopyRights and _syslog$DARWIN_EXTSN resolve on iOS.
REPO_DIR="$REPO_DIR" SDK_DIR="$SDK_DIR" SLICES_DIR="$SLICES_DIR" OUT_DIR="$OUT_DIR" CC_BIN="$CC_BIN" python3 - <<'PY'
import glob, os, re, struct, sys
from pathlib import Path

sys.path.insert(0, str(Path(os.environ["REPO_DIR"]) / "scripts/fairplay"))
import prepare_arm64e_relay as R

sdk = os.environ["SDK_DIR"]
out = Path(os.environ["OUT_DIR"])
work = out / "_build"
slices = Path(os.environ["SLICES_DIR"])
_, cc, signer, env = R.resolve_toolchain(sdk, os.environ["CC_BIN"], None, None)

def load_exports(paths):
    syms, cls = set(), set()
    for p in paths:
        txt = Path(p).read_text(errors="ignore")
        syms.update(re.findall(r"_[A-Za-z0-9_$]+", txt))
        for m in re.findall(r"objc-classes:\s*\[([^\]]+)\]", txt, re.S):
            cls.update(re.findall(r"[A-Za-z0-9_]+", m))
    return syms, cls

sys_syms, _ = load_exports(glob.glob(f"{sdk}/usr/lib/**/*.tbd", recursive=True))
sys_syms.update(["_malloc_type_malloc", "_malloc_type_calloc", "_malloc_type_realloc", "_malloc_type_free"])
fws = ["CoreFoundation", "Foundation", "Security", "IOKit"]
fw_exports = {
    fw: load_exports(glob.glob(f"{sdk}/System/Library/Frameworks/{fw}.framework/**/*.tbd", recursive=True))
    for fw in fws
}
all_fw_cls = set().union(*(c for _, c in fw_exports.values()))

ios_direct = {
    "/usr/lib/libobjc.A.dylib": "/usr/lib/libobjc.A.dylib",
    "/usr/lib/libc++.1.dylib": "/usr/lib/libc++.1.dylib",
    "/usr/lib/libz.1.dylib": "/usr/lib/libz.1.dylib",
    "/usr/lib/libsqlite3.dylib": "/usr/lib/libsqlite3.dylib",
}

def rebuild(src_name, bundle_name, stub_name):
    raw = bytearray((slices / src_name).read_bytes())
    ncmds, sizeofcmds = struct.unpack_from("<II", raw, 16)
    dylibs, cf_off, off = [], 0, 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", raw, off)
        if cmd in (0x0c, 0x80000018, 0x8000001f):
            so = struct.unpack_from("<I", raw, off + 8)[0]
            dylibs.append(bytes(raw[off + so : off + cmdsize]).split(b"\x00", 1)[0].decode())
        elif cmd == 0x80000034:
            cf_off = struct.unpack_from("<I", raw, off + 8)[0]
        off += cmdsize

    hdr = struct.unpack_from("<7I", raw, cf_off)
    starts_off, imports_off, syms_off, imports_cnt, imports_fmt, _ = hdr[1:7]

    ord_kind = {}
    for idx, p in enumerate(dylibs, start=1):
        if p in ios_direct:
            ord_kind[idx] = ("direct", None)
        elif p == "/usr/lib/libSystem.B.dylib":
            ord_kind[idx] = ("sys", None)
        else:
            fw = next((f for f in fws if f"/{f}.framework/" in p), None)
            ord_kind[idx] = ("fw", fw) if fw else ("stub", None)

    stub_syms = set()
    for i in range(imports_cnt):
        w0 = struct.unpack_from("<I", raw, cf_off + imports_off + i * (4 if imports_fmt == 1 else 8))[0]
        lib_ord = w0 & 0xff
        name_off = (w0 >> 9) & 0x7fffff
        end = raw.find(b"\x00", cf_off + syms_off + name_off)
        nm = bytes(raw[cf_off + syms_off + name_off : end]).decode()
        kind, fw = ord_kind.get(lib_ord, ("stub", None))
        if kind == "direct":
            continue
        if kind == "sys" and nm in sys_syms:
            continue
        if kind == "fw":
            fsyms, fcls = fw_exports[fw]
            if (nm in fsyms or
                (nm.startswith("_OBJC_CLASS_$_") and nm[14:] in fcls) or
                (nm.startswith("_OBJC_METACLASS_$_") and nm[18:] in fcls)):
                continue
        if nm in ("_OBJC_CLASS_$_NSObject", "_OBJC_METACLASS_$_NSObject"):
            continue
        if ((nm.startswith("_OBJC_CLASS_$_") and nm[14:] in all_fw_cls) or
            (nm.startswith("_OBJC_METACLASS_$_") and nm[18:] in all_fw_cls)):
            continue
        stub_syms.add(nm)

    classes = sorted(
        {s[14:] for s in stub_syms if s.startswith("_OBJC_CLASS_$_")} |
        {s[18:] for s in stub_syms if s.startswith("_OBJC_METACLASS_$_")}
    )
    c_syms = sorted(
        s for s in stub_syms
        if not s.startswith("_OBJC_CLASS_$_") and not s.startswith("_OBJC_METACLASS_$_")
    )
    stem = Path(stub_name).stem
    sm, ss = work / f"{stem}.m", work / f"{stem}_syms.s"
    sm.write_text(
        "#import <Foundation/Foundation.h>\n" +
        "".join(f"@interface {c} : NSObject @end\n@implementation {c} @end\n" for c in classes)
    )
    is_data = lambda s: (
        s.startswith(("_k", "__k", "_OBJC_IVAR_", "_OBJC_EHTYPE_", "__ZTV", "__ZTI", "__ZTS")) or
        s.endswith(("Notification", "Key", "Domain", "Error", "Constant"))
    )
    ss.write_text(
        ".section __DATA,__data\n.p2align 3\n" +
        "".join(f'.globl "{s}"\n"{s}": .quad 0, 0, 0, 0\n' for s in c_syms if is_data(s)) +
        ".section __TEXT,__text\n.p2align 2\n" +
        "".join(f'.globl "{s}"\n"{s}":\n  mov x0, #0\n  ret\n' for s in c_syms if not is_data(s))
    )
    stub_path = f"/tmp/fp_test/{stub_name}"
    cmd = [
        *cc, "-arch", "arm64e", "-isysroot", sdk, "-miphoneos-version-min=17.0",
        "-dynamiclib", "-install_name", stub_path,
        "-compatibility_version", "1.0.0", "-current_version", "5000.0.0",
        "-framework", "Foundation",
        f"-Wl,-reexport_library,{sdk}/usr/lib/libSystem.B.tbd",
    ]
    for fw in fws:
        cmd.append(f"-Wl,-reexport_framework,{fw}")
    cmd += ["-o", str(out / stub_name), str(sm), str(ss)]
    R.run(cmd, env)
    R.ad_hoc_sign(out / stub_name, signer, env)

    struct.pack_into("<I", raw, 12, 8)
    new_cmds, new_ncmds, off = bytearray(), 0, 32
    for _ in range(ncmds):
        cmd_t, cmdsize = struct.unpack_from("<II", raw, off)
        chunk = bytearray(raw[off : off + cmdsize])
        off += cmdsize
        if cmd_t == 0x19 and bytes(chunk[8:24]).split(b"\x00", 1)[0] == b"__PAGEZERO":
            continue
        elif cmd_t == 0x80000028:
            continue
        elif cmd_t == 0x32:
            struct.pack_into("<III", chunk, 8, 2, 0x00110000, 0x00120000)
        elif cmd_t in (0x0c, 0x80000018, 0x8000001f):
            stroff = struct.unpack_from("<I", chunk, 8)[0]
            old_p = bytes(chunk[stroff:]).split(b"\x00", 1)[0].decode()
            new_p = ios_direct.get(old_p, stub_path)
            struct.pack_into("<II", chunk, 16, 0x00010000, 0x00010000)
            nb = new_p.encode() + b"\x00"
            new_sz = (stroff + len(nb) + 7) & ~7
            chunk = chunk[:stroff] + nb + b"\x00" * (new_sz - stroff - len(nb))
            struct.pack_into("<I", chunk, 4, new_sz)
        new_cmds += chunk
        new_ncmds += 1

    assert len(new_cmds) <= sizeofcmds
    raw[32 : 32 + len(new_cmds)] = new_cmds
    raw[32 + len(new_cmds) : 32 + sizeofcmds] = b"\x00" * (sizeofcmds - len(new_cmds))
    struct.pack_into("<II", raw, 16, new_ncmds, len(new_cmds))
    starts_abs = cf_off + starts_off
    seg_cnt = struct.unpack_from("<I", raw, starts_abs)[0]
    seg_offs = list(struct.unpack_from(f"<{seg_cnt}I", raw, starts_abs + 4))
    struct.pack_into("<I", raw, starts_abs, seg_cnt - 1)
    for i, so in enumerate(seg_offs[1:]):
        struct.pack_into("<I", raw, starts_abs + 4 + i * 4, so)
    struct.pack_into("<I", raw, starts_abs + 4 + (seg_cnt - 1) * 4, 0)
    (out / bundle_name).write_bytes(raw)
    R.ad_hoc_sign(out / bundle_name, signer, env)
    print(f"Rebuilt {bundle_name} + {stub_name} ({len(c_syms)} C syms, {len(classes)} ObjC classes)")

rebuild("storedownloadd_arm64e", "storedownloadd_ios.bundle", "libmacstub_sd.dylib")
rebuild("AMPLibraryAgent_arm64e", "AMPLibraryAgent_ios.bundle", "libmacstub_amp.dylib")
PY

# 7. Pitfall fix: guard XPC listener APIs in libinproc_fpd.dylib so fairplayd runs
#    standalone inside ikernel (--scratch) without launchd.
INPROC_C="$OUT_DIR/_build/libinproc_fpd.c"
if ! grep -q my_xpc_create_mach "$INPROC_C"; then
  cat >> "$INPROC_C" <<'EOF'

#include <xpc/xpc.h>

extern xpc_connection_t raw_xpc_create_mach(const char *name, dispatch_queue_t q, uint64_t flags)
    __asm__("_xpc_connection_create_mach_service");
extern xpc_connection_t raw_xpc_create(const char *name, dispatch_queue_t q)
    __asm__("_xpc_connection_create");
extern void raw_xpc_set_eh(xpc_connection_t c, xpc_handler_t h)
    __asm__("_xpc_connection_set_event_handler");
extern void raw_xpc_set_tq(xpc_connection_t c, dispatch_queue_t q)
    __asm__("_xpc_connection_set_target_queue");
extern void raw_xpc_resume(xpc_connection_t c)
    __asm__("_xpc_connection_resume");
extern void raw_xpc_activate(xpc_connection_t c)
    __asm__("_xpc_connection_activate");
extern void raw_xpc_cancel(xpc_connection_t c)
    __asm__("_xpc_connection_cancel");

static xpc_connection_t my_xpc_create_mach(const char *name, dispatch_queue_t q, uint64_t flags) {
    if (flags & 1ULL) return raw_xpc_create(NULL, q);
    return raw_xpc_create_mach(name, q, flags);
}
static void my_xpc_set_eh(xpc_connection_t c, xpc_handler_t h) {
    if (!c || xpc_get_type(c) != XPC_TYPE_CONNECTION) return;
    raw_xpc_set_eh(c, h);
}
static void my_xpc_set_tq(xpc_connection_t c, dispatch_queue_t q) {
    if (!c || xpc_get_type(c) != XPC_TYPE_CONNECTION) return;
    raw_xpc_set_tq(c, q);
}
static void my_xpc_resume(xpc_connection_t c) {
    if (!c || xpc_get_type(c) != XPC_TYPE_CONNECTION) return;
    raw_xpc_resume(c);
}
static void my_xpc_activate(xpc_connection_t c) {
    if (!c || xpc_get_type(c) != XPC_TYPE_CONNECTION) return;
    raw_xpc_activate(c);
}
static void my_xpc_cancel(xpc_connection_t c) {
    if (!c || xpc_get_type(c) != XPC_TYPE_CONNECTION) return;
    raw_xpc_cancel(c);
}

DYLD_INTERPOSE(my_xpc_create_mach, raw_xpc_create_mach)
DYLD_INTERPOSE(my_xpc_set_eh, raw_xpc_set_eh)
DYLD_INTERPOSE(my_xpc_set_tq, raw_xpc_set_tq)
DYLD_INTERPOSE(my_xpc_resume, raw_xpc_resume)
DYLD_INTERPOSE(my_xpc_activate, raw_xpc_activate)
DYLD_INTERPOSE(my_xpc_cancel, raw_xpc_cancel)

typedef struct __SecTask *SecTaskRef;
extern CFTypeRef raw_SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error)
    __asm__("_SecTaskCopyValueForEntitlement");
static CFTypeRef my_SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error) {
    char key[256] = {0};
    if (entitlement) CFStringGetCString(entitlement, key, sizeof(key), kCFStringEncodingUTF8);
    if (strcmp(key, "com.apple.private.fpsd.client") == 0) {
        if (error) *error = NULL;
        return CFRetain(kCFBooleanTrue);
    }
    return raw_SecTaskCopyValueForEntitlement(task, entitlement, error);
}
DYLD_INTERPOSE(my_SecTaskCopyValueForEntitlement, raw_SecTaskCopyValueForEntitlement)
EOF
fi
"$CC_BIN" -arch arm64e -isysroot "$SDK_DIR" -miphoneos-version-min=17.0 \
  -dynamiclib -Os -fblocks -Wall -Wextra \
  -install_name /tmp/fp_test/libinproc_fpd.dylib \
  -framework CoreFoundation -framework IOKit \
  -Wl,-U,_xpc_connection_create_mach_service -Wl,-U,_xpc_connection_create -Wl,-U,_SecTaskCopyValueForEntitlement \
  -o "$OUT_DIR/libinproc_fpd.dylib" "$INPROC_C"
codesign -f -s - "$OUT_DIR/libinproc_fpd.dylib"

# 8. Pitfall fix: add dlerror() diagnostics and extend keepalive timeout in e2e_arm64e_wait.
WAIT_M="$OUT_DIR/_build/e2e_arm64e_wait.m"
WAIT_M="$WAIT_M" TIMEOUT_SEC="$TIMEOUT_SEC" python3 - <<'PY'
import os, pathlib

p = pathlib.Path(os.environ["WAIT_M"])
timeout = int(os.environ["TIMEOUT_SEC"])
s = p.read_text()

old_dl = '''        void *h_sd = dlopen("/tmp/fp_test/storedownloadd_ios.bundle", RTLD_NOW | RTLD_LOCAL);
        dlopen("/tmp/fp_test/libmacstub_amp.dylib", RTLD_NOW | RTLD_GLOBAL);
        void *h_amp = dlopen("/tmp/fp_test/AMPLibraryAgent_ios.bundle", RTLD_NOW | RTLD_LOCAL);
        if (!h_sd || !h_amp) _exit(11);'''
new_dl = '''        fprintf(stderr, "[WAIT] fpsd_ready=%d\\n", is_ready ? is_ready() : -1);
        void *h_sd = dlopen("/tmp/fp_test/storedownloadd_ios.bundle", RTLD_NOW | RTLD_LOCAL);
        if (!h_sd) fprintf(stderr, "[WAIT] dlopen sd err: %s\\n", dlerror());
        void *h_amp_stub = dlopen("/tmp/fp_test/libmacstub_amp.dylib", RTLD_NOW | RTLD_GLOBAL);
        if (!h_amp_stub) fprintf(stderr, "[WAIT] dlopen amp_stub err: %s\\n", dlerror());
        void *h_amp = dlopen("/tmp/fp_test/AMPLibraryAgent_ios.bundle", RTLD_NOW | RTLD_LOCAL);
        if (!h_amp) fprintf(stderr, "[WAIT] dlopen amp err: %s\\n", dlerror());
        if (!h_sd || !h_amp) _exit(11);'''
if old_dl in s:
    s = s.replace(old_dl, new_dl, 1)

old_load = '''        sd_load("/tmp/fp_test/CoreFP.framework/Versions/A/CoreFP");
        amp_load("/tmp/fp_test/CoreFP.framework/Versions/A/CoreFP");'''
new_load = '''        void *h_cfp = dlopen("/tmp/fp_test/CoreFP.framework/Versions/A/CoreFP", RTLD_NOW | RTLD_LOCAL);
        fprintf(stderr, "[WAIT] dlopen CoreFP=%p err=%s icxs=%d\\n", h_cfp, h_cfp ? "ok" : dlerror(),
            access("/tmp/fp_test/CoreFP.framework/Versions/A/Resources/CoreFP.icxs", R_OK));
        int r1 = sd_load("/tmp/fp_test/CoreFP.framework/Versions/A/CoreFP");
        int r2 = amp_load("/tmp/fp_test/CoreFP.framework/Versions/A/CoreFP");
        fprintf(stderr, "[WAIT] sd_load=%d amp_load=%d\\n", r1, r2);'''
if old_load in s:
    s = s.replace(old_load, new_load, 1)

s = s.replace("alarm(300);", f"alarm({timeout});")
s = s.replace("for (int i = 0; i < 2400; i++)", f"for (int i = 0; i < {timeout * 10}; i++)")
p.write_text(s)
PY
"$CC_BIN" -arch arm64e -isysroot "$SDK_DIR" -miphoneos-version-min=17.0 \
  -fobjc-arc -framework Foundation \
  -o "$OUT_DIR/e2e_arm64e_wait" "$WAIT_M"
codesign -f -s - "$OUT_DIR/e2e_arm64e_wait"

# 9. Pack tar without AppleDouble (._*) files.
COPYFILE_DISABLE=1 tar -C "$OUT_DIR" -cf "$TAR_OUT" .
echo "FAIRPLAY_RELAY_PREPARE_OK out=$OUT_DIR tar=$TAR_OUT en0_mac=${EN0_MAC:-unknown} timeout=${TIMEOUT_SEC}s"
