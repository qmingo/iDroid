#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Runs the one-time Music.app 4-HWBP FairPlay swap on an Intel x86_64 macOS 15.8.3
# host/VM (SIP disabled) and fixes output ownership so scp/ssh can pull the captured
# diversity-bag and keybag without hitting root-only 0600 Permission denied errors.

set -euo pipefail

REPO_DIR="${HOME}/nx789j-hakios-ios26"
KBSYNC="/tmp/fpd_test/nx_kb_tx2.bin"
OUT_DIR="/tmp/fpd_test/captured_swap"
TIMEOUT_SEC=300

usage() {
  cat <<'EOF'
Usage: scripts/fairplay-relay-swap.sh [options]

Options:
  --repo DIR       Path to nx789j-hakios-ios26 checkout (default: ~/nx789j-hakios-ios26)
  --kbsync FILE    Path to phone-generated arm64e tx=2 kbsync (default: /tmp/fpd_test/nx_kb_tx2.bin)
  --out-dir DIR    Directory for captured bags (default: /tmp/fpd_test/captured_swap)
  --timeout SEC    lldb capture timeout in seconds (default: 300)
  -h, --help       Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO_DIR="$2"; shift 2 ;;
    --kbsync) KBSYNC="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --timeout) TIMEOUT_SEC="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

SWAP_PY="${REPO_DIR}/scripts/fairplay/vm_catch_swap.py"
if [ ! -f "$SWAP_PY" ]; then
  echo "ERROR: vm_catch_swap.py not found at $SWAP_PY" >&2
  exit 1
fi
if [ ! -f "$KBSYNC" ]; then
  echo "ERROR: kbsync not found at $KBSYNC" >&2
  exit 1
fi
KB_LEN="$(wc -c < "$KBSYNC" | tr -d ' ')"
if [ "$KB_LEN" != "212" ]; then
  echo "ERROR: expected 212-byte tx=2 kbsync, got $KB_LEN bytes ($KBSYNC)" >&2
  exit 1
fi

MUSIC_PID="$(pgrep -x Music | head -n 1 || true)"
if [ -z "$MUSIC_PID" ]; then
  echo "ERROR: Music.app is not running. Launch Music.app signed into your Apple ID first." >&2
  exit 1
fi

MY_UID="$(id -u)"
MY_GID="$(id -g)"

# Pitfall fix: clear stale files so wildcards only match this run's bags.
sudo rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

PATCHED_SWAP="/tmp/vm_catch_swap_patched.py"
SWAP_PY="$SWAP_PY" PATCHED_SWAP="$PATCHED_SWAP" python3 - <<'PY'
import os
from pathlib import Path

src = Path(os.environ["SWAP_PY"])
s = src.read_text()

s = s.replace(
    "    addr_kb_chk = music_base + 0x3b9163\n",
    "    addr_kb_chk = music_base + 0x3b9163\n    addr_kbs_restore = music_base + 0x5e8c23\n",
    1,
)
s = s.replace(
    "    got_keybag = False\n",
    "    got_keybag = False\n    swapped = False\n    orig_kbs_ptr = 0\n    bp_restore = None\n",
    1,
)

old_kbs = """                                    if rc == 0 and buf_ptr and buf_len >= len(swap_kb):
                                        werr = lldb.SBError()
                                        proc.WriteMemory(buf_ptr, swap_kb, werr)
                                        proc.WriteMemory(rbp - 0x34, struct.pack("<I", len(swap_kb)), werr)
                                        log(args.pid, f"SWAPPED kbsync len={len(swap_kb)} ok={werr.Success()}")
                                        if bp_kbs:
                                            tgt.BreakpointDelete(bp_kbs)
                                            bp_kbs = None
                                            set_hwbp(dbg, tgt, addr_kb_chk, "Music.kb_chk", args.pid)"""

new_kbs = """                                    log(args.pid, f"HIT kbsync_ret rc={rc:#x} buf_ptr={buf_ptr:#x} buf_len={buf_len} swap_len={len(swap_kb)}")
                                    if rc == 0 and buf_ptr:
                                        werr = lldb.SBError()
                                        dst_ptr = buf_ptr
                                        need_restore = False
                                        if buf_len < len(swap_kb):
                                            eo = lldb.SBExpressionOptions()
                                            eo.SetIgnoreBreakpoints(True)
                                            eo.SetTrapExceptions(False)
                                            ev_ptr = fr.EvaluateExpression("(void*)calloc(1, 512)", eo)
                                            new_ptr = ev_ptr.GetValueAsUnsigned() if ev_ptr.IsValid() else 0
                                            log(args.pid, f"ALLOC larger buf new_ptr={new_ptr:#x} err={ev_ptr.GetError()}")
                                            if new_ptr:
                                                orig_kbs_ptr = buf_ptr
                                                dst_ptr = new_ptr
                                                need_restore = True
                                                proc.WriteMemory(rbp - 0x40, struct.pack("<Q", dst_ptr), werr)
                                            else:
                                                dst_ptr = 0
                                        if dst_ptr:
                                            werr1 = lldb.SBError()
                                            werr2 = lldb.SBError()
                                            proc.WriteMemory(dst_ptr, swap_kb, werr1)
                                            proc.WriteMemory(rbp - 0x34, struct.pack("<I", len(swap_kb)), werr2)
                                            ok_sw = bool(werr1.Success() and werr2.Success())
                                            swapped = ok_sw
                                            log(args.pid, f"SWAPPED kbsync dst={dst_ptr:#x} len={len(swap_kb)} ok={ok_sw} need_restore={need_restore}")
                                            if ok_sw and bp_kbs:
                                                tgt.BreakpointDelete(bp_kbs)
                                                bp_kbs = None
                                                if need_restore:
                                                    bp_restore = set_hwbp(dbg, tgt, addr_kbs_restore, "Music.kbs_restore", args.pid)
                                                else:
                                                    set_hwbp(dbg, tgt, addr_kb_chk, "Music.kb_chk", args.pid)
                            elif pc == addr_kbs_restore:
                                rbp = fr.FindRegister("rbp").GetValueAsUnsigned()
                                werr = lldb.SBError()
                                proc.WriteMemory(rbp - 0x40, struct.pack("<Q", orig_kbs_ptr), werr)
                                log(args.pid, f"RESTORED orig_kbs_ptr={orig_kbs_ptr:#x} ok={werr.Success()}")
                                if bp_restore:
                                    tgt.BreakpointDelete(bp_restore)
                                    bp_restore = None
                                set_hwbp(dbg, tgt, addr_kb_chk, "Music.kb_chk", args.pid)"""

assert old_kbs in s, "kbs block not found in vm_catch_swap.py"
s = s.replace(old_kbs, new_kbs, 1)

old_done = "                                got_keybag = True"
new_done = """                                if swapped:
                                    got_keybag = True
                                else:
                                    log(args.pid, "WARNING: keybag arrived WITHOUT kbsync swap - staying attached!")"""
assert old_done in s, "done block not found in vm_catch_swap.py"
s = s.replace(old_done, new_done, 1)

Path(os.environ["PATCHED_SWAP"]).write_text(s)
PY

echo "Attaching to Music PID=$MUSIC_PID (timeout=${TIMEOUT_SEC}s)..."
echo "Once RUNNING (4 HWBPs active) appears, click Account -> Authorizations -> Authorize This Computer..."
sudo /usr/bin/python3 "$PATCHED_SWAP" "$MUSIC_PID" \
  --kbsync "$KBSYNC" \
  --out-dir "$OUT_DIR" \
  --timeout "$TIMEOUT_SEC"

# Pitfall fix: vm_catch_swap.py runs under sudo and writes 0600 root-owned files,
# which blocks scp from pulling them as the normal macOS user.
sudo chown -R "${MY_UID}:${MY_GID}" "$OUT_DIR"
chmod 600 "$OUT_DIR"/*.bin 2>/dev/null || true

DIV="$(ls -1 "$OUT_DIR"/swap_divbag_*.bin 2>/dev/null | tail -n 1 || true)"
KB="$(ls -1 "$OUT_DIR"/swap_keybag_*.bin 2>/dev/null | tail -n 1 || true)"
if [ -z "$DIV" ] || [ -z "$KB" ]; then
  echo "ERROR: missing captured swap_divbag_*.bin or swap_keybag_*.bin in $OUT_DIR" >&2
  exit 1
fi

cp -f "$DIV" "$OUT_DIR/server_div.bin"
cp -f "$KB" "$OUT_DIR/server_kb.bin"
chmod 600 "$OUT_DIR/server_div.bin" "$OUT_DIR/server_kb.bin"
ls -la "$OUT_DIR/server_div.bin" "$OUT_DIR/server_kb.bin"
echo "FAIRPLAY_RELAY_SWAP_OK div=$OUT_DIR/server_div.bin kb=$OUT_DIR/server_kb.bin"
