# FairPlay `credential.bin` One-Time Relay (Intel macOS + iDroid)

App Store downloads delivered by `DownloadDispatch` have `dpInfo` transport wrapping
removed (`dp=0`), **but the app binary itself (`LC_ENCRYPTION_INFO_64`, `cryptid=1`) is
still FairPlay encrypted**. Once your personal 16-byte `credential.bin` is placed in
`/private/var/hakios/fairplay/<8hex_user>_<8hex_key>.cred` (mode `0600`),
`redwood_anisetted` + `redwood_fpdec` automatically decrypt and ad-hoc re-sign both
existing and newly installed apps in-place (preserving entitlements). The credential is
reusable permanently for the same Apple ID selector.

> **Do not commit** any Apple binaries, `.sinf`, `SC Info.sidb`, `kbsync`, `keybag`,
> `credential.bin`, DSID, or MAC address to Git.

## Prerequisites

- An **Intel `x86_64` macOS Sequoia `15.8.3` (`24H241`)** Hackintosh or VM (reference
  offsets in `GIT-LINCC/nx789j-hakios-ios26` match this exact build):
  - SIP temporarily disabled (`csr-active-config` = `fwgAAA==` in OpenCore; restore afterward).
  - `Music.app` signed in to the **same Apple ID** as iDroid.
  - Record the primary NIC MAC (`ifconfig en0 | awk '/ether/{gsub(":",""); print $2}'`,
    12 lowercase hex chars, referred to below as `<EN0_MAC>`).
  - An iOS SDK (`iPhoneOS27.2.sdk` from `xybp888/iOS-SDKs` or full Xcode).
- At least one App Store app already downloaded inside iDroid (so a `.sinf` sample exists
  under `/private/var/containers/Bundle/Application/.../SC_Info/*.sinf`).
- Your numeric Apple ID DSID (`<DSID>`).

## Pitfalls Discovered & Fixes

| # | Symptom | Cause | Fix |
| --- | --- | --- | --- |
| 1 | `iPhoneOS.sdk not found` | Only CommandLineTools installed (no full Xcode), or `theos/sdks` too old (16.5) | Download `iPhoneOS27.2.sdk.zip` from `xybp888/iOS-SDKs` to `/tmp/sdks/` |
| 2 | `PermissionError` or `tapi error: unknown architecture arm64e.x1-ios` | Unpacked `.tbd` files are read-only and list `arm64e.x1-ios`, which older Apple `ld` rejects | `chmod -R u+w` on the SDK and strip `arm64e.x1*` entries (`fairplay-relay-prepare.sh` does this) |
| 3 | `clang: error: no such file or directory: 'CoreFoundation'` | Native Apple `clang` rejects `-Wl,-reexport_framework <fw>` with a space | Pass `-Wl,-reexport_framework,<fw>` with a comma |
| 4 | `XPC API Misuse: Given object not of required type. Given: OS_xpc_error` | Running `fairplayd` standalone via `libikernel.so --scratch` has no `launchd` XPC listener | Interpose `xpc_connection_create_mach_service` (listener flag) + guard `xpc_connection_*` in `libinproc_fpd.dylib` |
| 5 | `Symbol not found: _AuthorizationCopyRights` / `_syslog$DARWIN_EXTSN` | `storedownloadd` / `AMPLibraryAgent` stubs did not reexport `libSystem.B.tbd` or check all 4 frameworks | Rebuild both stubs reexporting `libSystem.B.tbd` + `{CoreFoundation,Foundation,Security,IOKit}` |
| 6 | `FPContextCreate rc=-42404` | `CoreFP_ios.dylib` kept macOS `CoreFoundation.framework/Versions/A/CoreFoundation` path | Rewrite load path with `install_name_tool -change` to `CoreFoundation.framework/CoreFoundation` and re-sign |
| 7 | `cannot load /private/var/tmp/fp_test/e2e_arm64e_wait: errno 2` | On iOS `/tmp` is a symlink to `/private/var/tmp`, not `/private/tmp` | Stage files under `files/root/private/var/tmp/fp_test/` |
| 8 | `Bus error` when launching `e2e_arm64e_wait` | `adb exec-in ... tee` gets `SIGPIPE` because `exec-in` is write-only, truncating binaries | Always transfer binaries with `tar -cf` + `adb exec-in run-as dev.idroid.panel tar -C ... -xf -` |
| 9 | `scp -p 2222` says `No such file or directory` | `scp` uses uppercase **`-P`** for port (`ssh` uses lowercase `-p`) | Use `scp -P 2222` and `ssh -p 2222` |
| 10 | `scp: remote open ".../swap_divbag_001.bin": Permission denied` | `vm_catch_swap.py` runs under `sudo` and creates `0600` root-owned files | Immediately run `sudo chown -R $(id -u):$(id -g)` and copy to `server_div.bin` / `server_kb.bin` (`fairplay-relay-swap.sh` does this) |
| 11 | `e2e_arm64e_wait` exits before `go.flag` arrives | Default 300s `alarm(300)` expires, losing the ephemeral `gctx` session key in RAM | Bump timeout to `600s` (`--timeout 600`) and delete stale `go.flag` before re-running |
| 12 | PowerShell `ps -u $(id -u)` fails / `fp_run` finds nothing | PowerShell evaluates `$(...)` locally, and `ikernel` renames the host process to `e2e_arm64e_wait` | Use `adb shell 'run-as dev.idroid.panel ps -o pid,args -u u0_a334' \| Select-String e2e` |
| 13 | Windows `tar.exe: G=Default: Couldn't visit directory` | Non-system `tar.exe` on `PATH` or missing input files | Verify files exist first and invoke `& "$env:SystemRoot\System32\tar.exe"` |
| 14 | `FPImportDiversityBag rc=-42405` & `FPImportKeybag rc=-42408` (Mach reply `-42053`) | `fairplayd` checks `com.apple.private.fpsd.client` via `SecTaskCopyValueForEntitlement`, which fails on ad-hoc `e2e_arm64e_wait` | Interpose `SecTaskCopyValueForEntitlement` in `libinproc_fpd.dylib` and return `CFRetain(kCFBooleanTrue)` for `com.apple.private.fpsd.client` |
| 15 | `x86_64 Music.app` returns `buf_len=196` (< 212 B `arm64e kbsync`); `calloc` alone crashes at `FPDispose` | Upstream `vm_catch_swap.py` skips swap when `buf_len < 212`, and `Music` frees `[rbp-0x40]` at `0x5e8c23` | `calloc(1, 512)`, swap `212 B`, then restore `orig_kbs_ptr` at `music_base + 0x5e8c23` (`fairplay-relay-swap.sh` does this) |

## Reusable Workflow

### Step 1 — Prepare relay bundle on Intel macOS (once)

```bash
git clone https://github.com/GIT-LINCC/nx789j-hakios-ios26.git ~/nx789j-hakios-ios26
# If full Xcode is not installed:
curl -L "https://github.com/xybp888/iOS-SDKs/releases/download/iOS27.2-SDKs/iPhoneOS27.2.sdk.zip" -o /tmp/iPhoneOS27.2.sdk.zip
mkdir -p /tmp/sdks && unzip -q -o /tmp/iPhoneOS27.2.sdk.zip -d /tmp/sdks

./scripts/fairplay-relay-prepare.sh --timeout 600
```

Expected final line: `FAIRPLAY_RELAY_PREPARE_OK ... tar=/tmp/fp_out.tar ...`.

### Step 2 — Push to iDroid and start `e2e_arm64e_wait` (Window 1)

From Windows PowerShell (replace `<MAC_HOST>`, `<SSH_PORT>`, `<EN0_MAC>`, `<DSID>`):

```powershell
New-Item -ItemType Directory -Force fp_work | Out-Null
scp -P <SSH_PORT> <USER>@<MAC_HOST>:/tmp/fp_out.tar fp_work\fp_out.tar

adb shell "run-as dev.idroid.panel mkdir -p files/root/private/var/tmp/fp_test/CoreFP.framework/Versions/A/Resources 'files/root/private/var/tmp/fp_test/arm64e_enroll/SC Info' files/dev/fp_run"
cmd /c "adb exec-in run-as dev.idroid.panel tar -C files/root/private/var/tmp/fp_test -xf - < fp_work\fp_out.tar"
adb shell "run-as dev.idroid.panel cp files/root/private/var/tmp/fp_test/CoreFP_ios.dylib files/root/private/var/tmp/fp_test/CoreFP.framework/Versions/A/CoreFP"
adb shell "run-as dev.idroid.panel cp files/root/private/var/tmp/fp_test/CoreFP.icxs files/root/private/var/tmp/fp_test/CoreFP.framework/Versions/A/Resources/CoreFP.icxs"
adb shell "run-as dev.idroid.panel chmod 755 files/root/private/var/tmp/fp_test/e2e_arm64e_wait"
adb shell "run-as dev.idroid.panel rm -f files/root/private/var/tmp/fp_test/arm64e_enroll/go.flag files/root/private/var/tmp/fp_test/arm64e_enroll/kb_tx2.bin files/root/private/var/tmp/fp_test/arm64e_enroll/server_div.bin files/root/private/var/tmp/fp_test/arm64e_enroll/server_kb.bin"

$apkPath = ((adb shell "pm path dev.idroid.panel" | Select-Object -First 1).Trim()) -replace '^package:',''
$ik = ($apkPath -replace '/base\.apk$','') + '/lib/arm64/libikernel.so'
adb shell "run-as dev.idroid.panel $ik --root files/root --scratch files/dev/fp_run --panel-port 0 -e DYLD_INSERT_LIBRARIES=/tmp/fp_test/libinproc_fpd.dylib -e FP_FPSD_ROOT=/tmp/fp_test/arm64e_enroll -e FP_MAC_HEX=<EN0_MAC> -e FP_DSID=<DSID> /tmp/fp_test/e2e_arm64e_wait"
```

Wait for `READY_FOR_KEYBAG` and **keep Window 1 open**.

### Step 3 — Swap `kbsync` on macOS and import back into iDroid (Window 2)

1. Pull `kb_tx2.bin` (must be `212` bytes) and copy to macOS:
   ```powershell
   cmd /c "adb exec-out run-as dev.idroid.panel cat files/root/private/var/tmp/fp_test/arm64e_enroll/kb_tx2.bin > fp_work\nx_kb_tx2.bin"
   (Get-Item fp_work\nx_kb_tx2.bin).Length
   ssh -p <SSH_PORT> <USER>@<MAC_HOST> "mkdir -p /tmp/fpd_test"
   scp -P <SSH_PORT> fp_work\nx_kb_tx2.bin <USER>@<MAC_HOST>:/tmp/fpd_test/nx_kb_tx2.bin
   ```

2. On macOS (with `Music.app` open and signed into the same Apple ID):
   ```bash
   ./scripts/fairplay-relay-swap.sh
   ```
   When `RUNNING (4 HWBPs active)...` appears, click **`Account` → `Authorizations` →
   `Authorize This Computer...`** in `Music.app`. Wait for `FAIRPLAY_RELAY_SWAP_OK`.

3. Pull `server_div.bin` + `server_kb.bin` and wake Window 1:
   ```powershell
   scp -P <SSH_PORT> <USER>@<MAC_HOST>:/tmp/fpd_test/captured_swap/server_div.bin fp_work\server_div.bin
   scp -P <SSH_PORT> <USER>@<MAC_HOST>:/tmp/fpd_test/captured_swap/server_kb.bin fp_work\server_kb.bin
   Get-Item fp_work\server_div.bin, fp_work\server_kb.bin | Select-Object Name, Length
   & "$env:SystemRoot\System32\tar.exe" -C fp_work -cf fp_work\resp.tar server_div.bin server_kb.bin
   cmd /c "adb exec-in run-as dev.idroid.panel tar -C files/root/private/var/tmp/fp_test/arm64e_enroll -xf - < fp_work\resp.tar"
   adb shell "run-as dev.idroid.panel touch files/root/private/var/tmp/fp_test/arm64e_enroll/go.flag"
   ```

4. Wait for Window 1 to print `WRITTEN SC Info.sidb: 864 B`, then pull `sc_info.sidb` and a `.sinf` sample:
   ```powershell
   adb shell "run-as dev.idroid.panel cp 'files/root/private/var/tmp/fp_test/arm64e_enroll/SC Info/SC Info.sidb' files/root/private/var/tmp/fp_test/arm64e_enroll/sc_info.sidb"
   cmd /c "adb exec-out run-as dev.idroid.panel cat files/root/private/var/tmp/fp_test/arm64e_enroll/sc_info.sidb > fp_work\sc_info.sidb"
   $sinf = (adb shell "run-as dev.idroid.panel find files/root/private/var/containers/Bundle/Application -maxdepth 4 -name '*.sinf'" | Select-Object -First 1).Trim()
   cmd /c "adb exec-out run-as dev.idroid.panel cat $sinf > fp_work\app.sinf"
   Get-Item fp_work\sc_info.sidb, fp_work\app.sinf | Select-Object Name, Length
   ```

### Step 4 — Recover `credential.bin` and install into iDroid

On any machine with Go `>= 1.26`:

```bash
git clone https://github.com/DrWhax/unfairplay.git
mkdir -p unfairplay/cmd/probe_arm64e
cp ~/nx789j-hakios-ios26/scripts/fairplay/probe_export.go unfairplay/internal/recovery/probe_export.go
cp ~/nx789j-hakios-ios26/scripts/fairplay/probe_arm64e_main.go unfairplay/cmd/probe_arm64e/main.go
cd unfairplay
go run ./cmd/probe_arm64e --sinf /path/to/app.sinf --sidb /path/to/sc_info.sidb --mac <EN0_MAC> --out credential.bin
```

Install the resulting 16-byte `credential.bin` using the printed selector
(`<8hex_user>:<8hex_key>` with `:` replaced by `_`):

```powershell
& "$env:SystemRoot\System32\tar.exe" -C fp_work -cf fp_work\cred.tar <8hex_user>_<8hex_key>.cred
cmd /c "adb exec-in run-as dev.idroid.panel tar -C files/root/private/var/hakios/fairplay -xf - < fp_work\cred.tar"
adb shell "run-as dev.idroid.panel chmod 600 files/root/private/var/hakios/fairplay/<8hex_user>_<8hex_key>.cred"
```

`redwood_anisetted` watches `/private/var/hakios/fairplay/` via `kqueue`, sets
`.rw_fpdec_armed`, and automatically decrypts and re-signs installed apps. Clean up
`files/root/private/var/tmp/fp_test`, `/tmp/fpd_test`, `/tmp/fp_out*`, and re-enable SIP
on the macOS host once finished.
