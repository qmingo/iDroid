# iCloud（文件）与 App Store 排查进度与问题梳理

日期：2026-12-17  
分支：`feat/icloud-appstore-port`（PR #1，已合并上游 `upstream/main` `e8f8d3c`）

---

## 一、当前代码提交进度

| 提交 | 说明 | 状态 |
| --- | --- | --- |
| `030b71c` | 合并上游 `upstream/main`（`17a04c8`）到 `feat/icloud-appstore-port` | 已合并 |
| `defcd72` | 修复 `O_PATH` fd 属性/锁、FileProvider 相关兼容及 `sapd` / 商店诊断基线 | 已推送 |
| `38bd5a6` | [`tools/sapd/src/httpc.rs`](../tools/sapd/src/httpc.rs)：支持 HTTP/1.1 `Transfer-Encoding: chunked` 解码 | 已验证（商店页加载恢复） |
| `fb6be8a` | [`kernel/bsd_misc.cpp`](../kernel/bsd_misc.cpp)、[`guest/store/`](../guest/store/)：默认关闭自动物化与补全 CloudDocs FileProvider 匹配 | 已验证（扩展已接入） |
| `6ebc595` | [`guest/store/`](../guest/store/)：在 `authed buyProduct` 与 fallback 优先注入最新 payment-sheet PET | 已构建 `50025789230`（实机仍复弹确认框，已查明） |
| `f091220` | [`kernel/ipc.cpp`](../kernel/ipc.cpp)、[`kernel/bsd_misc.cpp`](../kernel/bsd_misc.cpp)、[`kernel/mig.cpp`](../kernel/mig.cpp)：按 XNU `AUTO_REDEEM` 语义在收包时重置跨 persona voucher | 已合并（`50032195146` 暴露锁序死锁，见 `213dbee`） |
| `19fb0c1` / `670b7eb` | [`guest/store/inject_store26.m`](../guest/store/inject_store26.m)、[`guest/store/store_logic.h`](../guest/store/store_logic.h)：保留 Round-2 新轮换 `X-Token`、同步 `storeGuid` 的 `kbsync`，并为 `NativeBuyFallback` 补齐 Anisette 头、候选 token 轮询与无签名 `MZFinance` | 已合并（待新包实测） |
| `213dbee` | [`kernel/proc.cpp`](../kernel/proc.cpp)、[`kernel/bsd_misc.cpp`](../kernel/bsd_misc.cpp)、[`kernel/ipc.cpp`](../kernel/ipc.cpp)：引入无锁 `proc::self_persona()` 并把 `posix_spawn` 的 `ipc::kobject_of` 移出 `proc::g->lock`，消除 `proc/ipc` 锁序死锁（解决 `50032195146` 卡开机） | 已通过 `build.sh` 与宿主测试 |
| `b7252f4` / `5fa00b9` | 合并上游 [`tiann/iDroid`](https://github.com/tiann/iDroid) `main`（`e8f8d3c`，+37 commits），修复 [`tools/fwprep/launchd.go`](../tools/fwprep/launchd.go) `ownJobsStamp` 漏计 `redwood_anisetted`、[`SettingsActivity.java`](../app/src/dev/idroid/panel/SettingsActivity.java) `Dialogs.Modal` 迁移与 `corespotlightservice` 冲突 | 已实机验证（`50075558298` 可进系统且 iCloud 云盘正常新建/列出文件夹） |
| 待推送提交 | **1. App Store `cs=0` 与 UTF-8 诊断修复**（[`guest/store/inject_store26.m`](../guest/store/inject_store26.m)、[`guest/store/redwood_anisetted.mm`](../guest/store/redwood_anisetted.mm)、[`guest/store/store_logic.h`](../guest/store/store_logic.h)、[`tests/host/storetest.cpp`](../tests/host/storetest.cpp)）：保留 UTF-8 `customerMessage` 日志，对齐 `Configurator/2.18`（`me.majd.ipatool`、无 Anisette/签名头、`MZFinance_cfgClean`/`MZFinance_mac`）及内存级 `POST /store/cfg_auth` + `GET /store/cfg_session`（`SapPlatform::macos`、`cs=0` `MZFinance` 认证与 `fetchSongsAfterLicense`）；**2. Adreno GPU 黑按钮修复**（[`gpu/patches/metal2vulkan/Runtime-keep-Adreno-sampled-target-layout-full-pass-.patch`](../gpu/patches/metal2vulkan/Runtime-keep-Adreno-sampled-target-layout-full-pass-.patch)）：在 `adreno_two_subpasses` 设备上保持被采样色彩目标与 `RGB10A8_2P_XR10` alpha 平面在 `SHADER_READ_ONLY_OPTIMAL`（确保 UBWC 正常切换与刷新）、保持 pass 起始屏障全阶段同步（`Reach::Commands`）、恢复 `pass.discard.colors == 0` 才延迟 `own_inputs`，并修复计算调度 `writes_unbound`/`declared` 未失效 `shadow_clean` 的问题 | 本地全量编译与单测通过 |

### 本地已通过的验证

- `tools/fwprep`：`tools/fwprep/with-apfs.sh test ./...` -> `idroid/tools/fwprep` 与 `idroid/tools/fwprep/aea` 全部通过。
- `tools/sapd`：`(cd tools/sapd && cargo test)` -> 26 passed, 0 failed, 3 ignored。
- `ikernel` 与宿主单元测试：`scripts/build.sh`、`tests/host/storetest.cpp`（ASan + UBSan）、`scripts/test-host.sh build` -> 全部通过（`storetest: all ok`、`triagelogtest: all ok`）。
- GPU 运行时补丁：`scripts/gpu-sources.sh save metal2vulkan` 与 `scripts/gpu-sources.sh reims-vgpu metal2vulkan` 一致、`cargo check -p metal2vulkan-runtime --tests` 通过、`cargo test -p metal2vulkan-runtime --lib` 326 passed（仅存上游既有 `tests::one_path` 对 `device.rs`/`render.rs` 的预设失败）。

---

## 五（新增）`store_summary_pet.txt` 复盘：App Store `6ebc595` 复弹购买确认框根因与修复

基于 `store_summary_pet.txt` 与苹果 Store 协议对照分析，定位出 `6ebc595` 仍返回 `dialog kind=authorization` 及 `NativeBuyFallback` 返回 `fail=2002` 的三重原因：

1. **误覆盖 `appstored` 自己刚拿到的新 `X-Token`**：
   - `MZPurchaseDaap` 日志确认账号表里旧 `sec_tok`（`47145c`）已失效并返回 `ams_http=401`。
   - 用户输入密码确认后，`AMSPaymentSheetResult` 返回 `pet_h=7d258a`，同时 `appstored` 自己已为 Round-2 `MZBuy/buyProduct` 轮换出新 token（`orig=e39e55`）。
   - 旧逻辑无条件把 `orig=e39e55` 替换成了 `pet=7d258a`（`inj_pet=1`），并在 `NativeBuyFallback` 里因为 `origXtok == pet` 跳过了新 token，转而使用 `rw_dd_resolve_secure_token` 里仍然过期的 `[acct ams_secureToken]`（`47145c` = `sec_tok`），导致 3 次 fallback 全发过期 token（`fail=2002`）。
2. **`NativeBuyFallback` 缺少 Anisette 请求头**：
   - 此前 `NativeBuyFallback` 的 `hCfg` 未携带 `X-Apple-AMD*`、`X-Apple-MD*` 与 `X-Apple-I-MD*`（日志里主请求有 `amd=1 md=1`），且缺少 `origPage` / `origPageLocation` / `price=0`；现在统一复制主请求并叠加三通道 Anisette 头，同时在 `MZFinance` 按 `pre_orig -> req_xtok -> ps_pet -> sec_tok` 顺序去重轮询，并增加不带 `?guid=` / 不签名的 `MZFinance_noSig` 兜底。
3. **`storeGuid` 重写时同步重算 `kbsync`**：
   - 在 `hook_sess_create` 把 `bd[@"guid"]` 从 `deviceGUID` 改为 12 位 hex `storeGuid` 时，同步用 `storeGuid` 重新拉取 `bd[@"kbsync"]`，保证 `guid` 与 `kbsync` 一致。

---

## 二、问题 1：App Store 卡在“正在加载” / “无法连接，无法加载页面，请重试”

### 1. 已定位并修复的原因（`38bd5a6`，上一版测试 APK 尚未包含）

实机 `sapd.log`、`store_console.log` 与 `appstore_diag.log` 显示：

1. `sapd` 访问 `https://s.mzstatic.com/sap/setupCert.plist` 时，旧版 [`httpc.rs`](../tools/sapd/src/httpc.rs) 报错：
   `chunked responses are not supported (Apple answers with Content-Length)`。
2. 由于 `setupCert.plist` 拉取失败，`sapd` 预热无法完成，`appstored` 与 `accountsd` 每次请求签名均收到 `sapd /sign async unavailable (http=503)`。
3. 签名缺失（`sig=0(inj=0)`）导致 `MZPurchaseDaap`（`/iap/databases/201/update`、`/purchase/databases/101/update`）返回服务端 HTTP `500`（`AMSErrorDomain:301`）。

提交 `38bd5a6` 已为 `httpc.rs` 补全 HTTP/1.1 `Transfer-Encoding: chunked` 解码（含 chunk size、extensions、trailer 与单元测试），待本次推送构建出新 APK 后实机验证。

### 2. 待在新 APK 上继续排查的点

实机日志里同时存在账号/会话层错误：

- `accountsd`：`auth_native select mode=mac-pet raw=mac-pet errno=2`
- `appstored`：`AMSAuth[0] done ... active_acct=1 active_dsid=10000000001 err=AMSErrorDomain:100`
- `amsengagementd`：`sf-api-token-service.itunes.apple.com/apiToken -> http=401`（`AMSErrorDomain:301`）、`amp-api.media.apple.com/v1/engagement/hk/engagement-data -> http=403`（`AMSErrorDomain:306`）

**判断**：`sapd` 预热失败会连带影响部分请求签名，但也可能存在合并上游或容器/账号状态变化导致的认证票据失效（`errno=2` / `mac-pet` 缺失）。需先使用包含 `38bd5a6` 的新 APK 实机跑一轮 `sapd.log` + `store_console.log`，确认 `sapd` 是否恢复 `200` 正常出签，以及页面“无法连接”是否随之消失或仍需单独处理登录态/网络请求。

---

## 三、问题 2：“文件 -> iCloud 云盘”无法显示内容

### 1. 已修复部分（`fb6be8a`，上一版测试 APK 尚未包含）

1. **`bird` 启动断言失败**：`bird` 要求进程默认的 `getiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_PROCESS)` 等于 `IOPOL_MATERIALIZE_DATALESS_FILES_OFF` (`1`)。此前 `ikernel` 未设该默认策略，现已在 [`kernel/bsd_misc.cpp`](../kernel/bsd_misc.cpp) 的 `B_iopolicysys` 中对未设置的状态默认返回 `1`，并在 [`tests/guest/bootfixes.c`](../tests/guest/bootfixes.c) 补充回归检查。
2. **FileProvider 扩展进程名未命中注入白名单**：实际扩展二进制名为 `com.apple.CloudDocs.iCloudDriveFileProvider`，此前 [`guest/store/idroid-inject.conf`](../guest/store/idroid-inject.conf) 与 [`guest/store/store_logic.h`](../guest/store/store_logic.h) 仅匹配 `iCloudDriveFileProvider`，已补齐精确匹配。

### 2. 当前核心阻塞（已精确定位触发链路，待补抓 `usermanagerd` 启动溯源后修复）

根据实机完整系统调用与 Mach IPC 抓包（`fp_ext_summary.txt`、`fp_pid238_detail.txt`、`fp_7003_detail.txt`、`fp_voucher_200.txt`、`fp_237_ports.txt`、`fp_237_vouchers.txt`、`rb_persona_trace.txt`），`fileproviderd` 与 `com.apple.CloudDocs.iCloudDriveFileProvider` 崩溃循环的完整链路已确认如下：

1. **崩溃表象**：
   - `com.apple.CloudDocs.iCloudDriveFileProvider[238:7003]` 打印：
     `[ERROR] Non matching personas for the extension <FPXExtensionContext:... domain:(null)> (FEEDEEEE-DDDD-CCCC-BBBB-5555000001F5, expect FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5)`
     随后 `exit(1)`（`status 0x100`）。
   - `fileproviderd[237]` 收到 `NSFileProviderInternalErrorDomain Code=18`，打印：
     `Exiting fileproviderd because personas seem to have changed since it started`
     并退出重启，形成死循环。
2. **底层 persona ID 冲突（`200` vs `1000`）**：
   - `ikernel` 在 [`kernel/bsd_misc.cpp`](../kernel/bsd_misc.cpp) 中初始化了 personal persona `1000`（`PERSONA_DEFAULT=5`，UUID `FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5`）和 `1001`（`systemproxy`）；[`proc::persona_of_pid`](../kernel/proc.cpp) 对未显式指定 persona 的进程默认返回 `1000`。
   - 但在实际运行时，系统中同时存在内核 ID **`200`（`0xc8`）** 对应 UUID **`FEEDEEEE-DDDD-CCCC-BBBB-5555000001F5`**：
     - `usermanagerd` 日志显示其为 `PID 73` 采纳了 `FEEDEEEE-DDDD-CCCC-BBBB-5555000001F5 (200)`，并且多个守护进程（`pid 81`、`217`、`230`、`233`）调用 `replacePersonaMachPortVoucher` 时 `usermanagerd` 均记录来访携带 `voucher persona 200`。
     - `fileproviderd[237]` 自身通过 `kBankCreate` 和 `usermanagerd` 换取的 voucher（`0x5803`、`0x5f03`、`0xa003`）查询 `BANK_PERSONA_ID` 均为 `1000`（`0xe8 0x03`），但它同时经由外部 XPC 消息（`0x9f03`、`0x2703`）及 workloop 线程（`[6973]` 对 `0x3d03` 调用 `bsdthread_ctl(0x100, 0, 0x3d03, 0x2)`）采纳并持有了 `BANK_PERSONA_ID = 200`（`0xc8`）的 Mach voucher（`runningboardd` 同样同时收到 `200` 与 `1000` 两类 voucher）。
   - `fileproviderd[237]` 调用 `beginRequestWithDomain:alternateContentsDictionary:...` 请求 `com.apple.CloudDocs.iCloudDriveFileProvider[238]` 时，该 `BSNSXPCMessage` 的 Mach 消息头携带了 `msgh_voucher_port = 0x3d03`。
   - 扩展进程 `[238:7003]` 通过 `persona(0x6)`（`PIDINFO`）拿到自身进程的 `1000`（`...0000000001F5`），又通过 `MIG_mach_voucher_attr_command`（`5403`，`BANK_PERSONA_ID = 3`）查询收到的 `0x3d03` 得到 **`200`**（`c8 00 00 00`，映射为 `...5555000001F5`），两者不一致导致直接退出。

### 3. 基于 `um_persona_summary.txt` 的根因确认与 XNU 语义修复（待推新 APK 实测）

`um_persona_summary.txt` 与 `rb_persona_trace.txt` 联合确认了“为什么会出现 `persona 200` 传入 `fileproviderd`”：

1. 启动早期 `usermanagerd[12]` 在查询 `99`/`199`/`100`/`200` 返回 `ESRCH` 后，分配了系统代理解算 persona `200`（`PERSONA_SYSTEM_PROXY = 6`，UUID `FEEDEEEE-DDDD-CCCC-BBBB-5555000001F5`）；随后 `launchd` 将部分系统/用户代理进程生成到 `200` 中，使其通过 `kBankCreate` 带出 `persona = 200` 的 Mach voucher（在任何 `kModifyPersona(200)` 之前即大量出现）。
2. 而 `fileproviderd[237]` 与扩展 `com.apple.CloudDocs.iCloudDriveFileProvider[238]` 运行在 personal default persona `1000`（`PERSONA_DEFAULT = 5`，UUID `FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5`）。
3. 核对苹果开源 XNU [`osfmk/ipc/ipc_voucher.c`](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/ipc/ipc_voucher.c)（`ipc_voucher_receive_postprocessing`）与 [`osfmk/bank/bank.c`](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/bank/bank.c)（`MACH_VOUCHER_ATTR_AUTO_REDEEM`、`bank_task_can_adopt_persona`、`bank_task_is_persona_adoption_allowed`）：
   - 进程在 `MACH_RCV_VOUCHER` 收包时，XNU 会以接收方身份执行 `AUTO_REDEEM`；只有 `PERSONA_SYSTEM (4)` 或 `PERSONA_SYSTEM_PROXY (6)` 允许跨 persona 采纳，`PERSONA_DEFAULT (5)` 不允许采纳其他 persona，**XNU 会自动把收到消息携带的 `200` voucher 重置为接收方自身的 `1000` voucher**。
   - 同时 `BANK_PERSONA_ADOPT_ANY (4)` 对 `PERSONA_DEFAULT (5)` 应返回 `0`（仅系统/系统代理及未分配 persona 的 root 守护进程返回 `1`）。
4. 此前 `ikernel` 在 [`kernel/ipc.cpp`](../kernel/ipc.cpp) 的 `prepare_copyout_msg` 中直接透传了发送方 `200` voucher，且 [`kernel/mig.cpp`](../kernel/mig.cpp) 对 `BANK_PERSONA_ADOPT_ANY` 恒返回 `1`，导致 `[237]` / `[238]` 收到未经 `AUTO_REDEEM` 转换的 `200` voucher 并触发 `Non matching personas` / `Code=18`。

现已在 [`kernel/bsd_misc.cpp`](../kernel/bsd_misc.cpp)、[`kernel/ipc.cpp`](../kernel/ipc.cpp)、[`kernel/mig.cpp`](../kernel/mig.cpp)、[`kernel/proc.cpp`](../kernel/proc.cpp)、[`kernel/proc.h`](../kernel/proc.h)、[`kernel/trap.h`](../kernel/trap.h) 中按 XNU `AUTO_REDEEM` 与 `BANK_PERSONA_ADOPT_ANY` 语义完成干净修复，并在 [`tests/host/msgtest.cpp`](../tests/host/msgtest.cpp) 补充了跨 persona 自动兑换测试；`scripts/build.sh` 与 `scripts/test-host.sh build` 已通过。

---

## 四、实机验证与日志导出（商店持续复弹购买确认框 + iCloud 验证）

> [!NOTE]
> 配置 `files/ikernel.args` 时请注意：[Kernel.java](../app/src/dev/idroid/panel/Kernel.java) 按行读取 `files/ikernel.args`，每一非空行就是一个独立的 `argv` 参数（标志与值必须拆成两行）；在 PowerShell 中传给 `adb shell` 建议用 here-string 配合 `tee`，避免引号/转义错乱；同时不要在 `--only` 中包含 `launchd` 配合 `--guest-env OS_ACTIVITY_DT_MODE=1`。

### 1. 导出商店（`buyProduct` 转圈后复弹购买确认框）最新日志

无需启用 `ikernel.args`，保持默认即可：

```powershell
adb shell "run-as dev.idroid.panel rm -f files/ikernel.args"
New-Item -ItemType Directory -Force idroid_logs | Out-Null
adb shell "run-as dev.idroid.panel cat files/sapd.log" | Set-Content idroid_logs\sapd.log -Encoding utf8
adb shell "run-as dev.idroid.panel cat files/root/private/var/tmp/store_console.log" | Set-Content idroid_logs\store_console.log -Encoding utf8
adb shell "run-as dev.idroid.panel cat files/root/private/var/tmp/appstore_diag.log" | Set-Content idroid_logs\appstore_diag.log -Encoding utf8
@(
  "=== sapd.log ==="
  (Get-Content idroid_logs\sapd.log -Tail 80 -ErrorAction SilentlyContinue)
  "=== store_console.log ==="
  (Get-Content idroid_logs\store_console.log -Tail 120 -ErrorAction SilentlyContinue)
  "=== appstore_diag.log ==="
  (Get-Content idroid_logs\appstore_diag.log -Tail 160 -ErrorAction SilentlyContinue)
) | Set-Content idroid_logs\store_summary_pet.txt -Encoding utf8
```

### 2. 抓包定位 `usermanagerd` 创建/使用 persona `200`（若 iCloud 仍报 `Non matching personas`）

```powershell
@'
--log
trap,load,missing
--only
usermanagerd,fileproviderd,runningboardd
--guest-env
OS_ACTIVITY_DT_MODE=1
'@ -replace "`r","" | adb shell "run-as dev.idroid.panel tee files/ikernel.args"
```

验证文件内容应为逐行 6 行（不要出现粘连的 `n`）：

```powershell
adb shell "run-as dev.idroid.panel cat files/ikernel.args"
```

重启动进入桌面并点一次“文件 -> iCloud 云盘”后拉取 `ikernel.log` 并提取核心行上传：

```powershell
adb shell "run-as dev.idroid.panel cat files/ikernel.log" | Set-Content idroid_logs\um_trace.log -Encoding utf8
@(
  "=== persona / voucher / posix_spawn in usermanagerd ==="
  (Select-String -Path idroid_logs\um_trace.log -Pattern 'persona|host_create_mach_voucher|5555000001F5|0000000001F5|replacePersonaMachPortVoucher|Adopting persona|persona alloc|200|c8 00 00 00' | Select-Object -First 300 | ForEach-Object { $_.Line })
) | Set-Content idroid_logs\um_persona_summary.txt -Encoding utf8
```

测完记得清理 `files/ikernel.args` 以恢复正常性能：

```powershell
adb shell "run-as dev.idroid.panel rm -f files/ikernel.args"
```
