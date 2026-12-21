# K90 Pro Max 澎湃OS4 免解锁临时 root —— 可行性与执行手册

**当前状态：已落地。** 在 BL 上锁、不解锁、不写任何只读分区的前提下拿到了
`uid=0` + KernelSU LKM，并对普通应用隐藏。硬重启后 root 消失（只活在内存里），
重跑一条 `bash arm.sh` 即可回到这个状态。

| KernelSU 主页 | 隐藏效果（Ruru v1.1.1） |
|---|---|
| ![KernelSU](docs/img/ksu-home.png) | ![Ruru](docs/img/ruru-clean.png) |

上图是本机 2026-12-22 02:03 的实拍（KernelSU 3.3.2 / 32767-7）：管理器显示「工作中 [越狱模式] LKM」，内核
`6.12.69-android16-6-g43b5ab7e247d`，SELinux 强制执行为开启；右侧检测器除「开发者选项 /
USB 调试」两项（adb 本身带来的）之外全绿。截图对应的版本、命令与踩坑记录见第七、八节。

## 从这里开始

| 要做的事 | 去哪 |
|---|---|
| 现在就复现一遍 | `bash arm.sh`（第七节有完整命令和验收判据） |
| 把这件事交给另一个 AI | [`AI-ROOT-GUIDE.md`](AI-ROOT-GUIDE.md)，含可直接粘贴的提示词 |
| 搞清为什么走这条路 | 第一~三节（五条路径矩阵、已排除的 12 条、备选阶梯） |
| 查模块冲突 | 第八节（11 个模块该开还是该关） |
| 看目录结构 | 第九节 |

## 最终结果（2026-11-18 21:28 实测，第一条链）

> 这是 11-18 的第一条链：`e98260 --target cred`，只改 `cred->uid`，`CapEff=0`、SELinux Unconfined 但
> 无 capability，装不了模块。11-19 之后已换成第七节的 `timer2 fake`（fake cred + full caps →
> `ksud late-load`），本节保留作过程记录。

**临时 root 达成。** 通过 `com.k90.root`（绪山真寻一键root-k90PM）内置的 CVE-2026-98260
利用链，改了参数后成功：

```
== root proof ==
uid=0(root) gid=0(root) groups=0(root),1004(input),1007(log),1011(adb),...
== selinux ==
Permissive
== caps ==
CapPrm: 0000000000000000   CapEff: 0000000000000000   CapBnd: 00000000008000c0
== daemon ==
23257  1  0  su_min           ← PPID=1，已被 init 收养，脱离 adb 会话
== blockdev read ==
8192 bytes copied                ← uid 0 是块设备 owner，无需 cap 即可读写分区
== data/system ==
166
```

常驻通道：`/dev/su_min --sock /dev/.k90d2 --cmd '<任意命令>'`

**唯一关键参数：`--pcp-prime 65536`（原版 8192）。**
原版失败在 `[pcp] target order-1 page=... release_cpu=1 drained=0`。Linux 的 per-CPU
page list 只管理 order-0 单页，目标 slab 是 order-1，释放后不进 pcp，所以用
`kmem:mm_page_pcpu_drain` 观测恒为 0，8192 的挤压量对 order-1 完全无效。提到 65536 后
perf 才能 `EXACT HIT`。

**已知边界（必须知道）**：`CapEff=0`。利用链只改 `cred->uid/gid`，不设 capability。
后果：能读写 root 属主文件和块设备、能读 `/data/system`，但 **mount / ptrace /
kill 其他 uid / 加载内核模块 全部不行**。`ctl.*` 属性只能由 init(pid=1) 写，
所以**无法主动触发软重启**；`su_min` 的 PPID=1 结构保证它能活过 framework 重启，
但触发动作得靠外部。

`ksud late-load` 返回 0 但模块未加载（`grep -c kernelsu /proc/modules` = 0），
因为 `init_module` 需要 `CAP_SYS_MODULE`——死锁：要 cap 得先加载模块，加载模块又要 cap。

---

目标机实测（2026-11-18，`adb` 直连）：

| 项 | 值 |
|---|---|
| 机型 | Redmi K90 Pro Max `25102RKBEC` / `myron` |
| 平台 | Snapdragon 8 Elite Gen 5，`SM8850`，`canoe` |
| 系统 | HyperOS 4.0，Android 17 (SDK 37)，`OS4.0.6.0.XPMCNXM` |
| 构建 | `CP2A.260605.016`，`user` / `release-keys` |
| 内核 | `6.12.69-android16-6-GKI`，编译于 2026-09-08 |
| 安全补丁 | **2026-10-01** |
| Bootloader | `flash.locked=1`，`verifiedbootstate=green`，`veritymode=enforcing` |
| 运行身份 | `uid=2000(shell)` `u:r:shell:s0`，SELinux `Enforcing`，`CapEff=0` |
| 内核加固分 | **10/10**（CFI + SCS + init_on_alloc + freelist 加固 + KASAN + BUG_ON_DATA_CORRUPTION 全开） |
| 存储 | `/` `/system` `/vendor` `/product` 全 erofs 只读；`/data` f2fs rw |
| 攻击面 | 系统应用 364，binder 服务 537（小米私有 105），`/data/local/tmp` 可执行 |

一句话结论：**这台机器上「内核漏洞」这条路的期望成功率在 1~3%，而「ADB 权限阶梯」这条路是 100%。**
能不能拿到真 root，不取决于代码写得好不好，取决于世界上有没有人放出匹配 `6.12.69 + 2026-10 补丁 + CFI/SCS` 的利用链。这是情报问题，不是工程问题。

> 2026-12-01 更新：这条情报在 11-19 落地了。`CVE-2026-98260` 的 `timer fake` 链在本机实测跑通，
> 现在的实际状态是「已拿到 `uid=0` + KernelSU LKM」，不再是概率问题。详见第七节。

---

## 零、本轮实测结果（2026-11-18，NDK r27c 编译，真机执行）

### surface_probe 输出（22 个入口，4 个可达）

```
-- 内存管理 / 堆 --
  [ EACCES] io_uring_setup
  [ EPERM ] userfaultfd              竞态窗口制造器
  [ EINVAL] unshare(CLONE_NEWUSER)   userns 被 sysctl 关掉
  [ OK   ] memfd_create             堆喷载体

-- BPF / 跟踪 --
  [ EACCES] bpf(BPF_MAP_CREATE)
  [ EACCES] perf_event_open          paranoid=-1 但 SELinux 挡

-- 网络栈 --
  [ EACCES] netlink NETLINK_NETFILTER   nftables 入口
  [ OK   ] netlink NETLINK_ROUTE
  [ EACCES] socket AF_PACKET
  [ E93   ] socket AF_INET SOCK_RAW
  [ EACCES] socket AF_VSOCK

-- 设备节点 --
  [ OK   ] /dev/binder               binder 协议 v8
  [ OK   ] /dev/kgsl-3d0             crw-rw-rw- system:system
  [ EACCES] /dev/ashmem
  [ EACCES] /dev/dma_heap/system
  [ ENOENT] /dev/ion
  [ EACCES] /dev/fuse
  [ EACCES] /dev/vhost-vsock

-- 系统调用面 --
  [ EACCES] openat2
  [ ENOSYS] msgget(IPC_PRIVATE)      内核未编入 SysV IPC
  [ ENOSYS] shmget(IPC_PRIVATE)
  [ EACCES] add_key(user)

结论: 4/22 个入口可达
```

**判读**：通用内核攻击面（io_uring / userfaultfd / userns / bpf / perf / nftables / AF_PACKET）
被 SELinux 逐个关死。剩两个口子：`/dev/kgsl-3d0`（Adreno 840 v2，0666，任何 uid 可 ioctl）
和 `/dev/binder`（v8）。这两个是整个内核里唯一对 uid 2000 开放的子系统。

### 已排除的四条路（都是实测，不是推测）

| 路径 | 实测动作 | 结果 | 封堵点 |
|---|---|---|---|
| tracefs kprobe 任意读 | `echo 'p:zz_read do_sys_open dfd=%x0' >> kprobe_events` | **注册成功** | `events/kprobes/zz_read/enable` 是 `-rw-r-----`，组无写权；`set_event`、`events/enable` 全部 EACCES。能挂探针不能启用 → 拿不到 trace 输出 → 读不到内核指针 |
| binder → root 守护 | `service call installd/vold/netd/zygote 1` | `Service does not exist` | servicemanager 的 `service_manager` 查找规则把 root 守护对 shell 隐藏，连名字都看不到 |
| binder → framework | `service call package/activity/MiuiInit 1` | 返回真实 Parcel | 能调，但对面是 system_server（uid 1000），上限就是 system uid，不是 root |
| `adb root` | `adb root` | `adbd cannot run as root in production builds` | `ro.debuggable=0`，编译期硬约束 |

补充实测：块设备不可读（`dd if=/dev/block/by-name/vendor_boot_a` 返回 0 字节），
`/data/misc` `/data/system` `/data/vendor` `/metadata` 全部不可写。
所以离线逆向 kgsl 也拿不到镜像，只能从官方 ROM 包里取。

### 当时的卡点（2026-12-01 已绕过，保留作分析记录）

11-18 的判断是：要拿到 uid 0，只剩两条路，都要求「Adreno 840 / binder v8 驱动的未修复 LPE」：

1. **kgsl**（Adreno 840 v2）—— 高通 GPU 驱动是历史上 CVE 最密集的子系统，但在
   `6.12.69 + 2026-09-08 编译 + 2026-10 补丁` 这个组合上，公开 PoC 为 0。
   自研需要：官方 ROM 提取 vendor_boot → 反汇编 kgsl → 找 UAF → 写 PoC → 过 CFI/SCS →
   过 `init_on_alloc` 布局。按单人投入估，**数周量级**。
2. **binder v8 驱动** —— 同理，且 binder 驱动被 Google 常年加固，近几年没有可用的公开链。

这两条路的失败模式都是 `BUG_ON_DATA_CORRUPTION` → panic → 硬重启。

**结论修正**：真正的突破口不是 kgsl 也不是 binder，而是 **POSIX CPU timer 的 UAF
（CVE-2026-98260）**——它不在 11-18 那份攻击面表里，因为 `surface_probe` 只测了
`open/socket/syscall` 入口，而这条链走的是 `timer_create + 进程 fork` 的纯逻辑路径。
11-19 用公开 PoC 的 `timer fake` 命中，详见第七节。

### 0.1 第二轮穷举（又排掉 8 条，全部有实测证据）

| # | 尝试 | 实测结果 | 封堵来源 |
|---|---|---|---|
| 1 | `kgsl` 标准 ABI（`DEVICE_ID` / `GETPROPERTY` / `GPUOBJ_ALLOC`） | open OK，ioctl 分别 `ENODEV` / `EINVAL` / `ENOTTY` | 驱动内部：kgsl 已退化为兼容层，显示主路径移到 DRM |
| 2 | `MSM DRM`（`/dev/dri/card0`、`renderD128`） | 两个节点都是 `crw-rw-rw-`，但 open 直接 `EACCES` | SELinux `graphics_device` 域不允许 shell 打开 |
| 3 | init 属性触发器 → `chmod 777` | `debug.modem.mcrash_history_chmod=777` 可写，init 会以 root 执行 `chmod 777 /data/vendor/ramdump/mcrash_history` | 目标路径固定；父目录 `/data/vendor` 是 `drwxrwx--x root root`，other 只有 `--x`，无法塞符号链接 |
| 4 | init 属性触发器 → `start <service>` | `debug.mtb.start_modem_crash=yes` → `start mtb_start_modem_crash`；`debug.radio.debug_diag_start=1` → `start exec-debug-diag` | 前者跑 `/vendor/bin/mtb` 参数全固定；后者 service 定义是 `user shell` 不是 root |
| 5 | rc 里指向 `/data` 的可执行 service | 扫 4 个 init 目录全部 rc，`/data/` 只出现在 `mkdir`/`chmod`/`-o` 日志参数里 | 没有任何 service 的 path 落在 `/data` |
| 6 | `cmd` 调小米私有服务 | `MiuiInit`/`HyperPackageManager`/`MiuiBackup`/`MiuiCarService` 全部 `No shell command implementation` | 只有 `ProcessManager pl PACKAGENAME` 可用，无提权价值 |
| 7 | `sm` 走 vold | `sm list-volumes all` 成功返回卷列表 | vold 是 root 进程，但 `sm mount`/`format` 需要 `MOUNT_FORMAT_FILESYSTEMS`，且试错会动 `/data` 挂载，直接导致必须重启 |
| 8 | debuggable 应用 → `am instrument` 提权 | 扫出 3 个：`bin.mt.termex`、`com.ksuroot.app`、`io.legado.app.c` | 全是普通应用 uid（`u0_aXXX`），没有 `sharedUserId=android.uid.system` |

`logcat` 里的 avc 证据（确认封堵来自 SELinux，不是参数写错）：

```
avc: denied { create } anonclass=[io_uring] scontext=u:r:shell:s0
     tcontext=u:object_r:shell_block_io_uring:s0 tclass=anon_inode
avc: denied { kernel } scontext=u:r:shell:s0 tclass=perf_event
avc: denied { read } name="kgsl" dev="sysfs" tcontext=u:object_r:vendor_sysfs_kgsl:s0
```

注意 `shell_block_io_uring` 这个类型名 —— 是专门为封 shell 域 io_uring 建的类型，说明这套策略是针对性写的，
不是默认规则。而 kgsl 的 ioctl 失败**没有** avc，是驱动自己返回 `ENODEV`，说明连驱动层都做了
非特权 uid 的拒绝。

---

## 一、五条路径的可行性矩阵

| # | 路径 | 机制 | 前置条件 | 成功率 | 违反「不重启」的风险 |
|---|---|---|---|---|---|
| P0 | ADB 权限阶梯 | uid 2000 + shell 域，用 `pm`/`appops`/`settings`/`cmd` 把权限拉满 | 开发者选项 + USB 调试（**已满足**） | **100%** | 无 |
| P1 | 小米私有 binder 服务越权 | 537 个服务里找缺 `enforceCallingPermission` 的接口，借 system uid 落地 | 需自研 0day | 3~8% | 无（进程级） |
| P2 | 内核 LPE（公开 PoC） | 6.12 内核某处 UAF/越界 → cred 覆写 | 需存在未修补且未被 CFI/SCS 挡住的漏洞 | **1~3%** | **高：panic 即硬重启** |
| P3 | 内核 LPE（自研/采买） | 同上，自己找洞 | 时间 + 逆向能力 + 可能六位数成本 | 未知 | 同上 |
| P4 | EDL 9008 刷写 | 签名的 firehose programmer 写入 patched boot | SM8850 需售后授权 loader | ~2% | 中：误写 boot 变砖 |
| P5 | `fastboot boot` 临时引导 | 直接引导内存盘上的 patched boot.img | **需已解锁 BL** | **0%** | 无（被拒就返回错误） |
| P6 | efisp EFI 解锁（你手上那个工具） | 写 `efisp` 分区放 `gbl_efi_unlock.efi`，bootloader 执行时翻锁 | 锁 BL 下 `efisp` 是否可写（机型相关） | 30~50% | **直接违反约束：终点就是解锁** |

P5 要单独说清楚，因为它是网上教程里最容易误导人的一条：`fastboot boot` 在小米锁 BL 状态下返回
`FAILED (remote: 'Flashing is not allowed in Lock State')`。它不解锁就用不了，不是参数问题。

P4 的现实：SM8850（2025 年末新平台）的 firehose loader 需要在小米授权服务器换 token，
售后走的是这条路。第三方泄露的 loader 基本都是 8Gen1 时代的，对新平台无效。你 workspace 里那个
`Xiaomi免解BL工具v1.1.exe` 是 2026-04 的版本，而本机补丁是 2026-10，版本差半年 —— 先按第二节
Phase 0 验证它走的是哪条路，别直接双击。

---

## 二、执行步骤

### Phase 0 —— 摸清手里那个工具到底干什么（30 分钟，零风险）

作用：判断 `Xiaomi免解BL工具v1.1.exe` 是走 EDL 还是走漏洞。走 EDL 就没戏（新平台无 loader），
走漏洞就要看它针对的补丁月份。

```bash
cd /h/shuaji
# PyInstaller 打包的 exe 可以直接解出 pyc / 内嵌资源
python -m pyinstxtractor "Xiaomi免解BL工具v1.1.exe"   # 需要 pip install pyinstxtractor
# 看它调不调 QSaharaServer / fh_loader / 9008，还是走 adb push 一个 elf
strings -n 8 "Xiaomi免解BL工具v1.1.exe" | grep -iE "sahara|firehose|9008|edl|qdl|fh_loader|prog_firehose|\.mbn"
```

**已经跑过了，结论如下**（`grep -a` 直接扫 90MB 主体，主体不是 PyInstaller/Electron/NSIS，是自解压）：

```
MEIPASS/pyinstaller/Electron/asar/NSIS/Inno  →  0 命中（不是这些常见壳）
prog_firehose / sahara / 9008 / fh_loader    →  0 命中（不走 EDL）
selinux 3 / fastboot 2 / adb.exe 6           →  有 adb+fastboot 调用
```

真正的 payload 不在 exe 里，在 `Tools/` 目录：

| 文件 | 说明 |
|---|---|
| `Tools/bin/magiskboot.exe` | 解包/重打包 boot.img，Magisk 系标准工具 |
| `Tools/bin/payload_dumper-plus.exe` | 从官方 OTA payload.bin 抽 boot/init_boot |
| `Tools/bin/kallsyms_lookup9.exe` | 按内核版本查符号偏移 —— **有 LPE 才需要这个** |
| `Tools/bin/getRecoveryROM.sh` | 拉官方 ROM |
| `Tools/bin/mi_8gen1-7gen/{resetprop,setup_selinux}` | 改 prop + 关 SELinux 的落地脚本 |
| `Tools/img/8e5_unlock_Bootloader/gbl_efi_unlock.efi` | **SM8850 的 EFI 解锁载荷** |
| `Tools/img/8e5_unlock_Bootloader/mi_efisp_blank.img` | 空白 efisp 镜像（解锁配对文件） |

判定结果：

1. **它不是「免解锁临时 root」，是「解锁 BL」工具**。`gbl_efi_unlock.efi` + `mi_efisp_blank.img`
   这一对是 8E5 平台上的 efisp 解锁法：把改过的 EFI 写进 `efisp` 分区，bootloader 起来时
   执行它把锁状态翻掉。终点是「BL 已解锁」，不是「锁着还能 root」。
2. 分区表已确认这条路物理存在：`efisp -> /dev/block/sde86`，`boot_a` / `init_boot_a` 都在。
3. `magiskboot` + `payload_dumper` 的组合说明它后半段是标准流程：抽官方 boot →
   `magiskboot` 打补丁 → `fastboot flash boot` 或 `fastboot boot`。**这两个动作在锁 BL 下都被拒。**
4. `kallsyms_lookup9.exe` 是唯一带 LPE 气味的东西，但它查的是符号偏移，需要配合一个
   真正的漏洞 PoC 才有意义 —— 而 Tools 目录里没有 `*.elf` / `*.ko` 形态的载荷。

所以：**这个工具帮不上「不解锁就要 root」这个需求**。它能帮你的是解锁，而解锁是你明确要避开的。

风险：无（纯静态查看）。验证：`Tools/img/8e5_unlock_Bootloader/` 下两个文件存在即为判定成立。

### Phase 1 —— 落基线（2 分钟，必做）

作用：后面任何一步出问题，都要靠这份基线判断「动没动到不该动的东西」。

```bash
cd H:/shuaji/k90-temp-root
python scripts/verify.py --baseline     # 已跑，基线在 out/verify_baseline.json
python scripts/recon.py                 # 指纹 + 加固面，out/recon.json
```

关键基线值（已记录）：`uptime=1331s`、`flash.locked=1`、`vbstate=green`、`n_packages=902`。
事后 `verify.py` 会逐项比对这些，任何一项变化都说明越界。

### Phase 2 —— 把 shell 域的能力拉满（10 分钟，100% 成功）

作用：这是唯一确定能拿到的东西，也是 Phase 3 失败后的落脚点。先把能拿的全拿了，
再去赌那 1~3%（11-19 之后已不需要赌，这条退化为"没有 root 时的等效能力方案"）。

```bash
python scripts/adbplus.py baseline                          # 看边界：能做什么、不能做什么
python scripts/adbplus.py audit                             # 列出可冻结的预装
python scripts/adbplus.py grant  --pkg <你的包名>            # 批量授予运行时权限
python scripts/adbplus.py appops --pkg <你的包名>            # 放开 SYSTEM_ALERT_WINDOW / 后台 / 安装
python scripts/adbplus.py freeze --pkg com.miui.video       # 冻结预装，可逆
python scripts/adbplus.py wireless on                       # 切无线调试，脱离 USB
```

这一步能实际拿到的东西（已实测确认）：
- 任意应用的全部运行时权限（`pm grant`）
- 悬浮窗 / 后台常驻 / 未知来源安装 / 读取剪贴板 / 模拟位置（`appops`）
- 冻结任意预装（`pm disable-user`，`pm enable` 恢复，重启保留）
- 全局设置读写（`settings put`）、输入注入（`input`）、抓屏录屏（`screencap`/`screenrecord`）
- `dumpsys` 全量系统状态

拿不到的：读其他应用 `/data/data` 私有目录、改 `/system`、注入其他进程、改内核参数。

风险：冻结系统应用可能导致某些联动功能异常（可逆）。**不要**冻结 `com.miui.securitycenter`、
`com.android.providers.*`、`com.miui.powerkeeper`，这几个会拖垮系统。

验证：`adbplus.py baseline` 里 `/system` 应显示 `Read-only file system`，`/data/system` 应显示
`Permission denied` —— 这两个 DENIED 就是「没有越界」的证据。

### Phase 3 —— 测内核面可达性（15 分钟，需要 NDK）

作用：`surface_probe` 逐项 `open/socket/syscall`，把 errno 打出来。**一个 EPERM 就说明这条面
从 shell 域进不去**，省下几十小时白工。

NDK 本机已就位：`ndk/android-ndk-r27c`（r27c，`Pkg.Revision = 27.2.12479018`，3GB，已 gitignore）。
`scripts/build.sh` **不会**去仓库目录找工具链，它找的是 `$LOCALAPPDATA/Android/Sdk/ndk/*`，
而那个目录在本机不存在——所以必须显式给 `ANDROID_NDK_HOME`：

```bash
cd H:/shuaji/k90-temp-root/src
export ANDROID_NDK_HOME=H:/shuaji/k90-temp-root/ndk/android-ndk-r27c
../scripts/build.sh surface_probe.c        # 产物落 src/surface_probe，静态 aarch64
cd .. && python scripts/lpe_harness.py probe
```

换一台机器才需要重装 NDK：

```bash
"$LOCALAPPDATA/Android/Sdk/cmdline-tools/latest/bin/sdkmanager.bat" "ndk;27.2.12479018"
# 或者直接下压缩包
curl -L -o ndk.zip https://dl.google.com/android/repository/android-ndk-r27c-windows.zip
unzip ndk.zip -d ndk/ && export ANDROID_NDK_HOME="$PWD/ndk/android-ndk-r27c"
```

预期输出形如（`OK` 越多面越宽）：

```
kernel: 6.12.69-android16-6-GKI aarch64
uid=2000 euid=2000

-- 内存管理 / 堆 --
  [ EPERM] io_uring_setup
  [ EPERM] userfaultfd
  [ EPERM] unshare(CLONE_NEWUSER)
  [ OK   ] memfd_create
...
结论: N/M 个入口可达
```

判读规则：
- `userfaultfd` + `unshare(CLONE_NEWUSER)` 双 EPERM → UAF 竞态类 PoC 基本写不出来（没有窗口制造器，也没有 userns 放大面）
- `bpf` OK → 值得查 BPF 子系统的历史 CVE
- `AF_PACKET` / `NETLINK_NETFILTER` OK → nftables 面可打
- `kgsl-3d0` OK → GPU 驱动面可打（高通这块历史 CVE 最多）

风险：探测本身只做 open/setup，不触发内核逻辑，零风险。
验证：能打印出完整的可达性表即为成功。

### Phase 4 —— 内核 LPE 执行（命中率 1~3%，**风险最高的一步**）

> 12-01 说明：本机已命中，实际走的是 `timer2 fake`（fake cred + full caps → `ksud late-load`），
> 不是本节最初的 `e98260 --target cred`。两者的区别与完整命令见第七节，本节保留作方法论记录。

作用：用匹配的 PoC 拿 cred 覆写，落 root 通道。

**先说清楚这一步为什么危险**：加固分 10/10 意味着错误利用的后果不是「失败」，而是
`BUG_ON_DATA_CORRUPTION` 直接 BUG → 内核 panic → 设备硬重启。硬重启会：
1. 违反你「不得重启」的约束
2. 清掉所有内存态痕迹（root 没了）
3. 极端情况进 bootloop（虽然 AVB 只读分区不会真变砖）

`lpe_harness.py run` 已经把这件事做成硬保护：跑之前记 `uptime`，跑之后比对，`uptime` 回退
立刻判 panic 并退出，不给你连堆第二个样本的机会。

```bash
python scripts/lpe_harness.py run --poc ./poc/cve-2026-98260/timer/timer_myron --timeout 120
```

PoC 的编写契约（`src/k90_post.h`）：拿到任意写 / cred 覆写后，调用一次 `k90_post()`。它会：
1. 校验 `getuid()==0`
2. 写 `/data/local/tmp/.k90root`，`chown 0:0` —— 这是外部唯一可信的判活信号
3. 双 fork + `setsid` 起 `su_min --serve`，脱离 adb 会话
4. 打印能力清单

harness 的判定逻辑：`ls -l .k90root` 的属主是 `root` → PASS。shell 进程写不出 root 属主的文件，
所以这个判据骗不了人。

11-18 当时的概率拆解（保留作评估方法论；11-19 实际命中，五个前置全部为真）：

| 前置 | 当时的估计 |
|---|---|
| 存在未修补的内核漏洞 | 40%（补丁到 2026-10，但内核旁路漏洞常年存在） |
| 该漏洞有公开可用 PoC | 15% |
| PoC 能绕过 CFI + SCS | 30% |
| PoC 能绕过 `init_on_alloc`（堆喷布局） | 50% |
| 偏移匹配本机 `6.12.69` 构建 | 60% |
| **连乘** | **约 0.5~1.5%** |

实际发生的是：CVE-2026-98260 有公开 PoC（`timer`），`kbuilds/` 里已经有本机
`g43b5ab7e247d` 的 profile，唯一的真问题是 `pcp-prime` 参数——8192 打 order-1 页永远
`drained=0`，改成 65536 才命中。这一步的细节见第七节。

### Phase 5 —— 软重启保活（root 到手后才能做）

作用：满足你「只能软重启、不能硬重启」的约束。

**为什么软重启能保住 root**：补丁落在内核内存（`selinux_state` / `init_cred` / `commit_creds`
文本段）。软重启只重启 userspace 框架（zygote / system_server），init 和内核都不重载。
所以内核补丁在，守护进程（不在 framework 里，已被 init 收养）也在。硬重启才会重新解压内核，
补丁清零。

```bash
# 推上去（脚本在 scripts/device/，su_min 是 scripts/build.sh su_min.c 的产物）
adb push scripts/device/softreboot_guard.sh /data/local/tmp/
adb push bin/su_min /data/local/tmp/
adb shell chmod 755 /data/local/tmp/softreboot_guard.sh /data/local/tmp/su_min

# 起通道
adb shell "/data/local/tmp/su_min --sock /data/local/tmp/.k90d --cmd 'sh /data/local/tmp/softreboot_guard.sh arm'"

# 软重启（关键：内核不重载）
adb shell "/data/local/tmp/su_min --sock /data/local/tmp/.k90d --cmd 'sh /data/local/tmp/softreboot_guard.sh softreboot'"

# 验证 root 还在
adb shell "/data/local/tmp/su_min --sock /data/local/tmp/.k90d --cmd 'sh /data/local/tmp/softreboot_guard.sh verify'"
```

**软重启有一个硬前提，必须提前知道**：`stop` / `start` 本质是写 `ctl.stop` / `ctl.start`
属性，而 `property_service` 的 SELinux 规则只允许 init 域写 `ctl.*`。你在 `u:r:shell:s0` 下
即使 uid=0 也会被 `avc: denied`。所以**内核补丁必须同时把 `selinux_state.enforcing` 置 0**，
这一点在 `softreboot_guard.sh` 里做了显式检查，不满足直接拒绝执行，不会假装成功。

如果 SELinux 关不掉（补丁只改了 cred 没改 selinux_state），退化方案：
`kill -9 $(pidof system_server)` —— init 会自动拉起，效果等价于软重启，且不需要写 `ctl.*`。
脚本里已经实现了这条 fallback。

风险：`kill system_server` 会丢未保存的应用状态，正在录音/下载的任务会中断。
验证：`scripts/verify.py` 里「内核未重启过」应通过（`uptime` 单调递增），「root marker 属主 root」应通过。

---

## 三、失败后的备选阶梯

按顺序试，每一步都不依赖上一步成功：

1. **P0 拉满** —— 100% 可做，覆盖「改设置 / 授权 / 冻结 / 自动化 / 抓屏注入」这一大类需求。
   很多所谓「要 root」的需求，实际到这一层就够了。
2. **换 PoC 不换思路** —— 用 `surface_probe` 的表，优先打 `OK` 的面。`OK` 的面全空就别再试了，换机型或等情报。
3. **降级版本** —— 找一个安全补丁更早的官方包（比如 `OS4.0.2.x`）刷回去，可打的洞会多得多。
   代价：需要 BL 解锁才能降级，而解锁本身是你要避免的。**这条路和约束互斥，要提前决定**。
4. **等公开利用链** —— 关注 kernelCTF / GKI 的 6.12 分支提交，出了带 PoC 的提权洞再回来跑 Phase 4。
   harness 和 probe 已经就绪，到时只需放进 `poc/` 目录。
5. **换路径拿「等效能力」** —— 如果目标是自动化/多开/改机，虚拟化方案（AVF/pKVM）在 SM8850 上
   可用性反而比 root 高，且完全不动系统。
6. **放弃临时 root，接受 P0 + 常驻 adb** —— `adbplus.py wireless on` 把无线调试常开，
   配合电脑端脚本，能力接近半 root，且重启不掉（无线调试是系统设置，持久化）。

---

## 四、全程前提条件

2026-12-01 05:38 逐条复核的结果（原表是 11-18 的，第 4~8 条当时全是"未确认 / 未满足"）：

| # | 前提 | 当前状态 | 不满足的后果 |
|---|---|---|---|
| 1 | USB 调试开启并已授权本机 | ✅ 已满足（`adb devices` 有 `df****23`，state=device） | 全部流程无法开始 |
| 2 | BL 保持上锁 | ✅ `flash.locked=1`，`verifiedbootstate=green`，`veritymode=enforcing` | 若已解锁，直接走 Magisk，本方案无意义 |
| 3 | `/data/local/tmp` 可执行 | ✅ 实测 `EXEC_OK` | 无法投放任何 elf |
| 4 | 设备屏幕可操作 | ✅ 已确认：`mWakefulness=Awake`、`mDreamingLockscreen=false`，本轮多次 `am start` / 点击 / 截图均正常 | 软重启后可能卡在锁屏，通道取不到 |
| 5 | NDK 已安装 | ✅ `ndk/android-ndk-r27c`（27.2.12479018），实测可编出 2.2MB 静态 `su_min`；用时 `export ANDROID_NDK_HOME=H:/shuaji/k90-temp-root/ndk/android-ndk-r27c` | Phase 3/4 无法编译 |
| 6 | 电池 > 40% 且**不要**在软重启中途断电 | ✅ `level=98`，USB 供电中（`status=2` charging） | 断电 = 硬重启 = root 丢失 |
| 7 | 接受「panic 即重启」这一风险 | ✅ 已实测跑通：`timer2 fake` 一次成功出 `KSU_LOADED`；失败形态是 **park + 持有 zombie**（不 panic），只有手动 kill 才会 panic | 需要硬重启，root 丢失 |
| 8 | 有一个匹配的内核 PoC | ✅ 有：`poc/cve-2026-98260`，`kbuilds/` 已内置本机 `6.12.69-android16-6-g43b5ab7e247d-abogki561813157-4k` profile，设备侧 `/data/local/tmp/timer2` 为同一构建 | 无法开始，成功率按 1~3% 计 |

第 7 条在 11-18 是"根本矛盾"——那时只有 `e98260 --target cred`，失败率高且路径不可控。
12-01 换成 `timer2 fake`（fake cred + full caps → `ksud late-load`）之后，这条已经不是赌概率，
而是**操作纪律问题**：唯一会把失败升级成 panic 的动作是 kill 掉利用进程。不 kill，最坏结果是
park 一堆 zombie，硬重启即可清干净。

---

## 五、验证方法

### 当前链路（KernelSU）的三条硬判据

```bash
adb shell su -c 'id'                            # uid=0, context=u:r:ksu:s0
adb shell getenforce                            # Enforcing
adb shell "ps -A -o NAME | grep zn-nsdaemon"    # ≥1，Zygisk 已注入 zygote
```

第三条是隐藏是否生效的唯一可信信号。**不要用 `zygiskd status` 的 `zygote_states` 判断**——
守护进程重启后它归零，但注入仍在（此时开 Ruru 依然全绿）。

功能级复核：开 Ruru（`com.byxiaorun.detector`），环境检测、四类 PM 查询、Libc / Syscall
文件检查、Xposed、LSPatch、Magisk 应全部「未发现」；只剩开发者选项 / USB 调试为「可疑」。

### 一键验收

```bash
python scripts/verify.py              # 自动识别当前是哪条链
python scripts/verify.py --baseline   # 换机或大改后重落基线
```

它会先做与链路无关的边界检查（BL / AVB / verity / 构建指纹 / 应用数量 / `/data` 挂载），
再按链路分流：KSU 链查 su、domain、SELinux、`kernelsu` 模块、`zn-nsdaemon`；
`su_min` 链的六项直接标 SKIP。当前实测 18/18 通过。

基线在 `out/verify_baseline.json`（2026-12-01 落定，928 个应用）。11-18 那份原始基线
留在 `out/verify_baseline-20261118.json`，那时候是 902 —— 差的 26 个是这半个月自己装的，
不是越界。换机或大批装应用后记得重落一次，否则「应用数量未变」会一直红。

### L1~L4（`su_min` 链的原始四层，历史）

11-19 之前走的是 `su_min` 常驻 socket 通道，那套验收留在这里作参考：

**L1 —— 边界未越（任何时候都要通过）**
```bash
python scripts/verify.py
```
必须全 PASS：`BL 仍上锁`、`AVB 仍 green`、`verity 未关闭`、`构建指纹未变`、`应用数量未变`、
`/data 仍 rw 且 f2fs`、`内核未重启过`。

**L2 —— 通道可用**
```bash
python scripts/lpe_harness.py rootcheck --cmd "id; getenforce"
```
期望：`uid=0(root) gid=0(root)`，且 `[k90d rc=0]`。

**L3 —— 守护脱离会话**
```bash
adb shell "ps -A -o PID,PPID,UID,NAME | grep su_min"
```
期望：`PPID=1`（被 init 收养）。若 PPID 是 adbd 的 pid，说明没脱离，USB 一拔就死。

**L4 —— 软重启后仍活**
```bash
adb shell "cat /proc/uptime"          # 记下 T1
# 执行 softreboot
adb shell "cat /proc/uptime"          # T2 必须 >= T1，回退就是硬重启了
python scripts/lpe_harness.py status
```
`marker` 属主仍为 root、`su_sock` 仍在、`kallsyms首行` 高位非零 —— 三条同时成立才算保住。

---

## 六、回滚

```bash
# 清通道（不碰系统）
adb shell "/data/local/tmp/su_min --sock /data/local/tmp/.k90d --cmd 'sh /data/local/tmp/softreboot_guard.sh unarm'"

# 解冻被冻结的应用
python scripts/adbplus.py thaw --pkg <包名>

# 彻底还原：硬重启一次即可，内核补丁随之清零，系统回到原状
adb reboot
```
因为全程没有写任何只读分区、没有动 AVB、没有改 verity，回滚成本就是一次重启。

---

## 七、2026-12-01 复现：root 重建 + 隐藏环境（Zygisk/Shamiko 注入链）

设备在 2026-12-01 04:27 硬重启过一次，`/dev/su_min`、`/dev/.k90d2` 全部消失（LKM 只在内存）。
本轮按 docs/SUCCESS.md 的第三条路（`timer2 fake` → `ksud late-load`）重建，并补上"隐藏层必须靠 Zygisk 注入"这一环。

### 实测链路

```bash
# 1. 提权（timer2 带 g43b5ab7e247d profile，直接可用）
adb shell 'cd /data/local/tmp && setsid taskset f ./timer2 fake > t.log 2>&1 </dev/null &'
# 日志出现 KSU_LOADED 即成功；随后 su -c id 得 uid=0 context=u:r:ksu:s0

# 2. 隐藏层（关键，缺这步 Shamiko 等于没装）
#    post-fs-data 必须后台起，否则 adb shell 会挂住（见下面第 2 个坑）
su -c 'export ZYGISK_ENABLED=1; (setsid /data/adb/ksu/bin/ksud post-fs-data >/dev/null 2>&1 </dev/null &)'
sleep 12
su -c '/data/adb/modules/zygisksu/bin/zygiskd start'

# 3. 让 Zygisk 注入新 zygote（内核不重载，root 保留）
su -c 'ksud soft-reboot'
```

### 两个新踩到的坑

1. **`zygote_states` 不能当判据。** 守护进程重启后这个计数归零，但注入其实还在——
   此时开 Ruru 仍然全绿。真正的判据是 `ps -A -o NAME | grep zn-nsdaemon`（zygote 的
   mount-namespace 守护），它在就说明 Zygisk 在。
2. **`ksud post-fs-data` 会阻塞。** `zygiskd daemon` 是前台进程，直接调会让 adb shell 挂住；
   必须 `setsid ... &` 后台起，并且不要再手动跑 `ksud services`（service 阶段会调
   `zygiskd exit`，守护直接退出，`.abort_msg` 里留一行 "User requested to exit!"）。

### 隐藏当前状态（Ruru v1.1.1 实测）

| 检测项 | 结果 |
|---|---|
| 环境检测 / PM 命令查询 / PM 常规 API / PM 混合 API / PM 主界面 | 未发现 |
| Libc 文件检查 / Syscall 文件检查 | 未发现（`/system/bin/su` 对应用不可见） |
| Xposed 模块 / LSPatch 软件 / Magisk 软件 | 未发现 |
| 开发者选项 / USB 调试 | 可疑（adb 本身带来的，不影响 root 判定） |

生效机制：Zygisk Next 1.5.3 以匿名内存注入 zygote（`memory_type=1`、`linker=1`），
Shamiko v1.2.5 以白名单模式运行——**所有没被 KSU 授权的应用都看不到 su / 模块挂载 / 管理器包名**。
所以对汽水音乐（`com.luna.music`）不需要单独配置，只要别给它 root 授权。
注意：本轮设备上**没有安装**汽水音乐，无法逐项验证它自己的检测项。

### 一键武装

```bash
bash arm.sh              # 硬重启后跑一次：提权 → 起 zygiskd → 必要时软重启 → 验收
bash arm.sh --no-reboot  # 只报告，不自动软重启
```

脚本幂等：已有 root 就跳过利用，已注入就不重启。`TMP` 变量不能用（adb.exe 会把它当临时目录），
脚本里设备侧路径统一用 `DT`。

### 更新 KSU / 模块的注意事项（12-21 fastboot 事故）

12-21 22:22-22:23 在管理器里把 Zygisk Next 更新到 1.5.3、LSPosed 更新到 2.2.3 后重启，
设备卡在 fastboot 约 3 分钟：

- `persist.init.svc.last_fatal_reboot_epoch = 1797863057`（22:24:17）—— init 记的一次 fatal reboot
- `persist.sys.boot.reason.history` 下一条是 `reboot,1797863223`（22:27:03）—— 手动重启才回到系统
- 回来时 `su` 已不存在（LKM 只在内存，重启即丢）

原因：LKM 模式下 KSU 内核在内存。更新 Zygisk 类模块后若走的是软重启（设置里
「使用软重启代替重启」开着），旧 zygiskd 与新替换的模块 so 不匹配，zygote 注入崩溃 →
init 判 critical service 反复失败 → fatal reboot → 小米 bootloader 进 fastboot。

纪律：

1. 更新模块只做「安装 → `ksud post-fs-data` → `ksud soft-reboot`」，**不要点管理器的「重启」**。
2. 更新内核（3.3.1 → 3.3.2）只能 `ksud unload` 后重跑 `arm.sh`；`unload` 会让设备重启一次、
   root 丢失，属预期。
3. 12-22 实测：装 3.3.2 APK → `ksud unload`（设备自动重启，正常进系统）→ `arm.sh` 重新武装，
   late-load 自动用 APK 里新的 `libksud.so`（ksud 3.3.2 / uapi 7），管理器不再提示「需要更新内核」。

---

## 八、模块组合：哪些开、哪些关

设备 `/data/adb/modules` 下共 11 个模块，2026-12-01 实测后的推荐组合如下。
判断依据只有一条：**同一层只留一个实现**。Zygisk 注入类模块每多一个，应用进程里就多一层
hook，被检测的面反而变大。

| 模块 | 功能 | 建议 | 理由 |
|---|---|---|---|
| `zygisksu` (Zygisk Next 1.5.3) | Zygisk 提供者 | **必开** | 全局唯一的 Zygisk 载体，其余四个都依赖它 |
| `zygisk_shamiko` (v1.2.5) | 对应用隐藏 root | **必开** | 白名单模式，未授权应用看不到 su / 挂载 / 管理器包名，实测 Ruru 全绿 |
| `zygisk_lsposed` (v2.2.3) | Xposed 框架 | 开 | 与 Shamiko 不同层，不冲突；但作用域里**别放汽水音乐**，见下 |
| `playintegrityfix` (v4.10-inject-s) | Play Integrity 修复 | 开 | 依赖 Shamiko 提供隐藏，两者是配套关系，不冲突 |
| `hma_oss_zygisk` (oss-179) | 应用列表伪装 | 可开 | 与 Shamiko 在 PM 层重叠，只在需要"对某 app 隐藏某几个 app"时才需要；没配模板等于空转 |
| `bszip` (v02.20) | 悲伤压缩包环境隐藏 | **已关** | 与 Shamiko 完全重叠，且是 6.4MB 闭源二进制；关掉后 Ruru 仍全绿，证明冗余 |
| `sogou_xiaomi` (v2.0) | 隐藏系统输入法以便换签名版 | 开 | 与下一行同一件事的二选一 |
| `sogou_remove` (v1.0) | 同上（另一实现） | 保持关 | 两个一起开会重复挂载同一路径 |
| `GGAT_10007` | 去广告（hosts） | 按需 | 与隐藏无关；注意它会放行小米云备份域名 |
| `WorkSettingPro` | 爱玩机工具箱拓展 | 按需 | 与隐藏无关；systemless 改设置，靠 `kernel_umount` 对应用不可见 |
| `AuroraNasa_Installer` | 一次性安装器 | 保持关 | 描述里写明重启自删 |

执行过的改动（`ksud module disable bszip` → 软重启 → Ruru 复核仍全绿）。其余保持原状。

### 真正的冲突点：汽水音乐 × LSPosed

`/data/adb/lspd/config/modules_config.db` 里有一个针对汽水音乐的第三方 Xposed 模块
（包名不展开），当前 **enabled=0、scope 为空**，也就是完全没注入。这是对的，别去开：

- Shamiko 隐藏的是 **root 痕迹**（su、模块挂载、管理器包名），它不隐藏 Xposed 注入。
- 一旦给这个模块勾上 `com.luna.music` 作用域，LSPosed 就会把 `liblspd` 和 Xposed 类塞进
  汽水音乐进程，`/proc/self/maps`、类加载器、栈帧三处都会露馅，Shamiko 救不回来。
- 结论：**"对汽水音乐隐身" 和 "给汽水音乐挂 Xposed 模块" 互斥，只能选一个。**

如果一定要同时要（比如用模块解锁音质），只剩一条路：把模块的 hook 逻辑移植成独立 App
（无障碍 / Shizuku 授权），不碰进程注入——那是另一个工程量级的事。

---

## 九、仓库结构

```
k90-temp-root/
├── README.md                  本手册
├── AI-ROOT-GUIDE.md           给 AI 用的临时 root 操作说明（可整段喂给模型）
├── arm.sh                     一键武装：提权 → 起 zygiskd → 必要时软重启 → 验收
├── LICENSE                    MIT（poc/ 下的第三方代码各自沿用原许可，见文件末尾）
├── .gitignore                 NDK / 镜像 / 二进制产物 / APK 不入库
├── .gitattributes             强制源码与脚本 LF，避免在 Linux 上 shebang 带 \r
├── .github/workflows/lint.yml CI：py_compile + bash -n + 敏感串检查
├── scripts/                   主机侧工具
│   ├── adbplus.py             uid 2000 能力最大化（grant/appops/freeze/wireless）
│   ├── lpe_harness.py         LPE 流水线（probe/run/rootcheck/status，含 panic 检测）
│   ├── recon.py               指纹 + 内核加固打分 + 攻击面统计
│   ├── verify.py              全链路验收（边界 + 通道 + 守护 + SELinux）
│   ├── k90lib.py              adb 封装（哑接口，便于替换 mock）
│   ├── build.sh               NDK 交叉编译（-static，避开 linker namespace）
│   ├── cleanup_traces.sh      清设备侧可读痕迹
│   ├── stage1/2.sh            手工排障用的分阶段脚本（Zygisk 守护启动）
│   ├── scan_labels.sh         批量读 APK label（按应用名反查包名，排障用）
│   ├── susp_labels.sh         只查可疑随机包名应用
│   ├── device/                推到设备上跑的脚本（softreboot_guard、cmds、tcmd）
│   └── legacy/                旧版 KSU 管理器的一键脚本
├── src/                       可编译源码
│   ├── surface_probe.c        内核面可达性探测器（只 open/setup，不触发逻辑）
│   ├── k90_post.c/.h          后利用契约：uid 校验 → 落 marker → 起脱离会话的守护
│   ├── su_min.c               极简 root 通道（SO_PEERCRED 鉴权，socket 0600）
│   ├── kgsl_probe.c           Adreno 840 攻击面探测
│   └── drm_probe.c / ksu_probe.c
├── poc/
│   ├── cve-2026-98260/        CVE-2026-98260 公开 PoC（timer + 提取工具）
│   └── images/                boot/init_boot/kernel/kallsyms（100MB+，已 gitignore）
├── docs/
│   ├── img/                   README 用的截图
│   ├── legacy-img/            11 月那轮的关键截图（5 张）
│   ├── SUCCESS.md             11-19 首次跑通 KernelSU 的记录
│   └── README-legacy.md       旧版 README
├── bin/                       交叉编译产物（已 gitignore）
├── out/                       kernel_config / recon / verify_baseline（含 11-18 原始基线副本）
├── vendor/                    KernelSU 管理器 APK、libksud、旧 APK 解包产物（已 gitignore）
└── ndk/                       NDK r27c 工具链（3GB，已 gitignore）
```

## 十、许可

本仓库自有部分（README、脚本、`src/`）是 MIT，见 [`LICENSE`](LICENSE)。

第三方部分沿用原许可：
`poc/cve-2026-98260/timer/` 为 MIT（改编自 `woshigenm/CVE-2026-98260`），
`poc/cve-2026-98260/tools/` 为 Apache-2.0（来自 `YuKongA/ghostlock-app`）。
KernelSU 及其 `libksud.so` 归 KernelSU 项目所有，仅在本地 `vendor/` 存放，未入库。
