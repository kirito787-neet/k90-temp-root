# K90 Pro Max 临时 root —— 成功记录

## 最终状态（2026-11-19 00:44）

```
KernelSU  →  工作中 [越狱模式]  LKM
管理器版本  v3.3.1 (32680-5)
内核版本    6.12.69-android16-6-g43b5ab7e247d-abogki561813157-4k
设备型号    REDMI K90 Pro Max
SELinux 状态  强制执行
超级用户 12 · 模块 3

kernelsu 221184 2 - Live 0x0000000000000000 (O)
```

## 突破点：三个必须改的参数

公开 PoC（`YuKongA/CVE-2026-98260`）只支持 `g242e1a07f878` 和 `g5fd39602326e`
两个 build，本机是 `g43b5ab7e247d`，必须自己造 profile。三个值全部靠实测校正：

| 项 | 参考值 | 本机实测值 | 依据 |
|---|---|---|---|
| `static_timer_site` | `do_timer_create+0x94` | **`+0xac`** | trace: `call_site=do_timer_create+0xac/0x650` |
| `task_alloc_bytes` | `0x1440` (5184) | **`0x1840` (6208)** | trace: `dup_task_struct+0x58 bytes_req=6208` |
| `copy_process_low21` | 取自 `copy_process` | **取自 `dup_task_struct+0x58`** = `0xddad0` | 实际分配点是 `dup_task_struct`，不是 `copy_process` |

另外两个运行期条件：

1. **`--pcp-prime 65536`**（com.k90.root 用 8192 时必败：目标页是 order-1，
   pcp 只管理 order-0，`kmem:mm_page_pcpu_drain` 永远观测不到）
2. **整棵进程树要绑核**：`taskset f ./timer2 fake`。`pin(2)` 只固定当前线程，
   子进程会被调度到别的核，`read_cpu(2)` 读到的是空 buffer（`pairs=4` vs 正常 `pairs=65`）

## 两种 root 的区别（重要）

| 路径 | 结果 | 能力 |
|---|---|---|
| `com.k90.root` 的 `--target cred` | `uid=0` + `CapEff=0` | 能读 root 文件、读写块设备；**装不了模块** |
| 公开 PoC 的 `timer fake` | `uid=0` + `CapEff=000001ffffffffff` | 全 cap，可 `ksud late-load` → KernelSU |

要面具显示「工作中」，必须走第二条。

## 执行顺序（每次硬重启后重来）

```bash
# 1. SELinux -> Permissive
adb shell "taskset f /data/local/tmp/e98260 --target selinux --vmas 50000 \
  --attempts 12 --fillers 4096 --prefix 1 --churn 512 --pcp-prime 65536 --aio 8192"

# 2. cred + 建 /dev 通道 + 打开 kmem 事件
adb shell "taskset f /data/local/tmp/e98260 --target cred（同上参数）< /data/local/tmp/cmds.sh"
adb shell "/dev/su_min --sock /dev/.k90d2 --cmd \
  'echo 1 > /sys/kernel/tracing/events/kmem/enable'"

# 3. fake cred -> 加载 KernelSU（必须绑核）
adb shell 'cd /data/local/tmp && setsid taskset f ./timer2 fake > t.log 2>&1 </dev/null &'
# 成功标志：CapEff=000001ffffffffff + KSU_LOADED
```

## 隐藏环境（已完成）

| 项 | 状态 | 说明 |
|---|---|---|
| SELinux | **Enforcing** | 不是 permissive，`getenforce` 返回正常值 |
| `/system/bin/su` | **不可见** | 传统 SU 设为「始终禁用」，KernelSU 在非授权 mount namespace 里 umount |
| `/data/adb` | **Permission denied** | 0700 root，且 umount 隔离，连 `ksud` 都 inaccessible |
| `/data/adb/modules` | **不可见** | 同上 |
| `/proc/kallsyms` | **不可读** | kptr_restrict + 无 CAP_SYSLOG |
| `ro.debuggable` | **0** | 属性干净，没有 ksu/magisk 痕迹 |
| 隐藏 SELinux 修改 | **开** | 阻止应用检测 SELinux 策略被 patch |
| 卸载模块（内核级） | **开** | 按 App Profile 卸载模块修改 |
| 临时文件 | **已清理** | `/data/local/tmp` 的 exploit、镜像、日志全删 |

## 注意事项

- **软重启保留**：设置里「使用软重启代替重启」已开，`ksud soft-reboot` 可模拟重启且保留 root
- **硬重启丢失**：LKM 模式模块在内存，重启后需重跑上面三步
- **恢复 su 命令**：设置 → 传统 SU 命令支持 → 改回「启用」。隐藏期间普通进程用不了 `su`，
  root 权限通过管理器授权（12 个应用已授权）或 App 内请求
- **不要 kill parked 进程**：`timer` 失败会 park 并持有 zombie，杀它必 panic，只能重启清理

## 只读分区

全程**零写入**。`/` `/system` `/vendor` `/product` 全部 erofs 只读挂载，
`verifiedbootstate=green`、`veritymode=enforcing`、`flash.locked=1`。
唯一的块设备操作是从 `boot_a` **dd 读出**镜像到 `/data/local/tmp` 做离线分析。
