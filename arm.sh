#!/usr/bin/env bash
# arm.sh —— K90 Pro Max 免解锁临时 root + 隐藏环境 一键武装
#
# 硬重启后跑一次。做的事：
#   1. 没有 root 就用 /data/local/tmp/timer2（CVE-2026-98260，profile 已内置 g43b5ab7e247d）灌 KernelSU LKM
#   2. 跑模块 post-fs-data 阶段，把 Zygisk Next 守护拉起来
#   3. zygote 还没被注入就软重启（内核不重载，root 不丢）
#   4. 验收：uid=0 / Enforcing / Zygisk 已注入 / Shamiko 启用
#
# 用法： bash arm.sh [--no-exploit] [--no-reboot]
#   --no-exploit  只做隐藏层，不跑提权
#   --no-reboot   不自动软重启，只报告注入状态
set -u

ADB="${ADB:-adb}"
DT=/data/local/tmp
TIMER="$DT/timer2"
KSUD=/data/adb/ksu/bin/ksud
ZN=/data/adb/modules/zygisksu/bin/zygiskd
SELFDIR=$(cd "$(dirname "$0")" && pwd)

say()  { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die()  { say "FAIL: $*"; exit 1; }

sh_()   { "$ADB" shell "$@" 2>&1 | tr -d '\r'; }
root_() { "$ADB" shell "su -c '$*'" 2>&1 | tr -d '\r'; }

NO_EXPLOIT=0; NO_REBOOT=0
for a in "$@"; do
    case "$a" in
        --no-exploit) NO_EXPLOIT=1 ;;
        --no-reboot)  NO_REBOOT=1 ;;
    esac
done

# ---------- 0. 设备 ----------
command -v "$ADB" >/dev/null 2>&1 || die "找不到 adb（用 ADB=/path/to/adb bash arm.sh 指定）"
"$ADB" start-server >/dev/null 2>&1
ok=0
for i in 1 2 3 4 5 6; do
    if "$ADB" devices 2>/dev/null | grep -qw device; then ok=1; break; fi
    sleep 2
done
[ "$ok" = 1 ] || die "adb 里没有设备（确认 USB 调试已授权：$ADB devices）"

REL=$(sh_ 'uname -r')
say "kernel: $REL"
case "$REL" in
    6.12.69-android16-6-g43b5ab7e247d*) ;;
    *) say "警告：内核不是 timer2 内置的 profile（g43b5ab7e247d），利用链需要另做 profile，隐藏层部分仍可用" ;;
esac

is_root() { [ "$(root_ 'id -u' | head -1)" = "0" ]; }

# ---------- 1. root ----------
if is_root; then
    say "已有 root，跳过提权"
else
    [ "$NO_EXPLOIT" = 1 ] && die "无 root 且指定了 --no-exploit"
    if ! sh_ "ls $TIMER" | grep -q timer2; then
        SRC="$SELFDIR/timer2"
        [ -f "$SRC" ] || SRC="$SELFDIR/poc/cve-2026-98260/timer/timer_myron"
        [ -f "$SRC" ] || die "设备上没有 $TIMER，本地也没有 timer（找过 $SELFDIR/timer2 和 poc/cve-2026-98260/timer/timer_myron）"
        say "推送利用程序：$SRC"
        "$ADB" push "$SRC" "$TIMER" >/dev/null || die "push 失败"
        sh_ "chmod 755 $TIMER"
    fi
    say "执行 timer2 fake（失败会 park 并持有 zombie，只能重启清，别 kill）"
    sh_ "cd $DT && rm -f t.log && setsid taskset f ./timer2 fake > t.log 2>&1 </dev/null &"
    hit=0
    for i in $(seq 1 60); do
        sleep 5
        if sh_ "grep -q KSU_LOADED $DT/t.log && echo yes" | grep -q yes; then
            hit=1; say "KSU_LOADED（${i}0s 内）"; break
        fi
    done
    [ "$hit" = 1 ] || { sh_ "tail -20 $DT/t.log"; die "300s 内未成功；不要 kill parked 进程，硬重启后再试"; }
    sleep 2
    is_root || die "模块加载了但 su 不可用"
    say "root OK: $(root_ 'id')"
fi

# ---------- 2. SELinux ----------
ENF=$(sh_ 'getenforce')
say "selinux: $ENF"
[ "$ENF" = "Enforcing" ] || say "警告：不是 Enforcing"

# ---------- 3. Shamiko / Zygisk 守护 ----------
if [ -n "$(root_ 'ls /data/adb/modules/zygisk_shamiko/disable 2>/dev/null')" ]; then
    root_ "rm -f /data/adb/modules/zygisk_shamiko/disable" >/dev/null
    say "Shamiko 曾被自我禁用，已重新启用"
fi

say "跑 post-fs-data（拉起 zygiskd）"
root_ "export ZYGISK_ENABLED=1; rm -f /data/adb/zygisksu/.abort_msg; (setsid timeout 90 $KSUD post-fs-data >/dev/null 2>&1 </dev/null &); echo started" >/dev/null
sleep 12
root_ "$ZN start" >/dev/null

# ---------- 4. zygote 注入 ----------
# zygote_states 会在守护重启后归零，不能当判据；
# 真正的判据是 zygote 的 mount-ns 守护进程是否活着。
injected() { sh_ "ps -A -o NAME | grep -c zn-nsdaemon" | head -1 | tr -dc '0-9'; }

INJ=$(injected); say "zygote 注入: ${INJ:-0} 个 zn-nsdaemon"
if [ "${INJ:-0}" = "0" ]; then
    if [ "$NO_REBOOT" = 1 ]; then
        say "--no-reboot：未注入，隐藏不会对应用生效"
    else
        say "软重启以让 Zygisk Next 注入新 zygote（内核不重载，root 保留）"
        root_ "$KSUD soft-reboot" >/dev/null
        for i in $(seq 1 30); do
            sleep 4
            if [ "$(sh_ 'getprop sys.boot_completed')" = "1" ] && [ "$(injected)" != "0" ]; then break; fi
        done
        INJ=$(injected); say "软重启后注入: ${INJ:-0}"
    fi
fi

# ---------- 5. 验收 ----------
say "================= 验收 ================="
say "id         : $(root_ 'id' | head -1)"
say "context    : $(root_ 'id -Z' | head -1)"
say "selinux    : $(sh_ 'getenforce')"
say "uptime     : $(sh_ 'cat /proc/uptime')"
say "kernelsu   : $(sh_ 'grep -c kernelsu /proc/modules')"
say "zn-nsdaemon: ${INJ:-0}"
say "shamiko    : $(root_ 'ls /data/adb/modules/zygisk_shamiko/disable 2>/dev/null || echo enabled')"
root_ "$ZN status" | grep -E '^(zygote_states|inject_state|modules64|root_status)' | sed 's/^/             /'
say "========================================"
say "隐藏面自检：开 Ruru（com.byxiaorun.detector），除 开发者选项/USB调试 外应全绿"
