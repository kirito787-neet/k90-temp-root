#!/system/bin/sh
# softreboot_guard.sh —— 软重启保活 / 恢复控制台
#
# 必须在 root 通道下执行（内核补丁生效后）：
#   adb shell "/data/local/tmp/su_min --sock /data/local/tmp/.k90d \
#              --cmd 'sh /data/local/tmp/softreboot_guard.sh <动作>'"
#
# 原理（这是整个方案的地基，先看懂再跑）：
#   · 补丁落在**内核内存**（selinux_state / init_cred / commit_creds 文本）。
#     init 进程和内核都不重载 → 补丁在。
#   · 软重启 = 只重启 userspace 框架（zygote / system_server），内核原封不动。
#     所以补丁、以及不在 framework 里的守护进程都能活下来。
#   · 硬重启 / 掉电 / 内核 panic = 内核重新解压加载 → 补丁清零，root 消失。
#
# 动作:
#   arm        起守护 + 落 marker，登记到 /data/local/tmp
#   check      判断内核补丁是否还活着
#   softreboot 软重启并等框架回起（依赖 SELinux permissive，见下方说明）
#   verify     通过通道取一次 id
#   unarm      清掉 marker 与守护（交付前收尾）
set -u

MARKER=/data/local/tmp/.k90root
SOCK=/data/local/tmp/.k90d
SU=/data/local/tmp/su_min
LOG=/data/local/tmp/.k90.log

say() { echo "[$(date +%H:%M:%S 2>/dev/null || echo --:--:--)] $*" | tee -a "$LOG"; }

is_root() { [ "$(id -u 2>/dev/null)" = "0" ]; }

do_arm() {
    is_root || { say "arm: 当前非 root，先跑 lpe_harness.py run"; return 1; }
    if [ -S "$SOCK" ]; then
        say "arm: 通道已存在"
    else
        "$SU" --serve --sock "$SOCK" >/dev/null 2>&1 &
        sleep 1
    fi
    echo k90-ok > "$MARKER"
    chown 0:0 "$MARKER" 2>/dev/null
    chmod 600 "$MARKER"
    say "arm: marker=$(ls -l "$MARKER")"
    say "arm: sock=$([ -S "$SOCK" ] && echo ready || echo missing)"
}

do_check() {
    # 三个独立判据，任意两个成立就算补丁在
    n=0
    [ -f "$MARKER" ] && n=$((n+1))
    [ -S "$SOCK" ] && n=$((n+1))
    # kallsyms 首行高位非零 = kptr_restrict 已被绕过 = 内核内存被改过
    head -1 /proc/kallsyms 2>/dev/null | grep -qv '^0000000000000000' && n=$((n+1))
    say "check: 判据命中 $n/3"
    [ "$n" -ge 2 ] && return 0 || return 1
}

do_softreboot() {
    is_root || { say "softreboot: 需要 root"; return 1; }
    enforce=$(getprop ro.boot.selinux 2>/dev/null; cat /sys/fs/selinux/enforce 2>/dev/null)
    say "softreboot: selinux enforce=${enforce:-unknown}"
    case "$enforce" in
        0|"") : ;;
        *) say "softreboot: 仍在 enforcing。写 ctl.* 属性会被 property_service 拒绝，"
           say "            先在内核补丁里把 selinux_state.enforcing 置 0，再回来跑这一步"; return 1 ;;
    esac

    say "softreboot: 重启 zygote（内核不重载）"
    if [ -x /system/bin/stop ] && [ -x /system/bin/start ]; then
        /system/bin/stop >/dev/null 2>&1; sleep 2
        /system/bin/start >/dev/null 2>&1
        say "softreboot: 走 /system/bin/stop|start"
    else
        # 没有 stop/start 二进制时直接踢 system_server，init 会自动把它拉起来
        pid=$(pidof system_server 2>/dev/null)
        [ -n "$pid" ] || { say "softreboot: 找不到 system_server"; return 1; }
        kill -9 "$pid" 2>/dev/null
        say "softreboot: kill system_server($pid)"
    fi

    # 等框架回起：以设置提供者可用为标志，比等 boot_completed 稳（软重启不会重发它）
    i=0
    while [ $i -lt 60 ]; do
        if [ -n "$(pidof system_server 2>/dev/null)" ] && \
           settings get global device_provisioned >/dev/null 2>&1; then
            say "softreboot: 框架已回起，用时 ${i}s"
            do_check && say "softreboot: 补丁仍在，root 可用" || say "softreboot: 补丁不在了"
            return 0
        fi
        i=$((i+1)); sleep 1
    done
    say "softreboot: 60s 内框架未回起 —— 检查是否变成了真重启"
    return 1
}

do_verify() {
    "$SU" --sock "$SOCK" --cmd 'id; getenforce; getprop ro.boot.verifiedbootstate'
}

do_unarm() {
    pkill -f 'su_min --serve' 2>/dev/null
    rm -f "$MARKER" "$SOCK"
    say "unarm: 已清理 marker / socket / 守护"
}

case "${1:-check}" in
    arm)        do_arm ;;
    check)      do_check ;;
    softreboot) do_softreboot ;;
    verify)     do_verify ;;
    unarm)      do_unarm ;;
    *) echo "用法: $0 {arm|check|softreboot|verify|unarm}"; exit 2 ;;
esac
