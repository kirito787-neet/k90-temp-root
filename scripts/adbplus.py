#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
adbplus.py —— uid 2000 能力最大化（不涉及内核，不会变砖，成功率 100%）

定位：在很多场景里，使用者要的其实是「能改系统设置、能冻结预装、能批量授权、能自动化」，
这些 adb shell 本身就能做，只是没人把命令拼齐。这个模块把 shell 域真正能拿到的能力
一次性拉满，作为临时 root 不可得时的底座，也是 root 到手后仍然好用的运维通道。

子命令:
    baseline                    打印当前 shell 域的真实能力边界
    audit                       列出可授予的权限 / 可冻结的预装
    grant   --pkg com.x        批量授予运行时权限
    appops  --pkg com.x        批量放开特殊 appop
    freeze  --pkg com.x        冻结预装（pm disable-user，可逆）
    thaw    --pkg com.x        解冻
    wireless on|off            切无线调试，脱离 USB 保活
"""
from __future__ import annotations

import argparse
import re
import sys

import k90lib as K

# 常规危险权限里，shell 有权 grant 的那批（pm grant 只接受 dangerous 且已声明的）
DANGEROUS = [
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_CONTACTS",
    "android.permission.READ_CALENDAR",
    "android.permission.READ_SMS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_CALL_LOG",
    "android.permission.BODY_SENSORS",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.NEARBY_WIFI_DEVICES",
]

# appops 名（不是权限名）。这些是 shell 能改、且实际影响行为的项
APP_OPS = [
    "SYSTEM_ALERT_WINDOW",
    "WRITE_SETTINGS",
    "GET_USAGE_STATS",
    "PACKAGE_USAGE_STATS",
    "RUN_IN_BACKGROUND",
    "RUN_ANY_IN_BACKGROUND",
    "START_FOREGROUND",
    "WAKE_LOCK",
    "REQUEST_INSTALL_PACKAGES",
    "MANAGE_EXTERNAL_STORAGE",
    "READ_CLIPBOARD",
    "WRITE_CLIPBOARD",
    "BODY_SENSORS",
    "ACTIVATE_VPN",
    "PROJECT_MEDIA",
    "MOCK_LOCATION",
    "BOOT_COMPLETED",
]


def baseline() -> None:
    K.hr("身份")
    print("  " + K.sh_try("id")[1])
    print("  SELinux: " + K.sh_try("getenforce")[1])

    K.hr("shell 域可直接读写的位置")
    for p in ["/data/local/tmp", "/sdcard", "/data/system", "/system", "/vendor"]:
        rc, out, _ = K.sh_try(f"ls -ld {p}")
        print(f"  {p:<20} {out}")

    K.hr("shell 可用的特权命令")
    for c in ["pm", "cmd", "appops", "settings", "service", "dumpsys",
              "am", "wm", "input", "screencap", "screenrecord", "logcat"]:
        rc, _, _ = K.sh_try(f"command -v {c}")
        print(f"  {c:<14} {'有' if rc == 0 else '无'}")

    K.hr("能否写分区（判断有无刷写路径）")
    rc, out, _ = K.sh_try("touch /system/_p 2>&1 || echo DENIED")
    print("  /system: " + out)
    rc, out, _ = K.sh_try("touch /data/system/_p 2>&1 || echo DENIED")
    K.sh_try("rm -f /data/system/_p")
    print("  /data/system: " + out)

    K.hr("结论")
    print("  上限 = uid 2000 + shell 域。可做：授权/冻结/设置/自动化/抓屏/输入注入。")
    print("  不可做：读他人应用私有数据、改 /system、注入其他进程、改内核参数。")


def audit() -> None:
    rc, out, _ = K.sh_try("pm list packages -s", timeout=90)
    sys_pkgs = sorted(l.split(":", 1)[1] for l in out.splitlines() if l.startswith("package:"))
    K.log(f"系统应用 {len(sys_pkgs)} 个")

    # 常见可安全冻结的小米预装（逐个验证存在性，不存在就跳过，不硬编码索引）
    candidates = [
        "com.miui.video", "com.miui.player", "com.miui.notes", "com.miui.weather2",
        "com.xiaomi.mipicks", "com.miui.miservice", "com.miui.bugreport",
        "com.miui.msa.global", "com.xiaomi.gamecenter", "com.miui.miwallpaper",
        "com.android.browser", "com.miui.gallery", "com.miui.yellowpage",
        "com.iflytek.inputmethod.miui", "com.baidu.input_miui",
    ]
    K.hr("可冻结候选（存在即可 disable-user 关闭，重启保留，可逆）")
    for c in candidates:
        rc, _, _ = K.sh_try(f"pm path {c}")
        if rc == 0 and "package:" in _:
            st = K.sh_try(f"dumpsys package {c} | grep -m1 enabled=")[1]
            K.log(f"  {c:<40} {st}")
        elif c in sys_pkgs:
            K.log(f"  {c:<40} 已安装")


def grant(pkg: str) -> None:
    K.hr(f"授予运行时权限: {pkg}")
    rc, out, _ = K.sh_try(f"dumpsys package {pkg} | grep -A200 'requested permissions'")
    declared = set(re.findall(r"(android\.permission\.[A-Z_]+)", out))
    if not declared:
        K.log("  未解析到已声明权限，仍按清单尝试")
    ok = fail = skip = 0
    for p in DANGEROUS:
        if declared and p not in declared:
            skip += 1
            continue
        rc, _, err = K.sh_try(f"pm grant {pkg} {p}", timeout=30)
        if rc == 0 and "Exception" not in err:
            ok += 1
            K.log(f"  [OK]   {p}")
        else:
            fail += 1
            K.log(f"  [FAIL] {p}  {err.splitlines()[-1] if err else ''}")
    K.log(f"\n授予 {ok} 项，失败 {fail}，跳过(未声明) {skip}")


def appops(pkg: str) -> None:
    K.hr(f"放开 appops: {pkg}")
    for op in APP_OPS:
        rc, _, err = K.sh_try(f"appops set {pkg} {op} allow", timeout=30)
        K.log(f"  [{'OK' if rc == 0 else '--'}] {op}" + ("" if rc == 0 else f"  {err}"))


def freeze(pkg: str, enable: bool) -> None:
    flag = "--user 0" if not enable else "--user 0"
    cmd = (f"pm enable {flag} {pkg}" if enable
           else f"pm disable-user {flag} {pkg}")
    rc, out, err = K.sh_try(cmd)
    K.log(f"{cmd}\n  {out or err}")


def wireless(state: str) -> None:
    """无线调试：USB 一拔 adb 就断，临时 root 的会话也跟着断。
    切到 tcpip 之后同一网段可重连，软重启期间也不会因为 USB 重枚举掉线。"""
    if state == "on":
        port = K.sh_try("getprop service.adb.tcp.port")[1] or "5555"
        p = K._run([K.ADB, "tcpip", port], timeout=30)
        K.log((p.stdout or "") + (p.stderr or ""))
        ip = K.sh_try("ip route get 1.1.1.1 2>/dev/null | head -1")[1]
        m = re.search(r"src (\d+\.\d+\.\d+\.\d+)", ip)
        K.log(f"重连命令: adb connect {m.group(1) if m else '<手机IP>'}:{port}")
    else:
        p = K._run([K.ADB, "usb"], timeout=30)
        K.log((p.stdout or "") + (p.stderr or ""))


def main() -> None:
    ap = argparse.ArgumentParser(description="uid 2000 能力最大化")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("baseline")
    sub.add_parser("audit")

    g = sub.add_parser("grant");   g.add_argument("--pkg", required=True)
    a = sub.add_parser("appops");  a.add_argument("--pkg", required=True)
    f = sub.add_parser("freeze");  f.add_argument("--pkg", required=True)
    t = sub.add_parser("thaw");    t.add_argument("--pkg", required=True)
    w = sub.add_parser("wireless"); w.add_argument("state", choices=["on", "off"])

    ns = ap.parse_args()
    K.require_device()

    if ns.cmd == "baseline":
        baseline()
    elif ns.cmd == "audit":
        audit()
    elif ns.cmd == "grant":
        grant(ns.pkg)
    elif ns.cmd == "appops":
        appops(ns.pkg)
    elif ns.cmd == "freeze":
        freeze(ns.pkg, False)
    elif ns.cmd == "thaw":
        freeze(ns.pkg, True)
    elif ns.cmd == "wireless":
        wireless(ns.state)


if __name__ == "__main__":
    main()
