#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify.py —— 全链路验收

不只看「有没有 root」，同时看「有没有把不该动的东西动了」。
BL 状态、AVB 状态、应用数量、uptime 单调性都进验收表：任何一项变化都说明
方案越界了（例如误触发 verity、误重启），必须回退。

用法:
    python verify.py --baseline      # 在动手前跑一次，落基线
    python verify.py                 # 事后跑，与基线比对
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import k90lib as K

BASE = K.OUT / "verify_baseline.json"
MARKER = "/data/local/tmp/.k90root"
SOCK = "/data/local/tmp/.k90d"

rows: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    rows.append((name, ok, detail))


def snapshot() -> dict:
    return {
        "uptime": K.sh_try("cat /proc/uptime")[1].split()[0],
        "flash_locked": K.sh_try("getprop ro.boot.flash.locked")[1],
        "vbstate": K.sh_try("getprop ro.boot.verifiedbootstate")[1],
        "veritymode": K.sh_try("getprop ro.boot.veritymode")[1],
        "fingerprint": K.sh_try("getprop ro.build.fingerprint")[1],
        "n_packages": K.sh_try("pm list packages | wc -l")[1],
        "data_type": K.sh_try("mount | grep ' /data '")[1],
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline", action="store_true")
    ns = ap.parse_args()

    K.require_device()
    snap = snapshot()

    if ns.baseline:
        BASE.write_text(json.dumps(snap, indent=2, ensure_ascii=False), encoding="utf-8")
        K.log(f"基线已写入 {BASE}")
        for k, v in snap.items():
            K.log(f"  {k:<14} {v}")
        return

    base = json.loads(BASE.read_text(encoding="utf-8")) if BASE.exists() else {}

    # ---------- 无副作用项：任何时候都必须通过
    K.hr("边界")
    check("BL 仍上锁", snap["flash_locked"] == "1", f"flash.locked={snap['flash_locked']}")
    check("AVB 仍 green", snap["vbstate"] == "green", f"verifiedbootstate={snap['vbstate']}")
    check("verity 未关闭", snap["veritymode"] == "enforcing", f"veritymode={snap['veritymode']}")
    check("构建指纹未变", not base or snap["fingerprint"] == base["fingerprint"],
          snap["fingerprint"].split("/")[-3] if "/" in snap["fingerprint"] else "")
    check("应用数量未变", not base or snap["n_packages"] == base["n_packages"],
          f"{snap['n_packages']} (基线 {base.get('n_packages','-')})")
    check("/data 仍 rw 且 f2fs", "f2fs" in snap["data_type"] and "rw" in snap["data_type"],
          snap["data_type"][:60])

    if base.get("uptime"):
        try:
            now, was = float(snap["uptime"]), float(base["uptime"])
            check("内核未重启过", now >= was, f"uptime {was:.0f}s -> {now:.0f}s")
        except Exception:
            pass

    # ---------- root 相关
    K.hr("root 通道")
    st = K.sh_try(f"ls -l {MARKER}")[1]
    check("root marker 存在且属主 root", "root" in st and MARKER.split("/")[-1] in st, st)

    sock = K.sh_try(f"ls -l {SOCK}")[1]
    check("通道 socket 存在", SOCK.split("/")[-1] in sock, sock)

    rc, out, _ = K.sh_try(f"/data/local/tmp/su_min --sock {SOCK} --cmd 'id'", timeout=30)
    check("通道返回 uid=0", "uid=0" in out, out.splitlines()[0] if out else "无响应")

    ps = K.sh_try("ps -A -o PID,PPID,UID,NAME | grep su_min | grep -v grep")[1]
    # 守护必须被 init(1) 收养，否则说明还挂在 adb 会话上，USB 一拔就死
    detached = " 1 " in ps
    check("守护已脱离 adb 会话", detached, ps.replace("\n", " | ")[:80])

    # ---------- SELinux（软重启的前提）
    K.hr("SELinux（软重启前置）")
    enf = K.sh_try("cat /sys/fs/selinux/enforce")[1]
    check("selinux_state 已置 0", enf.strip() == "0",
          f"enforce={enf or 'denied'}" + ("" if enf.strip() == "0"
          else " —— 内核补丁未改 selinux_state，软重启会被 property_service 拒绝"))

    kptr = K.sh_try("cat /proc/sys/kernel/kptr_restrict")[1]
    check("kptr_restrict 已绕过", kptr.strip() == "0", f"={kptr or 'denied'}")

    K.hr("结果")
    bad = 0
    for name, ok, detail in rows:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<26} {detail}")
        if not ok:
            bad += 1
    print(f"\n{len(rows) - bad}/{len(rows)} 通过")
    sys.exit(0 if bad == 0 else 1)


if __name__ == "__main__":
    main()
