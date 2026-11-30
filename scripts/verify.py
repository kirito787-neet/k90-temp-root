#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify.py —— 全链路验收

不只看「有没有 root」，同时看「有没有把不该动的东西动了」。
BL / AVB / verity / 应用数量 / uptime 单调性都进验收表：任何一项变化都说明越界了。

两条链路会自动识别：
  KernelSU 链（当前）：su -c id 拿到 uid=0 → 查 su / context / kernelsu 模块 / Zygisk 注入
  su_min 链（历史）  ：靠 /data/local/tmp/.k90root + socket 通道，未启用时相关项标 SKIP

用法:
    python scripts/verify.py --baseline    # 动手前跑一次，落基线
    python scripts/verify.py               # 事后跑，与基线比对
"""
from __future__ import annotations

import argparse
import json
import sys

import k90lib as K

BASE = K.OUT / "verify_baseline.json"
MARKER = "/data/local/tmp/.k90root"
SOCK = "/data/local/tmp/.k90d"

rows: list[tuple[str, str, str]] = []      # (名称, PASS|FAIL|SKIP, 详情)


def check(name: str, ok: bool, detail: str = "") -> None:
    rows.append((name, "PASS" if ok else "FAIL", detail))


def skip(name: str, detail: str = "") -> None:
    rows.append((name, "SKIP", detail))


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


def ksu_probe() -> dict | None:
    """KernelSU 链存在时返回状态字典，否则 None。"""
    rc, out, _ = K.sh_try("su -c 'id'", timeout=30)
    if "uid=0" not in out:
        return None
    ctx = ""
    for tok in out.split():
        if tok.startswith("context="):
            ctx = tok.split("=", 1)[1]
    enf = K.sh_try("su -c getenforce")[1]
    mod = K.sh_try("grep -c '^kernelsu ' /proc/modules")[1]
    zn = K.sh_try("ps -A -o NAME | grep -c zn-nsdaemon")[1]
    return {"raw": out, "context": ctx, "enforce": enf, "modules": mod, "zn": zn}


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

    # ---------- 边界：任何时候都必须通过，与走哪条链无关
    K.hr("边界")
    check("BL 仍上锁", snap["flash_locked"] == "1", f"flash.locked={snap['flash_locked']}")
    check("AVB 仍 green", snap["vbstate"] == "green", f"verifiedbootstate={snap['vbstate']}")
    check("verity 未关闭", snap["veritymode"] == "enforcing", f"veritymode={snap['veritymode']}")
    check("构建指纹未变", not base or snap["fingerprint"] == base["fingerprint"],
          snap["fingerprint"].split("/")[-3] if "/" in snap["fingerprint"] else "")
    check("应用数量未变", not base or snap["n_packages"] == base["n_packages"],
          f"{snap['n_packages']} (基线 {base.get('n_packages', '-')})")
    check("/data 仍 rw 且 f2fs", "f2fs" in snap["data_type"] and "rw" in snap["data_type"],
          snap["data_type"][:60])

    if base.get("uptime"):
        try:
            now, was = float(snap["uptime"]), float(base["uptime"])
            check("内核未重启过", now >= was, f"uptime {was:.0f}s -> {now:.0f}s")
        except Exception:
            pass

    # ---------- root：先看 KernelSU
    ksu = ksu_probe()
    if ksu:
        K.hr("KernelSU 链")
        check("su 返回 uid=0", "uid=0" in ksu["raw"], ksu["raw"].split()[0])
        check("domain 是 u:r:ksu:s0", ksu["context"] == "u:r:ksu:s0", ksu["context"] or "未知")
        check("selinux 仍 Enforcing", ksu["enforce"] == "Enforcing", ksu["enforce"])
        try:
            n_mod = int(ksu["modules"] or 0)
        except ValueError:
            n_mod = 0
        check("kernelsu 模块在场", n_mod >= 1, f"{n_mod} 个")
        try:
            n_zn = int(ksu["zn"] or 0)
        except ValueError:
            n_zn = 0
        # 这是隐藏是否生效的唯一可信信号；zygote_states 在守护重启后会归零，不能当判据
        check("Zygisk 已注入 zygote", n_zn >= 1, f"zn-nsdaemon={n_zn}")

        K.hr("su_min 通道（当前未启用）")
        skip("root marker 存在且属主 root", "KSU 链下不适用")
        skip("通道 socket 存在", "KSU 链下不适用")
        skip("通道返回 uid=0", "KSU 链下不适用")
        skip("守护已脱离 adb 会话", "KSU 链下不适用")
        skip("selinux_state 已置 0", "KSU 链不需要关 SELinux")
        skip("kptr_restrict 已绕过", "KSU 链不需要")
    else:
        K.hr("su_min 链")
        st = K.sh_try(f"ls -l {MARKER}")[1]
        check("root marker 存在且属主 root", "root" in st and MARKER.split("/")[-1] in st, st)

        sock = K.sh_try(f"ls -l {SOCK}")[1]
        check("通道 socket 存在", SOCK.split("/")[-1] in sock, sock)

        _, out, _ = K.sh_try(f"/data/local/tmp/su_min --sock {SOCK} --cmd 'id'", timeout=30)
        check("通道返回 uid=0", "uid=0" in out, out.splitlines()[0] if out else "无响应")

        ps = K.sh_try("ps -A -o PID,PPID,UID,NAME | grep su_min | grep -v grep")[1]
        # 守护必须被 init(1) 收养，否则说明还挂在 adb 会话上，USB 一拔就死
        check("守护已脱离 adb 会话", " 1 " in ps, ps.replace("\n", " | ")[:80])

        K.hr("SELinux（软重启前置）")
        enf = K.sh_try("cat /sys/fs/selinux/enforce")[1]
        check("selinux_state 已置 0", enf.strip() == "0",
              f"enforce={enf or 'denied'}" + ("" if enf.strip() == "0"
              else " —— 内核补丁未改 selinux_state，软重启会被 property_service 拒绝"))

        kptr = K.sh_try("cat /proc/sys/kernel/kptr_restrict")[1]
        check("kptr_restrict 已绕过", kptr.strip() == "0", f"={kptr or 'denied'}")

    K.hr("结果")
    bad = sum(1 for _, s, _ in rows if s == "FAIL")
    for name, status, detail in rows:
        print(f"  [{status}] {name:<26} {detail}")
    ok = len(rows) - bad
    print(f"\n{ok}/{len(rows)} 通过" + (f"，{bad} 项 FAIL" if bad else ""))
    sys.exit(0 if bad == 0 else 1)


if __name__ == "__main__":
    main()
