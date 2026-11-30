#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lpe_harness.py —— 内核 LPE 执行流水线

为什么要有 harness：手工跑 PoC 最致命的问题是「不知道有没有 panic」。
内核崩溃时 adb 会静默断连，几秒后设备重启，看起来像"命令没返回"。
这个模块在跑之前记录 uptime，跑之后对比，uptime 变小 = 内核 panic 重启 = 违反
「不能重启」约束，必须立刻停手，不能继续堆 PoC。

子命令:
    preflight                 前提自检（不满足就别往下走）
    probe                     编译并运行 surface_probe，拿到面可达性表
    run --poc DIR             编译 DIR 下所有 .c 并执行，判活 + 判 panic
    rootcheck                 用 su_min 客户端验证 root 通道
    status                    marker / 守护 / SELinux 当前状态
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import k90lib as K

ROOT = Path(__file__).resolve().parent
MARKER = "/data/local/tmp/.k90root"
SU_SOCK = "/data/local/tmp/.k90d"


# ---------------------------------------------------------------- 工具函数

def uptime() -> float | None:
    rc, out, _ = K.sh_try("cat /proc/uptime")
    try:
        return float(out.split()[0])
    except Exception:
        return None


def wait_device(timeout: int = 90) -> bool:
    """设备掉线后等待重连。返回 True 表示回来了（说明是重启，不是真变砖）。"""
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            for d in K.devices():
                if d["state"] == "device":
                    return True
        except Exception:
            pass
        time.sleep(2)
    return False


def ndk_cc() -> str | None:
    cands = []
    if os.environ.get("ANDROID_NDK_HOME"):
        cands.append(Path(os.environ["ANDROID_NDK_HOME"]))
    if os.environ.get("ANDROID_NDK_ROOT"):
        cands.append(Path(os.environ["ANDROID_NDK_ROOT"]))
    sdk = Path(os.environ.get("ANDROID_SDK_ROOT",
                              str(Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk")))
    if (sdk / "ndk").exists():
        cands += sorted((sdk / "ndk").iterdir(), reverse=True)
    for n in cands:
        if not n.exists():
            continue
        for host in ("windows-x86_64", "darwin-x86_64", "linux-x86_64"):
            for api in ("37", "36", "35", "34"):
                cc = n / "toolchains" / "llvm" / "prebuilt" / host / f"aarch64-linux-android{api}-clang"
                if cc.exists():
                    return str(cc)
    return None


def compile_c(sources: list[Path], out: Path, extra: list[str] | None = None) -> bool:
    cc = ndk_cc()
    if not cc:
        K.log("  ! NDK 缺失，无法交叉编译。先跑 build.sh 看安装命令")
        return False
    cmd = [cc, "-O2", "-static", "-fPIE", "-pie", "-w",
           "-I", str(ROOT), "-o", str(out)] + [str(s) for s in sources] + (extra or [])
    K.log("  $ " + " ".join(cmd[-6:]))
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        K.log("  编译失败:")
        K.log((p.stderr or "")[-3000:])
        return False
    K.log(f"  OK  {out.name}  {out.stat().st_size} bytes")
    return True


# ---------------------------------------------------------------- 子命令

def preflight() -> bool:
    ok = True
    K.hr("1. 设备")
    try:
        dev = K.require_device()
        K.log(f"  [OK] {dev['serial']} product={dev.get('product')}")
    except SystemExit as e:
        K.log(f"  [FAIL] {e}")
        return False

    K.hr("2. 关键 prop")
    checks = {
        "ro.boot.flash.locked": ("1", "BL 必须仍上锁，否则直接走正规 root，不用这套"),
        "ro.debuggable": ("0", "user 构建，adbd 不能 --root"),
        "ro.build.type": ("user", ""),
    }
    for p, (want, why) in checks.items():
        got = K.sh_try(f"getprop {p}")[1]
        good = got == want
        ok &= good
        K.log(f"  [{'OK' if good else 'FAIL'}] {p}={got}" + (f"  ({why})" if why else ""))

    K.hr("3. 可写可执行目录")
    rc, out, _ = K.sh_try(
        "printf '\\177ELF' > /data/local/tmp/.x && chmod 755 /data/local/tmp/.x && "
        "test -x /data/local/tmp/.x && rm -f /data/local/tmp/.x && echo EXEC_OK")
    good = "EXEC_OK" in out
    ok &= good
    K.log(f"  [{'OK' if good else 'FAIL'}] /data/local/tmp 可执行")

    K.hr("4. 工具链")
    cc = ndk_cc()
    if cc:
        K.log(f"  [OK] {cc}")
    else:
        ok = False
        K.log("  [FAIL] NDK 未安装 —— 见 build.sh 里的安装命令")

    K.hr("5. 内核面")
    rc, cfg, _ = K.sh_try("zcat /proc/config.gz")
    score = 0
    if len(cfg) > 1000:
        for k, w in [("CONFIG_CFI_CLANG=y", 3), ("CONFIG_SHADOW_CALL_STACK=y", 2),
                     ("CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y", 2),
                     ("CONFIG_SLAB_FREELIST_HARDENED=y", 1),
                     ("CONFIG_BUG_ON_DATA_CORRUPTION=y", 1),
                     ("CONFIG_KASAN=y", 1)]:
            if k in cfg:
                score += w
        K.log(f"  加固分 {score}/10（≥6 时公开 PoC 基本跑不通）")
    else:
        K.log("  [WARN] /proc/config.gz 不可读，无法评估加固")

    K.hr("结论")
    K.log("  " + ("可以进入 probe / run" if ok else "前提不满足，先解决 FAIL 项"))
    return ok


def probe() -> None:
    src = ROOT / "surface_probe.c"
    out = ROOT / "surface_probe"
    K.hr("编译 surface_probe")
    if not compile_c([src], out):
        sys.exit(1)
    K.hr("执行")
    up0 = uptime()
    print(K.exec_out(out, timeout=90))
    up1 = uptime()
    if up0 is not None and up1 is not None and up1 < up0:
        K.log("\n!! 执行期间设备重启过（uptime 回退），有内核异常，停止继续探测")


def run(poc: Path, timeout: int) -> None:
    if not poc.is_dir():
        raise SystemExit(f"PoC 目录不存在: {poc}")
    srcs = sorted(poc.glob("*.c"))
    if not srcs:
        raise SystemExit(f"{poc} 下没有 .c")

    K.hr("基线快照")
    up0 = uptime()
    K.log(f"  uptime={up0}s")
    K.sh_try(f"rm -f {MARKER}")

    out = ROOT / "poc_build"
    suffix = ".exe" if os.name == "nt" else ""
    # k90_post.c 始终链接进去，保证 PoC 有统一的落地通道
    out = out.with_suffix(suffix)
    K.hr(f"编译 {len(srcs)} 个源文件 + k90_post.c")
    if not compile_c(srcs + [ROOT / "k90_post.c"], out):
        sys.exit(1)

    K.hr("推送并执行")
    remote = f"/data/local/tmp/{out.stem}"
    K.push(out, remote)
    K.sh(f"chmod 755 {remote}")
    t0 = time.time()
    rc, sout, serr = K.sh_try(f"{remote}", timeout=timeout)
    dt = time.time() - t0
    K.log(f"  退出码 {rc}，耗时 {dt:.1f}s")
    if sout:
        print(sout)

    K.hr("判活")
    up1 = uptime()
    if up1 is None:
        K.log("  !! adb 失联，等待重连 …")
        if wait_device(90):
            K.log("  !! 设备重启了 —— 内核 panic。本次 PoC 判定为不可用，且已违反"
                  "「不得重启」约束，不要再重复执行同一个样本")
        else:
            K.log("  !! 90s 未重连，按 9008/售后流程处理")
        sys.exit(2)

    if up0 is not None and up1 < up0:
        K.log(f"  !! uptime {up0:.0f} -> {up1:.0f}，内核重启，PoC 不可用")
        sys.exit(2)

    K.log(f"  uptime {up0:.0f} -> {up1:.0f}，内核未重启")
    st = K.sh_try(f"ls -l {MARKER}")[1]
    if MARKER.split("/")[-1] in st and " root " in st:
        K.log(f"  [PASS] marker 属主 root: {st}")
        K.log("  [PASS] 已拿到 root，下一步跑 softreboot_guard.sh arm")
    else:
        K.log(f"  [FAIL] 无 root marker（{st or '不存在'}）")
        K.log("  可能原因: cred 结构偏移不匹配 / CFI 命中 / SELinux 拒绝 / 原语未成功")
        sys.exit(1)


def rootcheck(cmd: str) -> None:
    K.hr("root 通道验证")
    rc, out, err = K.sh_try(f"/data/local/tmp/su_min --sock {SU_SOCK} --cmd '{cmd}'", timeout=60)
    print(out or err)
    if "uid=0" in out:
        K.log("[PASS] root 通道可用")
    else:
        K.log("[FAIL] 通道不可用")


def status() -> None:
    up = uptime()
    K.hr("状态")
    K.log(f"  uptime        {up:.0f}s" if up else "  uptime        ?")
    K.log(f"  marker        {K.sh_try(f'ls -l {MARKER}')[1] or '无'}")
    K.log(f"  su_sock       {K.sh_try(f'ls -l {SU_SOCK}')[1] or '无'}")
    K.log(f"  selinux       {K.sh_try('getenforce')[1]}")
    K.log(f"  kptr_restrict {K.sh_try('cat /proc/sys/kernel/kptr_restrict')[1] or 'denied'}")
    K.log(f"  kallsyms首行  {K.sh_try('head -1 /proc/kallsyms')[1] or 'denied'}")
    K.log(f"  守护进程      {K.sh_try('ps -A | grep su_min | grep -v grep')[1] or '无'}")


def main() -> None:
    ap = argparse.ArgumentParser(description="内核 LPE 执行流水线")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("preflight")
    sub.add_parser("probe")
    r = sub.add_parser("run")
    r.add_argument("--poc", required=True, type=Path)
    r.add_argument("--timeout", type=int, default=120)
    rc_ = sub.add_parser("rootcheck")
    rc_.add_argument("--cmd", default="id; getenforce")
    sub.add_parser("status")

    ns = ap.parse_args()
    if ns.cmd == "preflight":
        sys.exit(0 if preflight() else 1)
    elif ns.cmd == "probe":
        probe()
    elif ns.cmd == "run":
        run(ns.poc, ns.timeout)
    elif ns.cmd == "rootcheck":
        rootcheck(ns.cmd)
    elif ns.cmd == "status":
        status()


if __name__ == "__main__":
    main()
