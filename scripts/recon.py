#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
recon.py —— 目标机指纹与加固面采集。

为什么单独一个模块：临时 root 的可行性 100% 由「哪些面能从 uid 2000 / shell 域打到」决定，
而这一点每台机器都不一样。所有后续决策都读这个模块产出的 out/recon.json，
不在别处写死任何机型判断。

用法:
    python recon.py            # 采集 + 打印摘要
    python recon.py --json     # 只输出 json 路径
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

import k90lib as K

# 这些是决定内核 LPE 可行性的开关。值来自 zcat /proc/config.gz（世界可读）。
HARDEN_KEYS = [
    "CONFIG_CFI_CLANG",
    "CONFIG_SHADOW_CALL_STACK",
    "CONFIG_STACKPROTECTOR_STRONG",
    "CONFIG_FORTIFY_SOURCE",
    "CONFIG_HARDENED_USERCOPY",
    "CONFIG_INIT_ON_ALLOC_DEFAULT_ON",
    "CONFIG_INIT_ON_FREE_DEFAULT_ON",
    "CONFIG_SLAB_FREELIST_RANDOM",
    "CONFIG_SLAB_FREELIST_HARDENED",
    "CONFIG_RANDOM_KMALLOC_CACHES",
    "CONFIG_BUG_ON_DATA_CORRUPTION",
    "CONFIG_KASAN",
    "CONFIG_RANDOMIZE_BASE",
    "CONFIG_STATIC_USERMODEHELPER",
    "CONFIG_MODULE_SIG",
    "CONFIG_USER_NS",
    "CONFIG_IO_URING",
    "CONFIG_USERFAULTFD",
    "CONFIG_BPF_SYSCALL",
    "CONFIG_BPF_UNPRIV_DEFAULT_OFF",
    "CONFIG_CHECKPOINT_RESTORE",
    "CONFIG_SECURITY_SELINUX_DEVELOP",
]

PROPS = [
    "ro.product.model", "ro.product.device", "ro.product.brand",
    "ro.build.version.release", "ro.build.version.sdk",
    "ro.build.version.incremental", "ro.build.version.security_patch",
    "ro.build.fingerprint", "ro.build.type", "ro.build.tags",
    "ro.build.date", "ro.kernel.version",
    "ro.boot.verifiedbootstate", "ro.boot.flash.locked", "ro.boot.veritymode",
    "ro.secure", "ro.debuggable", "ro.secureboot.lockstate",
    "ro.board.platform", "ro.soc.model", "ro.soc.manufacturer",
    "ro.mi.os.version.name", "ro.mi.os.version.incremental", "ro.miui.build.region",
    "ro.product.cpu.abi",
]


def parse_config(txt: str) -> dict[str, str]:
    d = {}
    for line in txt.splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            k, v = line.split("=", 1)
            d[k] = v
    return d


def grade(hard: dict[str, str]) -> tuple[int, list[str]]:
    """给内核加固打个 0-10 的分。分数越高，公开 PoC 越难直接跑通。
    这不是严格度量，是把「CFI/SCS/init_on_alloc 这几个开关是否开」折算成一个可比较的数，
    用来判断值不值得投入时间。"""
    score = 0
    notes = []
    weights = {
        "CONFIG_CFI_CLANG": (3, "CFI 开：函数指针覆写类原语基本废掉"),
        "CONFIG_SHADOW_CALL_STACK": (2, "SCS 开：返回地址覆写类 ROP 链需要额外绕过"),
        "CONFIG_INIT_ON_ALLOC_DEFAULT_ON": (2, "分配即清零：未初始化 slab 泄漏类 PoC 失效"),
        "CONFIG_SLAB_FREELIST_HARDENED": (1, "freelist 加固：堆喷可控性下降"),
        "CONFIG_SLAB_FREELIST_RANDOM": (1, "freelist 随机：布局不可预测"),
        "CONFIG_HARDENED_USERCOPY": (1, "usercopy 加固：越界拷贝直接 panic"),
        "CONFIG_BUG_ON_DATA_CORRUPTION": (1, "链表损坏直接 BUG：错误利用=死机而非降级"),
        "CONFIG_KASAN": (1, "KASAN 在：越界立即报错，容错窗口为零"),
    }
    for key, (w, why) in weights.items():
        if hard.get(key) == "y":
            score += w
            notes.append(why)
    return min(score, 10), notes


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    dev = K.require_device()
    K.log(f"设备: {dev['serial']}  product={dev.get('product')} model={dev.get('model')}")

    props = {p: K.sh_try(f"getprop {p}")[1] for p in PROPS}

    # 内核配置：/proc/config.gz 在多数 GKI 上是 0444，shell 可读。读不到就退化为空。
    rc, cfg_txt, err = K.sh_try("zcat /proc/config.gz", timeout=60)
    if rc != 0 or not cfg_txt:
        rc, cfg_txt, err = K.sh_try("cat /proc/config.gz", timeout=60)
    cfg = parse_config(cfg_txt) if cfg_txt.startswith("CONFIG_") or "CONFIG_" in cfg_txt[:200] else {}
    (K.OUT / "kernel_config.txt").write_text(cfg_txt, encoding="utf-8", errors="replace")

    hard = {k: cfg.get(k, "n") for k in HARDEN_KEYS}
    score, notes = grade(hard)

    # 内核符号可见性：能不能拿到 kallsyms 决定 LPE 需不需要自己搞 KASLR 泄漏
    kallsyms_readable = K.sh_try("head -1 /proc/kallsyms")[1].startswith("0000")
    # 管道会把 dmesg 的 rc 吃掉，只能看 stderr 有没有 Permission denied，或者有无实际输出
    d_rc, d_out, d_err = K.sh_try("dmesg 2>&1 | head -1")
    dmesg_ok = bool(d_out) and "Permission denied" not in d_out and "not permitted" not in d_out

    # 身份与域
    ident = K.sh_try("id")[1]
    selinux = K.sh_try("getenforce")[1]
    status = K.sh_try(
        "grep -E '^(Seccomp|NoNewPrivs|CapEff|CapBnd|CapPrm)' /proc/self/status"
    )[1]

    # 挂载：/system 只读 erofs 说明没有任何「写分区」路径，只能走内存
    mounts = K.sh_try("mount")[1]
    ro_parts = re.findall(r"^(\S+) on (/\S*) type (\S+) \((ro|rw)", mounts, re.M)

    # 攻击面规模
    n_sys = K.sh_try("pm list packages -s | wc -l")[1]
    n_all = K.sh_try("pm list packages | wc -l")[1]
    svc = K.sh_try("service list")[1]
    miui_svc = [l.split()[1].rstrip(":") for l in svc.splitlines()
                if re.search(r"miui|xiaomi|hyper", l, re.I) and ":" in l]

    tmp_exec = "WRITABLE_OK" in K.sh_try(
        "echo x > /data/local/tmp/_probe && chmod 755 /data/local/tmp/_probe && "
        "cat /data/local/tmp/_probe && rm -f /data/local/tmp/_probe && echo WRITABLE_OK"
    )[1]

    result = {
        "device": dev,
        "props": props,
        "identity": {"id": ident, "selinux": selinux, "status": status},
        "kernel": {
            "uname": K.sh_try("uname -a")[1],
            "version": props.get("ro.kernel.version"),
            "config_count": len(cfg),
            "hardening": hard,
            "hardening_score": score,
            "hardening_notes": notes,
            "kallsyms_readable": kallsyms_readable,
            "dmesg_readable": dmesg_ok,
        },
        "storage": {
            "readonly_partitions": [f"{m} ({t})" for _, m, t, s in ro_parts if s == "ro"][:12],
            "separate_data_rw": any(m == "/data" and s == "rw" for _, m, _, s in ro_parts),
        },
        "surface": {
            "system_packages": int(n_sys) if n_sys.isdigit() else -1,
            "all_packages": int(n_all) if n_all.isdigit() else -1,
            "binder_services": len([l for l in svc.splitlines() if ":" in l]),
            "miui_services": miui_svc,
            "tmp_executable": tmp_exec,
        },
    }

    p = K.dump_json("recon.json", result)

    if args.json:
        print(p)
        return

    K.hr("指纹")
    for k in ("ro.product.model", "ro.product.device", "ro.build.fingerprint",
              "ro.build.version.security_patch", "ro.kernel.version",
              "ro.boot.flash.locked", "ro.boot.verifiedbootstate",
              "ro.build.type", "ro.debuggable"):
        print(f"  {k:<38} {props.get(k,'')}")

    K.hr("运行身份")
    print("  " + ident)
    print(f"  SELinux: {selinux}")
    for line in status.splitlines():
        print("  " + line)

    K.hr(f"内核加固 评分 {score}/10")
    for n in notes:
        print("  ! " + n)
    print(f"  kallsyms 可读: {kallsyms_readable}   dmesg 可读: {dmesg_ok}")

    K.hr("存储")
    print("  只读分区: " + ", ".join(result["storage"]["readonly_partitions"][:6]))
    print(f"  /data 独立可写: {result['storage']['separate_data_rw']}")

    K.hr("攻击面")
    print(f"  系统应用 {n_sys} / 总计 {n_all}")
    print(f"  binder 服务 {result['surface']['binder_services']}，其中小米私有 {len(miui_svc)}")
    print(f"  /data/local/tmp 可执行: {tmp_exec}")

    print(f"\n写入: {p}")


if __name__ == "__main__":
    main()
