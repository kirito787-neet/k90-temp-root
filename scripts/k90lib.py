#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
k90lib.py —— adb 封装层。所有模块共用，只做三件事：找 adb、跑命令、传文件。
不在这里做任何策略判断，保持哑设备接口，方便单测替换成 mock。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterable, Sequence

# 脚本现在住在 scripts/ 下，仓库根是它的父目录。
# 用 name 判断而不是硬编码层级，脚本挪位置也不会再指向 scripts/out。
_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parent if _HERE.name == "scripts" else _HERE
OUT = ROOT / "out"
OUT.mkdir(exist_ok=True)

# adb 查找顺序：环境变量 > 常见安装位置 > PATH
_LOCALAPPDATA = os.environ.get("LOCALAPPDATA", "")
_ADB_CANDIDATES = [
    os.environ.get("ADB"),
    os.path.join(_LOCALAPPDATA, "Android", "platform-tools", "adb.exe") if _LOCALAPPDATA else None,
    os.path.join(_LOCALAPPDATA, "Android", "Sdk", "platform-tools", "adb.exe") if _LOCALAPPDATA else None,
    "/usr/bin/adb",
    "/usr/local/bin/adb",
]


def find_adb() -> str:
    for c in _ADB_CANDIDATES:
        if c and Path(c).exists():
            return str(c)
    w = shutil.which("adb")
    if w:
        return w
    raise SystemExit("adb 未找到：请设置环境变量 ADB 指向 adb.exe")


ADB = find_adb()


class ShellError(RuntimeError):
    pass


def _run(args: Sequence[str], timeout: int = 60, binary: bool = False):
    """底层执行。ADB 在 Windows 下会偶发握手超时，这里统一加重试，避免上层到处 try。"""
    last = None
    for attempt in range(3):
        try:
            p = subprocess.run(
                args,
                capture_output=True,
                timeout=timeout,
                text=not binary,
                encoding=None if binary else "utf-8",
                errors=None if binary else "replace",
            )
            # adb 有时候 0 退出但 stderr 带 daemon 启动信息，只需要 stdout
            return p
        except subprocess.TimeoutExpired as e:
            last = e
            time.sleep(0.8)
    raise ShellError(f"adb 执行超时 3 次: {args!r} ({last})")


def sh(cmd: str, timeout: int = 60) -> str:
    """在设备上执行一条 shell 命令，返回 stdout（已 strip \\r）。失败抛 ShellError。"""
    p = _run([ADB, "shell", cmd], timeout=timeout)
    out = (p.stdout or "").replace("\r", "")
    if p.returncode != 0:
        err = (p.stderr or "").replace("\r", "").strip()
        # 设备端 shell 的 returncode 不可靠（toybox 很多命令返回 1 但输出有效）
        # 所以这里只把「明确无输出且 stderr 非空」当成失败
        if not out.strip() and err:
            raise ShellError(f"{cmd} -> {err}")
    return out


def sh_try(cmd: str, timeout: int = 60) -> tuple[int, str, str]:
    """不抛异常版本，返回 (rc, stdout, stderr)。探测类命令一律用这个。"""
    p = _run([ADB, "shell", cmd], timeout=timeout)
    return (
        p.returncode,
        (p.stdout or "").replace("\r", "").strip(),
        (p.stderr or "").replace("\r", "").strip(),
    )


def push(local: Path | str, remote: str) -> None:
    p = _run([ADB, "push", str(local), remote], timeout=180)
    if p.returncode != 0:
        raise ShellError(f"push 失败 {local} -> {remote}: {p.stderr}")


def exec_out(local_bin: Path, args: str = "", timeout: int = 60) -> str:
    """把本地二进制推到 /data/local/tmp 并执行。exec 位在 Android 上对 tmp 目录有效。"""
    remote = f"/data/local/tmp/{local_bin.name}"
    push(local_bin, remote)
    sh(f"chmod 755 {remote}")
    rc, out, err = sh_try(f"{remote} {args}", timeout=timeout)
    return (out + ("\n" + err if err else "")).strip()


def devices() -> list[dict]:
    p = _run([ADB, "devices", "-l"], timeout=30)
    rows = []
    for line in (p.stdout or "").splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        d = {"serial": parts[0], "state": parts[1]}
        for kv in parts[2:]:
            if ":" in kv:
                k, v = kv.split(":", 1)
                d[k] = v
        rows.append(d)
    return rows


def require_device() -> dict:
    ds = [d for d in devices() if d["state"] == "device"]
    if not ds:
        raise SystemExit("没有处于 device 状态的 adb 设备：先开 USB 调试并授权本机")
    return ds[0]


def prop(name: str) -> str:
    return sh(f"getprop {name}").strip()


def prop_all() -> dict[str, str]:
    """一次性把全部 prop 拉回来，避免 200 次 adb 往返（每次往返 ~40ms，200 次就是 8s）。"""
    out = sh("getprop")
    d = {}
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("[") or "]: [" not in line:
            continue
        k, v = line[1:].split("]: [", 1)
        d[k] = v.rstrip("]")
    return d


def dump_json(name: str, obj) -> Path:
    p = OUT / name
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")
    return p


def log(msg: str) -> None:
    print(msg, flush=True)


def hr(title: str = "") -> None:
    if title:
        print(f"\n=== {title} ===", flush=True)
    else:
        print("-" * 60, flush=True)


if __name__ == "__main__":
    print("adb:", ADB)
    for d in devices():
        print(d)
