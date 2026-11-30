#!/usr/bin/env bash
# build.sh —— NDK 交叉编译 aarch64 静态二进制
#
# 为什么用 -static：/data/local/tmp 下跑动态链接二进制要 LD_LIBRARY_PATH 指到
# /system/lib64，部分 domain 下 linker namespace 会拒绝加载；静态链接一次省掉全部麻烦。
#
# 用法:
#   ./build.sh surface_probe.c
#   ./build.sh su_min.c
#   ANDROID_NDK_HOME=/path/to/ndk ./build.sh all
set -euo pipefail

SDK="${ANDROID_SDK_ROOT:-${LOCALAPPDATA:-/c/Users/****/AppData/Local}/Android/Sdk}"
API=35                      # 与设备 ro.build.version.sdk 对齐；低于设备版本也能跑，高则装不上

find_ndk() {
  if [[ -n "${ANDROID_NDK_HOME:-}" && -d "$ANDROID_NDK_HOME" ]]; then
    echo "$ANDROID_NDK_HOME"; return
  fi
  if [[ -n "${ANDROID_NDK_ROOT:-}" && -d "$ANDROID_NDK_ROOT" ]]; then
    echo "$ANDROID_NDK_ROOT"; return
  fi
  for d in "$SDK"/ndk/*; do
    [[ -d "$d" ]] && { echo "$d"; return; }
  done
  return 1
}

NDK="$(find_ndk || true)"
if [[ -z "$NDK" ]]; then
  cat <<'EOF'
未找到 NDK。装一个（约 1.3GB）:

  Windows / Git Bash:
    "$LOCALAPPDATA/Android/Sdk/cmdline-tools/latest/bin/sdkmanager.bat" "ndk;27.2.12479018"

  或者直接下压缩包解压后设置环境变量:
    curl -L -o ndk.zip https://dl.google.com/android/repository/android-ndk-r27c-windows.zip
    unzip ndk.zip -d "$LOCALAPPDATA/Android/Sdk/"
    export ANDROID_NDK_HOME="$LOCALAPPDATA/Android/Sdk/android-ndk-r27c"

EOF
  exit 1
fi

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) HOST=windows-x86_64 ;;
  Darwin)               HOST=darwin-x86_64 ;;
  *)                    HOST=linux-x86_64 ;;
esac

CC="$NDK/toolchains/llvm/prebuilt/$HOST/bin/aarch64-linux-android${API}-clang"
[[ -x "$CC" ]] || { echo "编译器不存在: $CC"; exit 1; }

CFLAGS=(-O2 -static -fPIE -pie -Wall -Wextra -Wno-unused-parameter)

build_one() {
  local src="$1" out="${1%.c}"
  echo ">> $src"
  "$CC" "${CFLAGS[@]}" -o "$out" "$src"
  file "$out" 2>/dev/null | sed 's/^/   /' || true
  ls -l "$out" | awk '{print "   size:", $5}'
}

if [[ "${1:-}" == "all" ]]; then
  for f in *.c; do build_one "$f"; done
else
  build_one "${1:?用法: ./build.sh <file.c>|all}"
fi
