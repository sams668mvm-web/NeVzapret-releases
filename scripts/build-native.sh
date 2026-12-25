#!/usr/bin/env bash
# Собирает два нативных компонента для Android и кладёт их в app/src/main/jniLibs/<abi>/:
#   libtpws.so              - tpws из проекта zapret (запускается приложением как процесс)
#   libhev-socks5-tunnel.so - tun -> SOCKS5 (подключается через JNI)
#
# Версии зафиксированы (тег + точный коммит), сборка воспроизводима. Если тег уехал на другой коммит,
# сборка остановится с ошибкой.
# ABI: arm64-v8a и armeabi-v7a обязательные (ошибка сборки = ошибка скрипта),
#      x86_64 и x86 необязательные (если не собрались, пропускаются, это видно в таблице).
# Каждая библиотека проверяется: readelf должен показать нужную архитектуру.
# Итог пишется в app/src/main/assets/native-versions.txt, его показывает отчёт диагностики.
#
# Нужны: Linux (или WSL), git, Android NDK (ANDROID_NDK_HOME).
# Обычно этот скрипт запускает GitHub Actions (.github/workflows/build.yml).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NDK="${ANDROID_NDK_HOME:?Задайте ANDROID_NDK_HOME (путь к Android NDK)}"
API=24

ZAPRET_REPO="https://github.com/bol-van/zapret.git"
ZAPRET_TAG="v72.13"
ZAPRET_SHA="87e058624c72863db53bdaf7fb6f16576dddb6ab"
HEV_REPO="https://github.com/heiher/hev-socks5-tunnel.git"
HEV_TAG="2.21.0"
HEV_SHA="74a76b9eca60f34b72f333f8664d353a0c9adf20"

REQUIRED_ABIS=(arm64-v8a armeabi-v7a)
OPTIONAL_ABIS=(x86_64 x86)

BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
WORK="$ROOT/build-native"
OUT="$ROOT/app/src/main/jniLibs"
ASSETS="$ROOT/app/src/main/assets"

cc_for() {
  case "$1" in
    arm64-v8a)   echo "aarch64-linux-android${API}-clang" ;;
    armeabi-v7a) echo "armv7a-linux-androideabi${API}-clang" ;;
    x86_64)      echo "x86_64-linux-android${API}-clang" ;;
    x86)         echo "i686-linux-android${API}-clang" ;;
  esac
}
machine_for() {
  case "$1" in
    arm64-v8a)   echo "AArch64" ;;
    armeabi-v7a) echo "ARM" ;;
    x86_64)      echo "Advanced Micro Devices X86-64" ;;
    x86)         echo "Intel 80386" ;;
  esac
}

fetch_pinned() { # repo tag sha dir
  local repo="$1" tag="$2" sha="$3" dir="$4"
  mkdir -p "$dir"
  git -C "$dir" init -q
  git -C "$dir" remote add origin "$repo"
  git -C "$dir" fetch -q --depth 1 origin "$sha"
  git -C "$dir" checkout -q FETCH_HEAD
  local got
  got="$(git -C "$dir" rev-parse HEAD)"
  if [ "$got" != "$sha" ]; then
    echo "ОШИБКА: $repo $tag: ожидался коммит $sha, получен $got" >&2
    exit 1
  fi
  echo "    $repo $tag = $got"
}

rm -rf "$WORK" "$OUT"
mkdir -p "$WORK" "$ASSETS"

echo "==> Скачиваю исходники (зафиксированные версии)"
fetch_pinned "$ZAPRET_REPO" "$ZAPRET_TAG" "$ZAPRET_SHA" "$WORK/zapret"
fetch_pinned "$HEV_REPO" "$HEV_TAG" "$HEV_SHA" "$WORK/hev"
git -C "$WORK/hev" submodule update --init --recursive --depth 1

# tpws вызывает __android_log_print, а liblog на сборочной машине линкер не находит.
# Для нас лог не нужен, поэтому подставляем пустую заглушку.
cat > "$WORK/logstub.c" <<'EOF2'
int __android_log_print(int prio, const char *tag, const char *fmt, ...) { return 0; }
int __android_log_write(int prio, const char *tag, const char *text) { return 0; }
EOF2

build_tpws() { # abi
  local abi="$1"
  mkdir -p "$OUT/$abi"
  "$BIN/$(cc_for "$abi")" -std=gnu99 -Os -fPIE -pie -s \
    -o "$OUT/$abi/libtpws.so" \
    "$WORK"/zapret/tpws/*.c "$WORK/logstub.c" \
    -lz
}

build_hev() { # abi
  local abi="$1" proj="$WORK/ndk-$1"
  mkdir -p "$proj/jni"
  ln -s "$WORK/hev" "$proj/jni/hev-socks5-tunnel"
  cat > "$proj/jni/Android.mk" <<'EOF3'
include $(call all-subdir-makefiles)
EOF3
  cat > "$proj/jni/Application.mk" <<EOF3
APP_OPTIM := release
APP_PLATFORM := android-${API}
APP_ABI := ${abi}
APP_CFLAGS := -O3 -DPKGNAME=hev/htproxy
NDK_TOOLCHAIN_VERSION := clang
EOF3
  "$NDK/ndk-build" -C "$proj" -j"$(nproc)"
  mkdir -p "$OUT/$abi"
  cp "$proj/libs/$abi/libhev-socks5-tunnel.so" "$OUT/$abi/"
}

verify_abi() { # abi : проверяет, что обе библиотеки есть и имеют нужную архитектуру
  local abi="$1" want f
  want="$(machine_for "$abi")"
  for f in libtpws.so libhev-socks5-tunnel.so; do
    [ -s "$OUT/$abi/$f" ] || { echo "нет $abi/$f" >&2; return 1; }
    if ! "$BIN/llvm-readelf" -h "$OUT/$abi/$f" | grep -q "Machine:.*$want"; then
      echo "$abi/$f: неверная архитектура" >&2
      return 1
    fi
  done
}

build_abi() { # abi
  build_tpws "$1" && build_hev "$1" && verify_abi "$1"
}

declare -A RESULT
for abi in "${REQUIRED_ABIS[@]}"; do
  echo "==> ABI $abi (обязательный)"
  build_abi "$abi"
  RESULT[$abi]="собран и проверен"
done
for abi in "${OPTIONAL_ABIS[@]}"; do
  echo "==> ABI $abi (необязательный)"
  if ( build_abi "$abi" ); then
    RESULT[$abi]="собран и проверен"
  else
    rm -rf "$OUT/$abi"
    RESULT[$abi]="НЕ СОБРАН (пропущен)"
  fi
done

{
  echo "zapret $ZAPRET_TAG $ZAPRET_SHA"
  echo "hev-socks5-tunnel $HEV_TAG $HEV_SHA"
  echo "NDK $(basename "$NDK") API $API"
  for abi in "${REQUIRED_ABIS[@]}" "${OPTIONAL_ABIS[@]}"; do
    echo "ABI $abi: ${RESULT[$abi]}"
  done
} > "$ASSETS/native-versions.txt"

echo
echo "==> Итог сборки нативных библиотек"
cat "$ASSETS/native-versions.txt"
echo
ls -l "$OUT"/*/
