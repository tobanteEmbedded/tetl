#!/bin/sh
# SPDX-License-Identifier: BSL-1.0
# SPDX-FileCopyrightText: Copyright (C) 2025 Tobias Hienzsch
set -e

BUILD_DIR="cmake-build-atfe"
TOOLCHAIN_ROOT="$HOME/Developer/bin/ATfE-23.1.0-Linux-x86_64"

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

{
    sed 's/INCLUDE LIBC_LD_FILE//g' "$TOOLCHAIN_ROOT/samples/ldscripts/microbit.ld.in"
    cat "$TOOLCHAIN_ROOT/lib/clang-runtimes/arm-none-eabi/armv6m_soft_nofp_size/lib/picolibcpp.ld"
} > "$BUILD_DIR/microbit.ld"

cmake -S . -B "$BUILD_DIR" \
    -G Ninja -D CMAKE_BUILD_TYPE=MinSizeRel \
    --toolchain cmake/toolchain/arm-atfe.cmake \
    -D ATFE_TOOLCHAIN="$TOOLCHAIN_ROOT" \
    -D CMAKE_CROSSCOMPILING_EMULATOR="qemu-system-arm;-M;microbit;-semihosting;-nographic;-kernel" \
    -D CMAKE_CXX_STANDARD=26 \
    -D CMAKE_COMPILE_WARNING_AS_ERROR=ON \
    -D CMAKE_CXX_SCAN_FOR_MODULES=OFF \
    -D TETL_BUILD_CONTRACT_CHECKS=ON

cmake --build "$BUILD_DIR" --target all
ctest --test-dir "$BUILD_DIR" --output-on-failure -j 16
