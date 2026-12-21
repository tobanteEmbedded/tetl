#!/bin/sh
# SPDX-License-Identifier: BSL-1.0
# SPDX-FileCopyrightText: Copyright (C) 2025 Tobias Hienzsch
set -e

build_dir="cmake-build-atfe"
toolchain_root="$HOME/Developer/bin/ATfE-23.1.0-Linux-x86_64"

mkdir -p "$build_dir"

{
    sed 's/INCLUDE LIBC_LD_FILE//g' "$toolchain_root/samples/ldscripts/microbit.ld.in"
    cat "$toolchain_root/lib/clang-runtimes/arm-none-eabi/armv6m_soft_nofp_size/lib/picolibcpp.ld"
} > "$build_dir/microbit.ld"

cmake -S . -B "$build_dir" \
    -G Ninja -D CMAKE_BUILD_TYPE=MinSizeRel \
    --toolchain cmake/toolchain/arm-atfe.cmake \
    -D ATFE_TOOLCHAIN="$toolchain_root" \
    -D CMAKE_CROSSCOMPILING_EMULATOR="qemu-system-arm;-M;microbit;-semihosting;-nographic;-kernel" \
    -D CMAKE_CXX_STANDARD=26 \
    -D CMAKE_COMPILE_WARNING_AS_ERROR=ON \
    -D CMAKE_CXX_SCAN_FOR_MODULES=OFF \
    -D TETL_BUILD_CONTRACT_CHECKS=ON

cmake --build "$build_dir" --target all
ctest --test-dir "$build_dir" --output-on-failure -j 16
