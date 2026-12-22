#!/bin/bash
# SPDX-License-Identifier: BSL-1.0
# SPDX-FileCopyrightText: Copyright (C) 2025 Tobias Hienzsch
set -euxo pipefail

LLVM_VERSION=23
BUILD_DIR="cmake-build-fuzzing"

export CC="clang-$LLVM_VERSION"
export CXX="clang++-$LLVM_VERSION"
export CXXFLAGS="-march=native"
export CMAKE_BUILD_TYPE="RelWithDebInfo"
export CMAKE_GENERATOR="Ninja"

rm -rf "$BUILD_DIR"

cmake -S fuzzing -B "$BUILD_DIR" -D CMAKE_CXX_STANDARD=26 -D CMAKE_CXX_SCAN_FOR_MODULES=OFF
cmake --build "$BUILD_DIR"
ctest --test-dir "$BUILD_DIR" --output-on-failure -j $(nproc)

grcov "$BUILD_DIR/raw" -s . \
  --llvm-path /usr/lib/llvm-$LLVM_VERSION/bin \
  --binary-path "$BUILD_DIR/bin" \
  --ignore "$BUILD_DIR/**" \
  --ignore "fuzzing/**" \
  -t html \
  -o "$BUILD_DIR/report"
