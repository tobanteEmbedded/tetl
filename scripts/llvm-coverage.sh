#!/bin/bash
# SPDX-License-Identifier: BSL-1.0
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Hienzsch
set -euxo pipefail

LLVM_VERSION="${LLVM_VERSION:-23}"
CXXSTD="${CXXSTD:-26}"
BUILD_DIR="${BUILD_DIR:-cmake-build-coverage-clang}"
rm -rf "$BUILD_DIR"

export CC="clang-$LLVM_VERSION"
export CXX="clang++-$LLVM_VERSION"
export CXXFLAGS="-fprofile-instr-generate -fcoverage-mapping"
export CMAKE_BUILD_TYPE="Debug"
export CMAKE_GENERATOR="Ninja"
export LLVM_PROFILE_FILE="$PWD/$BUILD_DIR/raw/%p-%m.profraw"

cmake -S . -B "$BUILD_DIR" -D CMAKE_CXX_STANDARD="$CXXSTD" -D TETL_BUILD_CONTRACT_CHECKS_SAFE=ON -D TETL_BUILD_CXX_MODULES=OFF
cmake --build "$BUILD_DIR" --target all
ctest --test-dir "$BUILD_DIR" --output-on-failure

mkdir "$BUILD_DIR/report"
grcov "$BUILD_DIR/raw" -s . \
  --llvm-path /usr/lib/llvm-$LLVM_VERSION/bin \
  --binary-path "$BUILD_DIR/bin" \
  --ignore "$BUILD_DIR/**" \
  -t html,lcov \
  -o "$BUILD_DIR/report"
