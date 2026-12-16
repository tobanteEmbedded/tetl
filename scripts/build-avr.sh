#!/bin/sh
# SPDX-License-Identifier: BSL-1.0
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Hienzsch
#
# sudo apt install gcc-avr binutils-avr avr-libc gdb-avr qemu-system-misc
set -e

emulator="avr-gdb;-nx;-batch"
emulator="$emulator;-ex;target sim"
emulator="$emulator;-ex;load"
emulator="$emulator;-ex;break *exit"
emulator="$emulator;-ex;run"
emulator="$emulator;-ex;quit (\$_hit_bpnum != 1 || \$r24 != 0 || \$r25 != 0)"

cmake --preset avr-gcc -D CMAKE_CROSSCOMPILING_EMULATOR="$emulator"
cmake --build --preset avr-gcc
ctest --test-dir cmake-build-avr-gcc -C Release --output-on-failure --timeout 10 -j 16
