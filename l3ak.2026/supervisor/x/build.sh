#!/bin/sh
set -e

gcc -O2 -static -nostdlib -nostartfiles -no-pie \
    -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables \
    "$@" -o x exploit.c

# get_file() reads in 0x1000 blocks and stops at the first short read, so the
# payload must stay under the 0x10000 it will accept.
size=$(wc -c < x)
printf '[+] x: %s bytes (limit 65536)\n' "$size"
[ "$size" -le 65536 ] || { echo '[!] over the get_file limit' >&2; exit 1; }
