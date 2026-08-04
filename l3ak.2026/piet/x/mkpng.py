#!/usr/bin/env python3
"""Assembler for linear Piet programs"""

import argparse
import struct
import sys
import zlib

# lightness 2 = pastel, 1 = saturated, 0 = dark (packColor numbering from piet.c)
COLORS = {
    2: [0xFFC0C0, 0xFFFFC0, 0xC0FFC0, 0xC0FFFF, 0xC0C0FF, 0xFFC0FF],
    1: [0xFF0000, 0xFFFF00, 0x00FF00, 0x00FFFF, 0x0000FF, 0xFF00FF],
    0: [0xC00000, 0xC0C000, 0x00C000, 0x00C0C0, 0x0000C0, 0xC000C0],
}
BLACK = 0x000000

# INSTRUCTIONS[hue_step][light_step], piet.c:333
_TABLE = [
    ["nop", "push", "pop"],
    ["add", "sub", "mul"],
    ["div", "mod", "not"],
    ["gt", "ptr", "switch"],
    ["dup", "roll", "up"],
    ["in_c", "nuh_uh", "down"],
]
OPS = {
    name: (hue, light)
    for hue, row in enumerate(_TABLE)
    for light, name in enumerate(row)
}

START = (2, 0)  # lightness, hue of the first block
HALT_TAIL = ("push", "push")


class Piet:
    """Sequence of instructions plus the colour walk that encodes them."""

    def __init__(self, start=START):
        self.light, self.hue = start
        self.color = COLORS[self.light][self.hue]
        self.cols = []  # [(color, height)]

    def op(self, name, size=1):
        """Current block has height `size`; leaving it executes `name`."""
        if name not in OPS:
            raise ValueError("unknown instruction: %s" % name)
        hue_step, light_step = OPS[name]
        if (hue_step, light_step) == (0, 0):
            raise ValueError(
                "nop is unreachable: a zero delta is the same "
                "colour, hence the same block"
            )
        if size < 1:
            raise ValueError("block size must be >= 1")
        self.cols.append((self.color, size))
        self.light = (self.light + light_step) % 3
        self.hue = (self.hue + hue_step) % 6
        self.color = COLORS[self.light][self.hue]
        return self

    def build(self, tail=HALT_TAIL):
        """Render to a pixel grid, L-shaped terminator included.

        Its shape forces the last two instructions to size 1. They still run, so
        `tail` lets the caller emit them and account for where they land.
        """
        for name in tail:
            self.op(name, 1)
        n = len(self.cols)
        if n < 2:
            raise ValueError("need at least two columns")

        width = n + 1
        height = max(3, max(size for _, size in self.cols))
        grid = [[BLACK] * width for _ in range(height)]
        for x, (color, size) in enumerate(self.cols):
            for y in range(size):
                grid[y][x] = color

        term = self.color
        grid[1][n - 1] = term
        grid[0][n] = term
        grid[1][n] = term
        return grid


def write_png(path, grid):
    """Minimal RGB8 non-interlaced PNG writer."""
    height, width = len(grid), len(grid[0])
    raw = bytearray()
    for row in grid:
        raw.append(0)  # filter: None
        for px in row:
            raw += bytes(((px >> 16) & 0xFF, (px >> 8) & 0xFF, px & 0xFF))

    def chunk(tag, data):
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    blob = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )
    with open(path, "wb") as fh:
        fh.write(blob)
    return blob


def dump(grid):
    """The same rendering piet prints, for cross-checking."""
    print("Size: %d x %d" % (len(grid[0]), len(grid)))
    for row in grid:
        print(" ".join("%06X" % px for px in row))


def demo():
    """Smoke test: a few arithmetic ops, then a clean halt."""
    p = Piet()
    p.op("push", 5)
    p.op("push", 7)
    p.op("add", 3)
    p.op("dup", 4)
    p.op("down", 2)
    p.op("up", 2)
    return p


def main():
    ap = argparse.ArgumentParser(description="build a demo Piet PNG")
    ap.add_argument("-o", "--out", default="demo.png")
    ap.add_argument("--dump", action="store_true", help="print the grid")
    args = ap.parse_args()

    grid = demo().build()
    if args.dump:
        dump(grid)
    blob = write_png(args.out, grid)
    print(
        "[+] %s: %d x %d, %d bytes" % (args.out, len(grid[0]), len(grid), len(blob)),
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
