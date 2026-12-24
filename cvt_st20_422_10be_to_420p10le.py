#!/usr/bin/env python3
"""Convert packed ST 2110 422_10be YUV to 422P10LE."""
import argparse
from pathlib import Path


def unpack_pair(data):
    """Unpack 5-byte big-endian 10-bit Cb,Y,Cr,Y group."""
    value = int.from_bytes(data, "big")
    return ((value >> 30) & 0x3ff, (value >> 20) & 0x3ff,
            (value >> 10) & 0x3ff, value & 0x3ff)


def convert(path, target, size):
    width, height = size
    if width <= 0 or width % 2 or height <= 0 or height % 2:
        raise ValueError("分辨率的宽度和高度必须为正偶数")
    frame_size = width * height // 2 * 5
    pgroup_per_row = width // 2
    frame_count = 0
    with path.open("rb") as src, target.open("wb") as dst:
        while True:
            frame = src.read(frame_size)
            if not frame:
                break
            if len(frame) != frame_size:
                raise ValueError(f"输入文件末尾不是完整帧，剩余 {len(frame)} 字节")
            y = [0] * (width * height)
            cb = [0] * (pgroup_per_row * height)
            cr = [0] * (pgroup_per_row * height)
            pos = 0
            for row in range(height):
                ybase = row * width
                cbase = row * pgroup_per_row
                for pair in range(pgroup_per_row):
                    c0, y0, c1, y1 = unpack_pair(frame[pos:pos + 5])
                    pos += 5
                    cb[cbase + pair] = c0
                    cr[cbase + pair] = c1
                    y[ybase + pair * 2] = y0
                    y[ybase + pair * 2 + 1] = y1
            dst.write(b"".join(v.to_bytes(2, "little") for v in y))
            dst.write(b"".join(v.to_bytes(2, "little") for v in cb))
            dst.write(b"".join(v.to_bytes(2, "little") for v in cr))
            frame_count += 1
    return frame_count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-i", required=True, type=Path)
    parser.add_argument("-s", required=True, metavar="1920x1080")
    args = parser.parse_args()
    try:
        width, height = map(int, args.s.lower().split("x"))
    except ValueError:
        parser.error("分辨率应为 宽x高，例如 1920x1080")
    try:
        target = args.i.with_name(args.i.stem + ".yuv422p10le")
        frame_count = convert(args.i, target, (width, height))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"输出: {target}")
    print(f"帧数: {frame_count}")
    print(f"大小: {target.stat().st_size} 字节")


if __name__ == "__main__":
    main()
