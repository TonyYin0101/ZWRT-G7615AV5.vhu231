#!/usr/bin/env python3
"""Check a local G7615AV5 backup. Never contact a device or print backup contents."""

import argparse
import hashlib
import os
import re
import stat
import struct
import sys
from pathlib import Path

if __name__ == "__main__":
    sys.dont_write_bytecode = True

from restore_stock_bootweb import (
    BLOCK, FF_BLOCK, SIZES, SLOT_MAGIC, UBI_LAYOUT_VOLUME, VOLUMES,
    CheckError, Partition, ubi_crc,
)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse would otherwise echo arguments such as the backup directory.
        self.print_usage(sys.stderr)
        self.exit(2, "参数错误。请用 --backup-dir 指定一个本地备份目录。\n")


def is_link(st):
    return stat.S_ISLNK(st.st_mode) or bool(
        getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def local_directory(raw):
    if raw.startswith(("\\\\", "//")):
        raise OSError
    directory = Path(os.path.abspath(raw))
    if os.name == "nt":
        import ctypes

        if not re.fullmatch(r"[A-Za-z]:", directory.drive):
            raise OSError
        # Removable, fixed, optical or RAM disk. Reject network and device paths.
        if ctypes.windll.kernel32.GetDriveTypeW(directory.anchor) not in (2, 3, 5, 6):
            raise OSError
    for path in (*reversed(directory.parents), directory):
        info = path.lstat()
        if is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise OSError
    return directory


def regular(path):
    st = path.lstat()
    if is_link(st) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise OSError
    return st


def read_file(path, st):
    # Bound the read even if the file grows while it is being checked.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not os.path.samestat(st, os.fstat(stream.fileno())):
            raise OSError
        data = stream.read(st.st_size + 1)
    current = regular(path)
    if (not os.path.samestat(st, current) or len(data) != st.st_size
            or st.st_size != current.st_size or st.st_mtime_ns != current.st_mtime_ns):
        raise OSError
    return data


def read_manifest(directory):
    path = directory / "SHA256SUMS.txt"
    try:
        st = regular(path)
    except FileNotFoundError:
        return {}, "清单缺失"
    except OSError:
        return {}, "清单不可读"
    if not 0 < st.st_size <= 64 * 1024:
        return {}, "格式异常"
    try:
        lines = read_file(path, st).decode("utf-8-sig").splitlines()
    except UnicodeError:
        return {}, "格式异常"
    except OSError:
        return {}, "清单不可读"

    expected = {}
    seen = set()
    for line in lines:
        match = re.fullmatch(r"([a-fA-F0-9]{64}) [ *](mtd[0-9]+_[a-zA-Z0-9._-]+\.bin)", line)
        if not match or match[2].lower() in seen:
            return {}, "格式异常"
        seen.add(match[2].lower())
        expected[match[2]] = match[1].lower()
    return (expected, "") if expected else ({}, "格式异常")


# Linux drivers/mtd/ubi/ubi-media.h. These are observations about stored
# records only. Never pick a volume, reconstruct an image or authorize a write.
VTBL_RECORD = 172
VTBL_SLOTS = 128
KNOWN_NAMES = {v: v.decode("ascii") for v in (*VOLUMES.values(), b"kernel", b"rootfs", b"rootfs_data")}


def header_ok(header, magic):
    return (len(header) == 64 and header[:4] == magic and header[4] == 1
            and ubi_crc(header[:60]) == int.from_bytes(header[60:], "big"))


def record_label(record):
    if ubi_crc(record[:-4]) != int.from_bytes(record[-4:], "big"):
        return "校验异常"
    if record[:4] == b"\0" * 4:
        return "空" if not record[:-4].strip(b"\0") else "字段异常"
    length = int.from_bytes(record[14:16], "big")
    if not 1 <= length <= 127 or record[16 + length] or b"\0" in record[16:16 + length]:
        return "字段异常"
    return KNOWN_NAMES.get(bytes(record[16:16 + length]), "其他")


def layout_summary(data):
    """Count whole eraseblocks and classify layout records without disclosing raw data."""
    counts = {"全零": 0, "全FF": 0, "EC": 0, "EC异常": 0, "其他": 0}
    first = None
    tables = bad_vid = bad_offsets = 0
    copies = {}
    slot0, later = set(), set()
    for pos in range(0, len(data) - BLOCK + 1, BLOCK):
        block = data[pos:pos + BLOCK]
        if not any(block):
            counts["全零"] += 1
            continue
        if block == FF_BLOCK:
            kind = "全FF"
        elif block.startswith(b"UBI#"):
            kind = "EC" if header_ok(block[:64], b"UBI#") else "EC异常"
        else:
            kind = "其他"
        counts[kind] += 1
        if first is None:
            first = "原厂头标记" if block.startswith(SLOT_MAGIC) else kind
        if kind != "EC":
            continue
        vid, start = struct.unpack_from(">II", block, 16)
        if not (64 <= vid and vid + 64 <= start and start + VTBL_RECORD * VTBL_SLOTS <= BLOCK):
            bad_offsets += 1
            continue
        header = block[vid:vid + 64]
        if header == b"\xff" * 64:
            continue
        if not header_ok(header, b"UBI!"):
            bad_vid += 1
            continue
        volume, lnum = struct.unpack_from(">II", block, vid + 8)
        if volume != UBI_LAYOUT_VOLUME or lnum not in (0, 1):
            continue
        tables += 1
        copies[lnum] = block[start:start + VTBL_RECORD * VTBL_SLOTS]
        for i in range(VTBL_SLOTS):
            off = start + i * VTBL_RECORD
            label = record_label(block[off:off + VTBL_RECORD])
            if not i:
                slot0.add(label)
            elif label != "空":
                later.add(label)
    summary = f"首个非零块={first or '无'} " + " ".join(f"{k}={v}" for k, v in counts.items())
    if len(data) % BLOCK:
        summary += " 含非整块尾部"
    summary += f" 偏移异常={bad_offsets} VID异常={bad_vid} 卷表候选={tables}"
    if tables:
        summary += " 首项=" + "/".join(sorted(slot0))
        summary += " 后续项=" + ("/".join(sorted(later)) or "空")
    if tables == len(copies) == 2:
        summary += " 两候选记录区字节=" + ("相同" if copies[0] == copies[1] else "不同")
    return summary


def inspect(name, files, expected, issue, *, layout=False):
    matches = [p for p in files if re.fullmatch(rf"mtd[0-9]+_{name}\.bin", p.name, re.ASCII | re.I)]
    if len(matches) != 1:
        return "-", "未检查", "缺少文件" if not matches else "文件不唯一", None
    path = matches[0]
    # The stock restore tool looks up exact names even on case-insensitive filesystems.
    if path.name != path.name.lower():
        return "-", "未检查", "文件名不符合", None
    try:
        st = regular(path)
        if not 0 < st.st_size <= SIZES[name]:
            return st.st_size, "未检查", "大小异常", None
        data = read_file(path, st)
    except OSError:
        return "-", "未检查", "文件不可读或为链接", None

    digest = expected.get(path.name)
    checksum = issue or "缺少该项"
    if digest:
        checksum = "一致" if hashlib.sha256(data).hexdigest() == digest else "不符"
    try:
        Partition(name, data)
    except (CheckError, struct.error, OverflowError, ValueError):
        # The validator may include raw volume names in its exception text.
        content = "不符合"
    else:
        content = "符合"
    return len(data), checksum, content, layout_summary(data) if layout else None


def main(argv=None):
    parser = Parser(prog="check_stock_backup.py", allow_abbrev=False,
                    description="G7615AV5 本地备份只读检查，不连接设备。")
    parser.add_argument("--backup-dir", required=True, action="append", help="本地备份目录")
    parser.add_argument("--layout", action="store_true", help="附加不含文件内容的块和卷表分类")
    args = parser.parse_args(argv)
    if len(args.backup_dir) != 1 or not args.backup_dir[0].strip():
        parser.error("backup directory")
    try:
        directory = local_directory(args.backup_dir[0])
        files = list(directory.iterdir())
    except (OSError, ValueError):
        print("无法读取本地备份目录。请检查路径和权限，不要使用网络路径或链接。")
        return 1

    expected, issue = read_manifest(directory)
    print("分区 | 字节数 | SHA-256 清单 | 原厂格式")
    passed = True
    for name in SIZES:
        size, checksum, content, layout = inspect(name, files, expected, issue, layout=args.layout)
        print(f"{name} | {size} | {checksum} | {content}")
        if layout:
            print(f"  {name} | {layout}")
        if checksum != "一致" or content != "符合":
            passed = False
    if args.layout:
        print("分类只统计完整块和留存的卷表候选，可能含旧记录，不能据此判断有效布局。")
    print("仅检查本地文件，无法判断设备当前状态或能否安全恢复。")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
