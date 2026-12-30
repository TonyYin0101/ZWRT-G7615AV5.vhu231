"""All inputs are synthetic. The stock checker runs with toy partition sizes."""

import contextlib
import hashlib
import io
import os
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_stock_backup as check
import restore_stock_bootweb as stock


def sample_slot():
    image = bytearray(2 * stock.BLOCK)
    image[:16] = stock.SLOT_MAGIC
    label = b"ZXHN G7615AV5 MOCK_PRIVATE"
    image[0x180:0x180 + len(label)] = label
    image[-1] = 1
    struct.pack_into("<III", image, 0x148, stock.BLOCK, stock.BLOCK, zlib.crc32(image[stock.BLOCK:]))
    struct.pack_into("<I", image, 0x1E0, zlib.crc32(image[0x114:0x1E0]))
    return image


def sample_volume(name, data_offset=4096):
    block = bytearray(stock.BLOCK)
    block[:4] = b"UBI#"
    struct.pack_into(">II", block, 16, 2048, data_offset)
    struct.pack_into(">I", block, 60, stock.ubi_crc(block[:60]))
    block[2048:2052] = b"UBI!"
    struct.pack_into(">I", block, 2056, stock.UBI_LAYOUT_VOLUME)
    block[4112:4112 + len(name)] = name
    return block


def sample_layout(names, lnum=0):
    block = sample_volume(b"")
    block[4] = block[2048 + 4] = 1
    struct.pack_into(">I", block, 60, stock.ubi_crc(block[:60]))
    struct.pack_into(">I", block, 2048 + 12, lnum)
    struct.pack_into(">I", block, 2048 + 60, stock.ubi_crc(block[2048:2048 + 60]))
    for index in range(128):
        off = 4096 + index * 172
        name = names.get(index)
        if name:
            struct.pack_into(">IIIBBH", block, off, 20, 1, 0, 1, 0, len(name))
            block[off + 16:off + 16 + len(name)] = name
        struct.pack_into(">I", block, off + 168, stock.ubi_crc(block[off:off + 168]))
    return block


class StockBackupCheck(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / "local" / "MOCK_PRIVATE"
        self.directory.mkdir(parents=True)
        for p in (patch.object(stock, "SLOT_ROOTFS", stock.BLOCK),
                  patch.dict(check.SIZES, {name: 2 * stock.BLOCK for name in check.SIZES})):
            p.start()
            self.addCleanup(p.stop)
        self.files = {}
        for number, name in enumerate(check.SIZES, 8):
            path = self.directory / f"mtd{number}_{name}.bin"
            path.write_bytes(sample_slot() if name == "kernel2" else sample_volume(stock.VOLUMES[name]))
            self.files[name] = path
        self.manifest = self.directory / "SHA256SUMS.txt"
        self.save_manifest()

    def save_manifest(self):
        self.records = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\r\n"
                        for p in self.files.values()]
        self.manifest.write_bytes("".join(self.records).encode())

    def report(self, expected=1, directory=None, layout=False):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), \
                patch("socket.socket", side_effect=AssertionError("device access")), \
                patch.object(stock, "main", side_effect=AssertionError("restore entry point")):
            args = ["--backup-dir", str(directory or self.directory)]
            result = check.main(args + (["--layout"] if layout else []))
        text = out.getvalue()
        self.assertEqual(result, expected, text)
        self.assertNotIn("MOCK_PRIVATE", text)
        self.assertNotIn(str(self.directory), text)
        self.assertNotRegex(text, r"[a-fA-F0-9]{64}|mtd[0-9]+_|Traceback")
        return text

    def test_full_and_short_files_both_numbering_schemes(self):
        before = {p.name: p.read_bytes() for p in self.directory.iterdir()}
        self.assertEqual(self.report(0).count(" | 一致 | 符合"), 4)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.directory.iterdir()})
        for i, (name, path) in enumerate(self.files.items(), 7):
            self.files[name] = path.rename(self.directory / f"mtd{i}_{name}.bin")
        self.save_manifest()
        self.assertEqual(self.report(0).count(" | 一致 | 符合"), 4)

    def test_missing_or_incomplete_manifest(self):
        self.manifest.unlink()
        self.assertEqual(self.report().count("清单缺失"), 4)
        self.manifest.write_bytes("".join(self.records[1:]).encode())
        self.assertIn("缺少该项 | 符合", self.report())

    def test_full_manifest_with_bom_and_other_partitions(self):
        extra = b"0" * 64 + b"  mtd1_other.bin\r\n"
        self.manifest.write_bytes(b"\xef\xbb\xbf" + extra + self.manifest.read_bytes())
        self.assertEqual(self.report(0).count(" | 一致 | 符合"), 4)

    def test_checksums_can_match_four_unusable_files(self):
        self.files["kernel2"].write_bytes(b"\xff" * stock.BLOCK)
        self.files["osgi1"].write_bytes(b"\xff" * stock.BLOCK + b"?" * stock.BLOCK)
        self.files["osgi2"].write_bytes(sample_volume(b"kernel"))
        self.files["plugin_data"].write_bytes(sample_volume(b""))
        self.save_manifest()
        self.assertEqual(self.report().count(" | 一致 | 不符合"), 4)

    def test_layout_optional_no_extra_access_or_verdict_change(self):
        self.files["kernel2"].write_bytes(stock.FF_BLOCK)
        self.files["osgi1"].write_bytes(sample_layout({0: b"osgi_ubifs"}) + b"?" * stock.BLOCK)
        self.files["osgi2"].write_bytes(sample_layout({0: b"kernel", 1: b"MOCK_PRIVATE"}))
        self.files["plugin_data"].write_bytes(sample_layout({1: b"plugin_ubifs"}))
        self.save_manifest()
        before = {p.name: p.read_bytes() for p in self.directory.iterdir()}
        with patch.object(check, "layout_summary", side_effect=AssertionError("not requested")):
            normal = self.report()
        with patch.object(check, "read_file", wraps=check.read_file) as reads:
            summary = self.report(layout=True)
        self.assertEqual(reads.call_count, 5)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.directory.iterdir()})
        self.assertEqual(summary.count(" | 一致 | 不符合"), 4)
        for line in normal.splitlines():
            self.assertIn(line, summary.splitlines())
        self.assertIn("首个非零块=全FF", summary)
        self.assertIn("其他=1", summary)
        self.assertIn("首项=kernel 后续项=其他", summary)
        self.assertIn("首项=空 后续项=plugin_ubifs", summary)

    def test_layout_record_checks_and_two_copies(self):
        first = sample_layout({0: b"osgi_ubifs", 127: b"rootfs_data"})
        second = sample_layout({0: b"osgi_ubifs", 127: b"rootfs_data"}, 1)
        self.assertIn("两候选记录区字节=相同", check.layout_summary(first + second))
        self.assertNotIn("两候选记录区字节=", check.layout_summary(first + first))
        second[4096 + 16] ^= 1
        out = check.layout_summary(first + second)
        self.assertIn("卷表候选=2", out)
        self.assertIn("两候选记录区字节=不同", out)
        self.assertIn("后续项=rootfs_data", out)
        self.assertIn("校验异常", out)
        invalid = sample_layout({0: b"kernel\0MOCK_PRIVATE"})
        self.assertIn("首项=字段异常", check.layout_summary(invalid))
        self.assertNotIn("kernel", check.layout_summary(invalid))

    def test_layout_ignores_unverified_and_out_of_bounds_headers(self):
        for offset in (60, 2048 + 60):
            bad = sample_layout({0: b"rootfs"})
            bad[offset] ^= 1
            result = check.layout_summary(bad)
            self.assertNotIn("rootfs", result)
            self.assertIn("卷表候选=0", result)
            self.assertIn("EC异常=1" if offset == 60 else "VID异常=1", result)
        for vid, data in ((0, 4096), (2048, 2070), (0xFFFFFFFF, 4096), (2048, stock.BLOCK)):
            bad = sample_layout({0: b"kernel"})
            struct.pack_into(">II", bad, 16, vid, data)
            struct.pack_into(">I", bad, 60, stock.ubi_crc(bad[:60]))
            self.assertIn("偏移异常=1 VID异常=0 卷表候选=0", check.layout_summary(bad))
        self.assertIn("卷表候选=0", check.layout_summary(sample_layout({0: b"kernel"}, 2)))

    def test_layout_refuses_ambiguous_and_partial_data(self):
        self.report(0, layout=True)
        self.files["osgi1"].unlink()
        self.files["osgi2"].write_bytes(b"UBI#\x01" + b"MOCK_PRIVATE")
        self.files["kernel2"].write_bytes(bytes(stock.BLOCK) + stock.FF_BLOCK)
        text = self.report(layout=True)
        self.assertIn("含非整块尾部", text)
        self.assertIn("全零=1 全FF=1", text)
        self.assertIn("osgi1 | - | 未检查 | 缺少文件", text)
        self.assertEqual(text.count("卷表候选="), 3)

    def test_invalid_or_ambiguous_manifest(self):
        for data in (b"", b"\xff", b"MOCK_PRIVATE", self.manifest.read_bytes() * 2):
            with self.subTest(length=len(data)):
                self.manifest.write_bytes(data)
                self.assertEqual(self.report().count("格式异常"), 4)

    def test_bad_checksum_independent_of_content(self):
        self.manifest.write_bytes(b"0" * 64 + self.manifest.read_bytes()[64:])
        self.assertIn("不符 | 符合", self.report())

    def test_case_matches_restore_and_original_manifest(self):
        path = self.files["kernel2"]
        self.manifest.write_bytes(self.manifest.read_bytes().replace(b"kernel2", b"KERNEL2"))
        self.assertIn("缺少该项 | 符合", self.report())
        self.save_manifest()
        other = path.rename(self.directory / "temporary")
        other.rename(self.directory / path.name.upper())
        with self.assertRaises(stock.CheckError):
            stock.find_file(self.directory, "kernel2")
        self.assertIn("kernel2 | - | 未检查 | 文件名不符合", self.report())

    def test_unexpected_volume_and_truncated_header_redacted(self):
        self.files["osgi1"].write_bytes(sample_volume(b"MOCK_PRIVATE"))
        self.files["osgi2"].write_bytes(sample_volume(b"MOCK_PRIVATE", stock.BLOCK))
        self.files["kernel2"].write_bytes(b"BAD" * 21)
        self.save_manifest()
        self.assertEqual(self.report().count("一致 | 不符合"), 3)

    def test_missing_and_duplicate(self):
        self.files["plugin_data"].unlink()
        (self.directory / "mtd7_kernel2.bin").write_bytes(b"MOCK_PRIVATE")
        text = self.report()
        self.assertIn("kernel2 | - | 未检查 | 文件不唯一", text)
        self.assertIn("plugin_data | - | 未检查 | 缺少文件", text)

    def test_oversized_files_not_opened(self):
        path = self.files["osgi2"]
        path.write_bytes(bytes(check.SIZES["osgi2"] + 1))
        self.manifest.write_bytes(bytes(65537))
        with patch.object(check, "read_file", wraps=check.read_file) as read:
            self.assertIn("大小异常", self.report())
            self.assertEqual({c.args[0] for c in read.call_args_list},
                             set(self.files.values()) - {path})

    def test_read_failure_stays_private(self):
        with patch.object(check, "read_file", side_effect=PermissionError("MOCK_PRIVATE")):
            self.assertEqual(self.report().count("文件不可读"), 4)

    def test_hard_link_rejected(self):
        path = self.files["osgi1"]
        os.link(path, self.directory / "extra.bin")
        self.assertIn("文件不可读或为链接", self.report())

    def test_symlink_ancestors_and_files_rejected(self):
        link = self.directory.parent.parent / "alias"
        try:
            link.symlink_to(self.directory.parent, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"symlink unavailable ({exc.errno})")
        try:
            self.assertIn("无法读取", self.report(directory=link / self.directory.name))
        finally:
            link.unlink()
        self.manifest.rename(self.directory / "saved")
        self.manifest.symlink_to("saved")
        self.assertEqual(self.report().count("清单不可读"), 4)
        p = self.files["osgi1"]
        p.rename(self.directory / "source")
        p.symlink_to("source")
        self.assertIn("文件不可读或为链接", self.report())

    def test_unc_rejected_before_stat(self):
        with patch.object(Path, "lstat", side_effect=AssertionError("network access")):
            self.assertIn("无法读取", self.report(directory=r"\\MOCK_PRIVATE\share"))

    def test_invalid_arguments_rejected_without_echo(self):
        args = ["--backup-dir", str(self.directory)]
        for invalid in (args + ["--write", "MOCK_PRIVATE"], args + args, ["--backup-dir", ""]):
            with contextlib.redirect_stderr(io.StringIO()) as out, self.assertRaises(SystemExit) as exc:
                check.main(invalid)
            self.assertEqual(exc.exception.code, 2)
            self.assertNotIn("MOCK_PRIVATE", out.getvalue())


if __name__ == "__main__":
    unittest.main()
