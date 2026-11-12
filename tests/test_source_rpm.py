"""Structural source-package checks with bounded, synthetic RPM/CPIO inputs."""
import bz2
import gzip
import lzma
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from source_rpm import validate_source_rpm


SPEC = b"Name: example\nVersion: 1.0\nRelease: 1\n%prep\n%setup -q\n%build\nmake\n"


def cpio_member(name, data=b"", *, mode=stat.S_IFREG | 0o644, crc=False, checksum=None):
    encoded = name.encode() + b"\0"
    fields = [1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded),
              (sum(data) & 0xFFFFFFFF) if crc else 0]
    if checksum is not None:
        fields[-1] = checksum
    header = (b"070702" if crc else b"070701") + b"".join(f"{i:08x}".encode() for i in fields)
    return (header + encoded + b"\0" * ((-(110 + len(encoded))) % 4)
            + data + b"\0" * ((-len(data)) % 4))


def cpio(*, spec=SPEC, source=b"int example(void) { return 1; }\n", crc=False, trailer=True):
    result = cpio_member("example.spec", spec, crc=crc) + cpio_member("example.c", source, crc=crc)
    if trailer:
        result += cpio_member("TRAILER!!!", mode=0, crc=crc)
    return result


def header(entries):
    data = bytearray()
    index = bytearray()
    for tag, kind, value in entries:
        if kind == 4:
            data.extend(b"\0" * ((-len(data)) % 4))
            content, count = struct.pack(">I", value), 1
        elif kind == 6:
            content, count = value.encode() + b"\0", 1
        else:
            content, count = value, len(value)
        index.extend(struct.pack(">IIII", tag, kind, len(data), count))
        data.extend(content)
    return b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", len(entries), len(data)) + index + data


def rpm(payload=None, *, compressor="gzip", format_name="cpio", source_kind=1, extra_entries=()):
    if payload is None:
        payload = cpio()
    lead = bytearray(96)
    lead[:6] = b"\xed\xab\xee\xdb\x03\x00"
    struct.pack_into(">H", lead, 6, 1)
    struct.pack_into(">H", lead, 78, 5)
    signature = header([(1004, 7, b"0" * 16)])
    signature += b"\0" * ((-len(signature)) % 8)
    metadata = header([(1106, 4, source_kind), (1124, 6, format_name), (1125, 6, compressor),
                       *extra_entries])
    encode = {"gzip": gzip.compress, "xz": lzma.compress, "bzip2": bz2.compress}.get(compressor,
                                                                                lambda x: x)
    encoded = encode(payload)
    return bytes(lead) + signature + metadata + encoded


class SourceRpmTests(unittest.TestCase):
    def validate(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "example.src.rpm"
            path.write_bytes(data)
            validate_source_rpm(path)

    def test_valid_source_packages_support_all_declared_compressors_and_crc(self):
        for compressor in ("gzip", "xz", "bzip2"):
            for crc in (False, True):
                with self.subTest(compressor=compressor, crc=crc):
                    self.validate(rpm(cpio(crc=crc), compressor=compressor))

    def test_header_placeholder_and_truncated_headers_or_payload_are_rejected(self):
        fake = bytearray(113)
        fake[:8] = b"\xed\xab\xee\xdb\x03\x00\x00\x01"
        fake[96:100] = b"\x8e\xad\xe8\x01"
        valid = rpm()
        for data in (fake, valid[:96], valid[:112], valid[:140], valid[:-1], valid[:-12]):
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                self.validate(data)

    def test_binary_lead_and_binary_header_are_rejected(self):
        binary = bytearray(rpm())
        binary[6:8] = b"\0\0"
        for data in (binary, rpm(source_kind=0)):
            with self.assertRaises(ValueError):
                self.validate(data)

    def test_packages_declaring_missing_source_or_patches_are_rejected(self):
        for tag in (1051, 1052):
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "omitted"):
                self.validate(rpm(extra_entries=[(tag, 4, 0)]))

    def test_unknown_format_compression_and_mismatched_compression_are_rejected(self):
        for data in (rpm(format_name="tar"), rpm(compressor="zstd"),
                     rpm().replace(b"gzip\0", b"bzip\0", 1)):
            with self.assertRaises(ValueError):
                self.validate(data)

    def test_missing_empty_or_placeholder_source_and_spec_are_rejected(self):
        for payload in (cpio(spec=b""), cpio(source=b""), cpio(spec=b"license text"),
                        cpio_member("LICENSE", b"license") + cpio_member("TRAILER!!!", mode=0),
                        cpio(trailer=False)):
            with self.assertRaises(ValueError):
                self.validate(rpm(payload))

    def test_corrupt_crc_padding_trailing_data_and_unsafe_members_are_rejected(self):
        trailer = cpio_member("TRAILER!!!", mode=0)
        cases = [
            cpio_member("example.spec", SPEC) + cpio_member("example.c", b"source", crc=True,
                                                                          checksum=1) + trailer,
            cpio() + b"not-padding",
            cpio() + b"\0" * 65_537,
        ]
        for name, mode in [("../escape.c", stat.S_IFREG), ("/absolute.c", stat.S_IFREG),
                           ("link.c", stat.S_IFLNK), ("device.c", stat.S_IFCHR)]:
            cases.append(cpio_member("example.spec", SPEC) + cpio_member(name, b"x", mode=mode) + trailer)
        cases.append(cpio_member("example.spec", SPEC) + cpio_member("example.c", b"x")
                     + cpio_member("./example.c", b"x") + trailer)
        for payload in cases:
            with self.subTest(size=len(payload)), self.assertRaises(ValueError):
                self.validate(rpm(payload))
        with self.assertRaises(ValueError):
            self.validate(rpm() + b"trailing compressed-file bytes")

    def test_out_of_range_header_and_expansion_limits_are_rejected(self):
        valid = bytearray(rpm())
        # First signature entry: its offset must stay within the signature store.
        struct.pack_into(">I", valid, 96 + 16 + 8, 0xFFFFFFFF)
        with self.assertRaises(ValueError):
            self.validate(valid)
        valid = bytearray(rpm())
        struct.pack_into(">I", valid, 96 + 8, 0xFFFFFFFF)
        with self.assertRaises(ValueError):
            self.validate(valid)
        with patch("source_rpm.MAX_PAYLOAD_BYTES", 64), self.assertRaises(ValueError):
            self.validate(rpm())


if __name__ == "__main__":
    unittest.main()
