"""Bounded structural validation of v3/v4 source RPMs, without extraction.

Supported payloads are newc/CRC cpio compressed with gzip, xz or bzip2.
This does not authenticate a package or establish licensing completeness:
source checksums and vendor signatures remain separate release prerequisites.
Format reference: https://rpm.org/docs/latest/manual/format_v4.html
"""
from __future__ import annotations

import bz2
import lzma
import re
import stat
import struct
import zlib
from pathlib import Path, PurePosixPath
from typing import BinaryIO


MAX_PACKAGE_BYTES = 512 * 1024 * 1024
MAX_HEADER_ENTRIES = 65_536
MAX_HEADER_BYTES = 32 * 1024 * 1024
MAX_HEADER_VALUES = 1_000_000
MAX_PAYLOAD_BYTES = 1024 * 1024 * 1024
MAX_MEMBER_BYTES = 256 * 1024 * 1024
MAX_MEMBERS = 100_000
_CHUNK = 65_536
_HEX = re.compile(rb"[0-9a-fA-F]{104}\Z")
_SOURCE_SUFFIXES = (".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tbz2", ".txz",
                    ".zip", ".c", ".h", ".cc", ".cpp", ".cxx", ".py", ".rs", ".go",
                    ".f", ".f90", ".asm", ".patch", ".diff", ".sh")


def _exact(stream: BinaryIO, count: int) -> bytes:
    value = stream.read(count)
    if len(value) != count:
        raise ValueError("Truncated source RPM")
    return value


def _header(stream: BinaryIO) -> dict[int, tuple[int, bytes]]:
    prefix = _exact(stream, 16)
    if prefix[:8] != b"\x8e\xad\xe8\x01\0\0\0\0":
        raise ValueError("Invalid source RPM header")
    count, length = struct.unpack_from(">II", prefix, 8)
    if not 0 < count <= MAX_HEADER_ENTRIES or not 0 < length <= MAX_HEADER_BYTES:
        raise ValueError("Source RPM header exceeds bounds or is empty")
    index = _exact(stream, count * 16)
    data = _exact(stream, length)
    entries = {}
    total_items = 0
    total_bytes = 0
    widths = {0: 0, 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1}
    for number in range(count):
        tag, kind, offset, items = struct.unpack_from(">IIII", index, number * 16)
        total_items += items
        if total_items > MAX_HEADER_VALUES:
            raise ValueError("Source RPM header exceeds value-count bounds")
        if tag in entries or offset > length:
            raise ValueError("Ambiguous or out-of-range source RPM header entry")
        if kind in widths:
            width = widths[kind]
            size = width * items
            if (size > length - offset or (width > 1 and offset % width)
                    or (kind == 0 and items)):
                raise ValueError("Source RPM header entry exceeds its data store")
            value = data[offset:offset + size]
        elif kind in (6, 8, 9):
            if not 0 < items <= length - offset or (kind == 6 and items != 1):
                raise ValueError("Invalid source RPM header string count")
            end = offset
            for _ in range(items):
                end = data.find(b"\0", end)
                if end < 0:
                    raise ValueError("Unterminated source RPM header string")
                end += 1
            value = data[offset:end]
        else:
            raise ValueError("Unsupported source RPM header type")
        total_bytes += len(value)
        if total_bytes > MAX_HEADER_BYTES * 2:
            raise ValueError("Source RPM header exceeds aggregate data bounds")
        entries[tag] = (kind, value)
    return entries


def _string(entries: dict[int, tuple[int, bytes]], tag: int) -> str:
    kind, value = entries.get(tag, (None, b""))
    if kind != 6:
        raise ValueError("Source RPM is missing required payload metadata")
    try:
        return value[:-1].decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("Invalid source RPM payload metadata") from None


class _Payload:
    def __init__(self, stream: BinaryIO, compressor: str):
        self.stream = stream
        self.gzip = compressor == "gzip"
        if self.gzip:
            self.decoder = zlib.decompressobj(31)
        elif compressor == "xz":
            self.decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ,
                                               memlimit=128 * 1024 * 1024)
        elif compressor == "bzip2":
            self.decoder = bz2.BZ2Decompressor()
        else:
            raise ValueError("Unsupported source RPM payload compression")
        self.pending = b""
        self.buffer = bytearray()
        self.finished = False
        self.expanded = 0
        self.compressed = 0

    def _feed(self) -> None:
        if self.decoder.eof:
            if self.pending or self.decoder.unused_data or self.stream.read(1):
                raise ValueError("Unexpected bytes after compressed source RPM payload")
            self.finished = True
            return
        if self.gzip and self.pending:
            data, self.pending = self.pending, b""
        elif self.gzip or self.decoder.needs_input:
            data = self.stream.read(_CHUNK)
            self.compressed += len(data)
            if not data:
                raise ValueError("Truncated compressed source RPM payload")
            if self.compressed > MAX_PACKAGE_BYTES:
                raise ValueError("Compressed source RPM payload exceeds bounds")
        else:
            data = b""
        try:
            expanded = self.decoder.decompress(data, _CHUNK)
        except (OSError, EOFError, lzma.LZMAError, zlib.error):
            raise ValueError("Malformed compressed source RPM payload") from None
        if self.gzip:
            self.pending = self.decoder.unconsumed_tail
        self.expanded += len(expanded)
        if self.expanded > MAX_PAYLOAD_BYTES:
            raise ValueError("Expanded source RPM payload exceeds bounds")
        self.buffer.extend(expanded)

    def read(self, count: int) -> bytes:
        while len(self.buffer) < count and not self.finished:
            self._feed()
        result = bytes(self.buffer[:count])
        del self.buffer[:count]
        return result


def _padding(stream: BinaryIO, count: int) -> None:
    if any(_exact(stream, count)):
        raise ValueError("Invalid source RPM archive padding")


def _cpio(payload: _Payload) -> None:
    names = set()
    source = False
    specification = False
    for _ in range(MAX_MEMBERS):
        header = _exact(payload, 110)
        if header[:6] not in (b"070701", b"070702") or not _HEX.fullmatch(header[6:]):
            raise ValueError("Invalid source RPM cpio header")
        values = [int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        mode, size, name_size, checksum = values[1], values[6], values[11], values[12]
        if not 1 < name_size <= 4096 or size > MAX_MEMBER_BYTES:
            raise ValueError("Source RPM cpio member exceeds bounds")
        raw_name = _exact(payload, name_size)
        if raw_name[-1:] != b"\0" or b"\0" in raw_name[:-1]:
            raise ValueError("Invalid source RPM cpio member name")
        try:
            name = raw_name[:-1].decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("Invalid source RPM cpio member name") from None
        _padding(payload, (-(110 + name_size)) % 4)
        if name == "TRAILER!!!":
            if size or checksum:
                raise ValueError("Invalid source RPM cpio trailer")
            trailing = 0
            while value := payload.read(_CHUNK):
                trailing += len(value)
                if trailing > _CHUNK or any(value):
                    raise ValueError("Unexpected data after source RPM cpio trailer")
            if not source or not specification:
                raise ValueError("Source RPM needs nonempty source content and a build spec")
            return
        relative = PurePosixPath(name)
        canonical = relative.as_posix()
        if (relative.is_absolute() or ".." in relative.parts or "\\" in name or ":" in name
                or canonical in ("", ".") or canonical in names):
            raise ValueError("Unsafe or duplicate source RPM cpio member")
        names.add(canonical)
        regular = stat.S_ISREG(mode)
        if not regular and not (stat.S_ISDIR(mode) and size == 0):
            raise ValueError("Unsupported source RPM cpio member type")
        is_spec = regular and canonical.endswith(".spec")
        if is_spec and size > 1024 * 1024:
            raise ValueError("Source RPM build spec exceeds bounds")
        content = bytearray()
        calculated = 0
        remaining = size
        while remaining:
            value = _exact(payload, min(remaining, _CHUNK))
            remaining -= len(value)
            if header[:6] == b"070702":
                calculated = (calculated + sum(value)) & 0xFFFFFFFF
            if is_spec:
                content.extend(value)
        if checksum != calculated:
            raise ValueError("Invalid source RPM cpio member checksum")
        _padding(payload, (-size) % 4)
        if is_spec and size:
            specification |= bool(re.search(rb"(?mi)^Name\s*:", content)
                                  and re.search(rb"(?mi)^Version\s*:", content)
                                  and re.search(rb"(?m)^%(?:prep|build)(?:\s|$)", content))
        elif regular and size and canonical.lower().endswith(_SOURCE_SUFFIXES):
            source = True
    raise ValueError("Source RPM cpio archive exceeds member-count bounds")


def validate_source_rpm(path: Path) -> None:
    """Validate a complete source RPM envelope and payload; never extract files."""
    if path.is_symlink() or not path.is_file() or not 112 < path.stat().st_size <= MAX_PACKAGE_BYTES:
        raise ValueError("Invalid source RPM file or package size")
    with path.open("rb") as stream:
        lead = _exact(stream, 96)
        if (lead[:6] != b"\xed\xab\xee\xdb\x03\x00"
                or struct.unpack_from(">H", lead, 6)[0] != 1
                or struct.unpack_from(">H", lead, 78)[0] != 5):
            raise ValueError("Input is not a supported source RPM")
        _header(stream)
        _padding(stream, (-stream.tell()) % 8)
        header = _header(stream)
        if _string(header, 1124) != "cpio":
            raise ValueError("Unsupported source RPM payload format")
        source_kind = header.get(1106)
        if source_kind is not None and source_kind != (4, b"\0\0\0\1"):
            raise ValueError("RPM header does not identify a source package")
        if any(header.get(tag, (None, b""))[1] for tag in (1051, 1052)):
            raise ValueError("Source RPM declares omitted sources or patches")
        _cpio(_Payload(stream, _string(header, 1125)))
