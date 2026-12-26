"""Binary-header image dimension parsing without an image decoder."""
from __future__ import annotations

from typing import Optional

from ._util import ascii_at, bytes_equal_at, normalize_bytes, u16be, u16le, u32be, u32le
from .models import ImageDimensions

_INT32_MAX = 0x7FFFFFFF


def _make_dimensions(format_name: str, width: int, height: int) -> Optional[ImageDimensions]:
    if not isinstance(width, int) or not isinstance(height, int):
        return None
    if width <= 0 or height <= 0:
        return None
    if width > _INT32_MAX or height > _INT32_MAX:
        return None
    pixels = width * height
    return ImageDimensions(format_name, width, height, pixels)


def parse_png_dimensions(data: bytes) -> Optional[ImageDimensions]:
    if not bytes_equal_at(data, 0, b"\x89PNG\r\n\x1a\n"):
        return None
    if len(data) < 33 or u32be(data, 8) != 13 or ascii_at(data, 12, 4) != "IHDR":
        return None
    width, height = u32be(data, 16), u32be(data, 20)
    if width == 0 or height == 0:
        return None
    # Some decoders let a second header replace the first, so the largest counts.
    position = 33
    while position + 8 <= len(data):
        chunk_type = data[position + 4:position + 8]
        if chunk_type == b"IDAT":
            break
        if chunk_type == b"IHDR" and position + 16 <= len(data):
            width = max(width, u32be(data, position + 8))
            height = max(height, u32be(data, position + 12))
        position += 12 + u32be(data, position)
    return _make_dimensions("png", width, height)


JPEG_SOF_MARKERS = frozenset((0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF))


def parse_jpeg_dimensions(data: bytes) -> Optional[ImageDimensions]:
    """Walk JPEG markers monotonically and return the largest frame before the scan.

    Some decoders let a second start-of-frame segment replace the first.
    """
    if not bytes_equal_at(data, 0, b"\xff\xd8"):
        return None
    size = None
    position = 2
    for _segments in range(1024):
        if size is not None:
            # Decoders skip stray bytes here.
            position = data.find(b"\xff", position)
            if position < 0:
                return size
        if position >= len(data) or data[position] != 0xFF:
            return None
        while position < len(data) and data[position] == 0xFF:
            position += 1
        if position >= len(data):
            return size
        marker = data[position]
        position += 1
        if marker == 0x00:
            if size is None:
                return None
            continue
        if marker == 0x01 or 0xD0 <= marker <= 0xD9:
            if marker == 0xD9:
                return size
            continue
        if position + 2 > len(data):
            return size
        segment_length = u16be(data, position)
        if segment_length < 2:
            return None
        if position + segment_length > len(data):
            return size
        if marker in JPEG_SOF_MARKERS:
            if segment_length < 7:
                return None
            height = u16be(data, position + 3)
            width = u16be(data, position + 5)
            if size is not None:
                width, height = max(width, size.width), max(height, size.height)
            size = _make_dimensions("jpeg", width, height)
            if size is None:
                return None
        if marker == 0xDA:
            return size
        position += segment_length
    return None


def parse_gif_dimensions(data: bytes) -> Optional[ImageDimensions]:
    if ascii_at(data, 0, 6) not in ("GIF87a", "GIF89a") or len(data) < 10:
        return None
    width, height = u16le(data, 6), u16le(data, 8)
    if width == 0 or height == 0:
        return None
    # A frame may reach outside the logical screen and decoders then grow the
    # canvas, so the largest frame counts as well.
    position = 13 + (3 << ((data[10] & 7) + 1) if len(data) > 10 and data[10] & 0x80 else 0)
    while position < len(data):
        block = data[position]
        if block == 0x3B:
            break
        if block == 0x2C and position + 10 <= len(data):
            width = max(width, u16le(data, position + 1) + u16le(data, position + 5))
            height = max(height, u16le(data, position + 3) + u16le(data, position + 7))
            flags = data[position + 9]
            position += 11 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0)
        elif block == 0x21:
            position += 2
        else:
            position += 1
            continue
        while position < len(data) and data[position]:
            position += data[position] + 1
        position += 1
    return _make_dimensions("gif", width, height)


def parse_webp_dimensions(data: bytes) -> Optional[ImageDimensions]:
    if ascii_at(data, 0, 4) != "RIFF" or ascii_at(data, 8, 4) != "WEBP":
        return None
    position = 12
    for _chunks in range(64):
        if position + 8 > len(data):
            return None
        chunk_type = ascii_at(data, position, 4)
        size = u32le(data, position + 4)
        data_start = position + 8
        if size < 0 or data_start + size > len(data):
            return None
        if chunk_type == "VP8X":
            if size < 10 or data_start + 10 > len(data):
                return None
            width = 1 + data[data_start + 4] + (data[data_start + 5] << 8) + (data[data_start + 6] << 16)
            height = 1 + data[data_start + 7] + (data[data_start + 8] << 8) + (data[data_start + 9] << 16)
            return _make_dimensions("webp", width, height)
        if chunk_type == "VP8 ":
            if size < 10 or data_start + 10 > len(data):
                return None
            if not (data[data_start + 3] == 0x9D and data[data_start + 4] == 0x01 and data[data_start + 5] == 0x2A):
                return None
            width = u16le(data, data_start + 6) & 0x3FFF
            height = u16le(data, data_start + 8) & 0x3FFF
            return _make_dimensions("webp", width, height)
        if chunk_type == "VP8L":
            if size < 5 or data_start + 5 > len(data) or data[data_start] != 0x2F:
                return None
            bits = data[data_start + 1] | (data[data_start + 2] << 8) | (data[data_start + 3] << 16) | (data[data_start + 4] << 24)
            width = (bits & 0x3FFF) + 1
            height = ((bits >> 14) & 0x3FFF) + 1
            return _make_dimensions("webp", width, height)
        position = data_start + size + (size % 2)
    return None


def _signed32(value: int) -> int:
    return value - 0x100000000 if value > 0x7FFFFFFF else value


def parse_bmp_dimensions(data: bytes) -> Optional[ImageDimensions]:
    if ascii_at(data, 0, 2) != "BM" or len(data) < 26:
        return None
    dib_size = u32le(data, 14)
    if dib_size == 12:
        return _make_dimensions("bmp", u16le(data, 18), u16le(data, 20))
    if dib_size >= 40:
        if len(data) < 14 + dib_size:
            return None
        width = _signed32(u32le(data, 18))
        height = _signed32(u32le(data, 22))
        if width <= 0 or height == 0:
            return None
        return _make_dimensions("bmp", width, abs(height))
    return None


def parse_tiff_dimensions(data: bytes) -> Optional[ImageDimensions]:
    """Walk the main classic TIFF directory chain without reading image data."""
    if data[:4] == b"II*\x00":
        read16, read32 = u16le, u32le
    elif data[:4] == b"MM\x00*":
        read16, read32 = u16be, u32be
    else:
        return None

    offset = read32(data, 4)
    directories = []
    remaining_entries = 4096
    width = height = 0
    for _ in range(64):
        # Some writers place the directory immediately after odd-length pixel data.
        if offset < 8 or offset + 2 > len(data):
            return None
        count = read16(data, offset)
        if count < 2 or count > remaining_entries:
            return None
        remaining_entries -= count

        # Include the count and next-directory pointer in the occupied range.
        next_pointer = offset + 2 + 12 * count
        end = next_pointer + 4
        if end > len(data) or any(offset < stop and start < end for start, stop in directories):
            return None
        directories.append((offset, end))

        values = {}
        for entry in range(offset + 2, next_pointer, 12):
            tag = read16(data, entry)
            # ImageWidth/Length, TileWidth/Length, ImageDepth, TileDepth
            if tag not in (256, 257, 322, 323, 32997, 32998):
                continue
            kind = read16(data, entry + 2)
            if tag in values or kind not in (3, 4) or read32(data, entry + 4) != 1:
                return None
            # A single SHORT or LONG fits inline in the four-byte value field.
            value = read16(data, entry + 8) if kind == 3 else read32(data, entry + 8)
            if value <= 0 or value > _INT32_MAX:
                return None
            # Depth multiplies the decoded size, which a flat pixel count cannot show.
            if tag in (32997, 32998) and value != 1:
                return None
            values[tag] = value

        if 256 not in values or 257 not in values or (322 in values) != (323 in values):
            return None
        # A decoder may allocate a full tile even when the image is smaller.
        width = max(width, values[256], values.get(322, 0))
        height = max(height, values[257], values.get(323, 0))
        offset = read32(data, next_pointer)
        if offset == 0:
            return _make_dimensions("tiff", width, height)
    return None


def inspect_image_dimensions(input_bytes) -> Optional[ImageDimensions]:
    """Return width, height and pixels for PNG, JPEG, GIF, WebP, BMP, or classic TIFF.

    The function reads only bounded binary headers. It never invokes Pillow,
    libmagic, a codec, or a decoder.
    """
    data = normalize_bytes(input_bytes)
    return (
        parse_png_dimensions(data)
        or parse_jpeg_dimensions(data)
        or parse_gif_dimensions(data)
        or parse_webp_dimensions(data)
        or parse_bmp_dimensions(data)
        or parse_tiff_dimensions(data)
    )
