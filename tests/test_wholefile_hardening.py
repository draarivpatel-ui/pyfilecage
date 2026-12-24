"""Round-2 hardening tests: whole-file scanning with validated signatures.

Each attack hides a payload in one of the places a structural walker does not
treat as metadata: unreferenced DHT or DQT tables, entropy coded data, GIF
comments and sub-blocks, unknown WebP chunks, the BMP header gap or pixel
array, and PNG IDAT stored blocks. Every file must still be refused because
the scans carry enough fixed bits that chance cannot produce them.
"""
from __future__ import annotations

import io
import struct
import unittest
import zipfile
import zlib

from helpers import (
    ascii_bytes, bmp, concat_bytes, gif, has_finding, insert_before_png_iend, jpeg_segment, jpeg_with_scan,
    png, png_chunk, u16be_bytes, u32be_bytes, u32le_bytes, validate, webp_vp8,
)


def real_zip(content=b"PWNED-BY-EMBEDDED-ZIP\n", ff_safe=False):
    """A real ZIP archive written by zipfile, with real timestamps."""
    for attempt in range(20000):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("payload.txt", content + (b"n%d" % attempt if ff_safe else b""))
        data = buffer.getvalue()
        if not ff_safe or b"\xff" not in data:
            return data
    raise RuntimeError("no ff-safe zip found")


def real_zip64():
    """A small archive whose end record points to a ZIP64 record and locator.

    zipfile writes these only for huge archives, so they are added by hand.
    """
    data = real_zip()
    at = data.rindex(b"PK\x05\x06")
    entries, size, offset = struct.unpack("<HII", data[at + 10:at + 20])
    record = b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, entries, entries, size, offset)
    locator = b"PK\x06\x07" + struct.pack("<IQI", 0, at, 1)
    end = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    return data[:at] + record + locator + end


ZIP = real_zip()
ZIP_FFSAFE = real_zip(ff_safe=True)
SCRIPT = b"<script>alert(1)</script>"
PHP = b"<?php system($_GET['c']); ?>"
PHP_SHORT = b"<?=`$_GET[0]`?>"
SVG = b"<svg/onload=alert(1)>"
ASP = b'<%eval request("x")%>'
PDF = b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF"
ELF = b"\x7fELF\x02\x01\x01" + b"\x00" * 40


def pe_bytes():
    header = bytearray(b"MZ" + b"\x00" * 0x3A)
    header += u32le_bytes(0x40)
    return bytes(header) + b"PE\x00\x00" + b"\x00" * 32


PE = pe_bytes()


def dht_carrier(payload, table_id=3):
    """DHT segments carrying the payload as symbol bytes of an unreferenced table."""
    out = b""
    for off in range(0, len(payload), 256):
        part = payload[off:off + 256]
        count = len(part)
        counts = [0] * 16
        remaining = count
        for length in range(8, 17):
            if remaining <= 0:
                break
            take = min(remaining, 255)
            counts[length - 1] = take
            remaining -= take
        assert remaining == 0
        body = bytes([table_id]) + bytes(counts) + part
        out += jpeg_segment(0xC4, body)
    return out


def dqt_carrier(payload, table_id=3):
    """DQT segments carrying the payload in an unreferenced quantization table."""
    out = b""
    for off in range(0, len(payload), 64):
        part = payload[off:off + 64]
        part = part + b"\x00" * (64 - len(part))
        out += jpeg_segment(0xDB, bytes([table_id]) + part)
    return out


def base_jpeg():
    return jpeg_with_scan(16, 16, entropy=b"\x11\x22\x33\xff\x00\x44\xff\xd0\x55\xab")


def jpeg_insert_before_eoi(data, insert):
    assert data[-2:] == b"\xff\xd9"
    return data[:-2] + insert + data[-2:]


def jpeg_insert_after_sof(data, insert):
    marker_position = data.find(b"\xff\xc0")
    assert marker_position != -1
    length = struct.unpack(">H", data[marker_position + 2:marker_position + 4])[0]
    end = marker_position + 2 + length
    return data[:end] + insert + data[end:]


def gif_with_comment(payload):
    """GIF89a with a comment extension holding the payload before the trailer."""
    base = gif(2, 2, trailer=True)
    assert base[-1:] == b"\x3b"
    blocks = b""
    for off in range(0, len(payload), 255):
        part = payload[off:off + 255]
        blocks += bytes([len(part)]) + part
    return base[:-1] + b"\x21\xfe" + blocks + b"\x00" + base[-1:]


def gif_with_app_extension(payload):
    base = gif(2, 2, trailer=True)
    blocks = b""
    for off in range(0, len(payload), 255):
        part = payload[off:off + 255]
        blocks += bytes([len(part)]) + part
    return base[:-1] + b"\x21\xff\x0bACME-PAYLOAD" + blocks + b"\x00" + base[-1:]


def webp_with_chunk(payload, fourcc=b"JUNK"):
    """WebP with an extra chunk inside the declared RIFF size."""
    base = webp_vp8(4, 4)
    chunk = fourcc + u32le_bytes(len(payload)) + payload + (b"\x00" if len(payload) % 2 else b"")
    data = base + chunk
    return data[:4] + u32le_bytes(len(data) - 8) + data[8:]


def bmp_with_gap_payload(payload):
    """BMP whose pixel offset leaves a header gap holding the payload."""
    base = bmp(4, 4)
    pix_off = struct.unpack("<I", base[10:14])[0]
    new_off = pix_off + len(payload)
    data = base[:10] + struct.pack("<I", new_off) + base[14:pix_off] + payload + base[pix_off:]
    return data[:2] + struct.pack("<I", len(data)) + data[6:]


def bmp_with_pixel_payload(payload):
    base = bmp(4, 4)
    return base[:-len(payload)] + payload


def png_idat_stored(payload):
    """Valid PNG whose IDAT is a zlib stream of uncompressed stored blocks."""
    def chunk(typ, data):
        return u32be_bytes(len(data)) + typ + data + u32be_bytes(zlib.crc32(typ + data) & 0xFFFFFFFF)
    width = max(1, len(payload))
    ihdr = struct.pack(">IIBBBBB", width, 1, 8, 0, 0, 0, 0)
    raw = b"\x00" + payload
    blocks = b""
    off = 0
    while off < len(raw):
        part = raw[off:off + 65535]
        final = 1 if off + len(part) >= len(raw) else 0
        blocks += bytes([final]) + struct.pack("<H", len(part)) + struct.pack("<H", 0xFFFF - len(part)) + part
        off += len(part)
    zstream = b"\x78\x01" + blocks + struct.pack(">I", zlib.adler32(raw) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zstream) + chunk(b"IEND", b"")


def expect_polyglot(test, data, name, mime, pattern=None):
    result = validate(data, name, mime)
    test.assertFalse(result.allowed, "%s was allowed" % name)
    test.assertTrue(has_finding(result, "FILECAGE_POLYGLOT") or has_finding(result, "FILECAGE_ACTIVE_CONTENT"),
                    "%s carried no polyglot or active-content finding" % name)
    return result


class ZipInHidingPlacesTest(unittest.TestCase):
    """A working image-plus-ZIP polyglot must be refused wherever the archive hides."""

    def test_zip_in_dht_table_between_scans(self):
        data = jpeg_insert_after_sof(base_jpeg(), dht_carrier(ZIP))
        expect_polyglot(self, data, "photo.jpg", "image/jpeg")

    def test_zip_in_dht_table_before_eoi(self):
        data = jpeg_insert_before_eoi(base_jpeg(), dht_carrier(ZIP))
        expect_polyglot(self, data, "photo.jpg", "image/jpeg")

    def test_zip_in_entropy_data(self):
        data = jpeg_insert_before_eoi(base_jpeg(), ZIP_FFSAFE)
        expect_polyglot(self, data, "photo.jpg", "image/jpeg")

    def test_zip_in_gif_comment(self):
        expect_polyglot(self, gif_with_comment(ZIP), "image.gif", "image/gif")

    def test_zip_in_gif_app_extension(self):
        expect_polyglot(self, gif_with_app_extension(ZIP), "image.gif", "image/gif")

    def test_zip_in_webp_unknown_chunk(self):
        expect_polyglot(self, webp_with_chunk(ZIP), "image.webp", "image/webp")

    def test_zip_in_bmp_gap(self):
        expect_polyglot(self, bmp_with_gap_payload(ZIP), "image.bmp", "image/bmp")

    def test_zip_in_png_idat_stored_blocks(self):
        expect_polyglot(self, png_idat_stored(ZIP), "image.png", "image/png")

    def test_zip_with_prepended_junk_extracts_like_zipfile(self):
        # sanity: the fixture really is a working polyglot payload for zipfile
        concat = base_jpeg() + ZIP
        start = concat.find(ZIP[:4])
        self.assertNotEqual(start, -1)
        with zipfile.ZipFile(io.BytesIO(concat[start:])) as archive:
            self.assertIn("payload.txt", archive.namelist())


class ZipEndRecordValidationTest(unittest.TestCase):
    def test_real_zip_with_real_timestamp_in_com_is_refused(self):
        # regression: the method field lives at offset +8, the time at +10
        data = jpeg_insert_after_sof(base_jpeg(), jpeg_segment(0xFE, ZIP))
        expect_polyglot(self, data, "photo.jpg", "image/jpeg")

    def test_local_header_with_real_timestamp_in_trailing_is_refused(self):
        # a lone local header (streaming-style partial archive) in trailing data
        local = ZIP[:ZIP.find(b"PK\x01\x02")] if b"PK\x01\x02" in ZIP else ZIP[:60]
        self.assertTrue(local.startswith(b"PK\x03\x04"))
        stamp = struct.unpack("<H", local[10:12])[0]
        self.assertNotEqual(stamp, 0, "fixture should carry a real timestamp")
        data = base_jpeg() + local
        expect_polyglot(self, data, "photo.jpg", "image/jpeg")

    def test_zip64_archive_in_trailing_is_refused(self):
        archive = real_zip64()
        self.assertIn(b"PK\x06\x06", archive)
        with zipfile.ZipFile(io.BytesIO(archive)) as opened:
            self.assertEqual(opened.namelist(), ["payload.txt"])
        expect_polyglot(self, base_jpeg() + archive, "photo.jpg", "image/jpeg")

    def test_zip64_end_records_alone_are_refused_or_accepted_without_an_error(self):
        archive = real_zip64()
        records = archive[archive.index(b"PK\x06\x06"):]
        for tail in (records, records[56:], records[76:]):
            with self.subTest(length=len(tail)):
                validate(base_jpeg() + tail, "photo.jpg", "image/jpeg")

    def test_compressed_png_text_follows_the_same_rules_as_plain_text(self):
        for text, safe in ((b"use <% here", True), (b"width <svg", True),
                           (b"<?= the short tag prints a value in a template", True),
                           (b"<% this opens a block in an old template", True),
                           (ASP, False), (PHP, False), (SVG, False)):
            for name, payload in (("tEXt", b"note\x00" + text), ("zTXt", b"note\x00\x00" + zlib.compress(text))):
                with self.subTest(text=text, chunk=name):
                    data = insert_before_png_iend(png(), png_chunk(name, payload))
                    self.assertEqual(validate(data, "image.png", "image/png").allowed, safe)

    def test_eocd_with_comment_and_image_bytes_after_is_refused(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.comment = b"trailing-junk-shield"
            archive.writestr("payload.txt", b"x")
        data = base_jpeg() + buffer.getvalue() + b"\xff\xd9\xff\xd9"
        expect_polyglot(self, data, "photo.jpg", "image/jpeg")

    def test_fragmented_zip_in_dqt_tables_is_refused_by_its_local_header(self):
        # a zip chopped into 64 byte quantization tables never assembles for a
        # reader, but its first local header sits contiguous inside the first
        # table: validated local headers count anywhere in the file.
        data = jpeg_insert_after_sof(base_jpeg(), dqt_carrier(ZIP))
        self.assertIn(ZIP[:30], data, "fixture local header should be contiguous")
        result = validate(data, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed, "fragmented DQT zip was allowed")
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_zip_local_header_chance_bytes_stay_accepted(self):
        # PK\x03\x04 followed by fields that fail validation must not fire
        bad = b"PK\x03\x04" + b"\xff" * 26 + b"junk"
        data = jpeg_insert_before_eoi(base_jpeg(), bad.replace(b"\xff", b"\xfe"))
        result = validate(data, "photo.jpg", "image/jpeg")
        self.assertTrue(result.allowed, result.findings)

    def test_random_pk_bytes_in_entropy_are_not_flagged(self):
        # the two bytes PK with junk that fails validation must stay accepted
        noise = bytes((index * 37 + 11) % 256 for index in range(2048))
        noise = noise[:100] + b"PK\x05\x06" + b"\x00" * 18 + noise[100:]
        data = jpeg_with_scan(16, 16, entropy=noise.replace(b"\xff", b"\xfe"))
        result = validate(data, "photo.jpg", "image/jpeg")
        self.assertTrue(result.allowed, result.findings)


class MarkupInHidingPlacesTest(unittest.TestCase):
    """Active markup must be refused wherever it hides in the file."""

    def check_payloads(self, make, name, mime):
        for label, payload in (("script", SCRIPT), ("php", PHP), ("svg", SVG)):
            data = make(payload)
            result = validate(data, name, mime)
            self.assertFalse(result.allowed, "%s with %s was allowed" % (name, label))
            self.assertTrue(has_finding(result, "FILECAGE_ACTIVE_CONTENT"),
                            "%s with %s carried no active-content finding" % (name, label))

    def test_markup_in_dht_table(self):
        self.check_payloads(lambda p: jpeg_insert_after_sof(base_jpeg(), dht_carrier(p)), "photo.jpg", "image/jpeg")

    def test_markup_in_dqt_table(self):
        self.check_payloads(lambda p: jpeg_insert_after_sof(base_jpeg(), dqt_carrier(p)), "photo.jpg", "image/jpeg")

    def test_markup_in_entropy_data(self):
        for label, payload in (("script", SCRIPT), ("php", PHP), ("svg", SVG)):
            ff_safe = payload.replace(b"\xff", b"\xfe")  # payloads carry no ff bytes anyway
            data = jpeg_insert_before_eoi(base_jpeg(), ff_safe)
            result = validate(data, "photo.jpg", "image/jpeg")
            self.assertFalse(result.allowed, "entropy %s was allowed" % label)

    def test_markup_in_gif_comment(self):
        self.check_payloads(gif_with_comment, "image.gif", "image/gif")

    def test_markup_in_gif_app_extension(self):
        self.check_payloads(gif_with_app_extension, "image.gif", "image/gif")

    def test_markup_in_webp_unknown_chunk(self):
        self.check_payloads(webp_with_chunk, "image.webp", "image/webp")

    def test_markup_in_bmp_gap(self):
        self.check_payloads(bmp_with_gap_payload, "image.bmp", "image/bmp")

    def test_markup_in_bmp_pixels(self):
        self.check_payloads(bmp_with_pixel_payload, "image.bmp", "image/bmp")

    def test_markup_in_png_idat_stored_blocks(self):
        for label, payload in (("script", SCRIPT), ("php", PHP), ("svg", SVG)):
            result = validate(png_idat_stored(payload), "image.png", "image/png")
            self.assertFalse(result.allowed, "png idat %s was allowed" % label)


class ContainerTrailerBypassTest(unittest.TestCase):
    """A 3 byte FF D8 FF prefix must not switch off any check."""

    def test_trailing_ffd8ff_markup_is_refused(self):
        for label, payload in (("script", SCRIPT), ("php", PHP), ("svg", SVG)):
            data = base_jpeg() + b"\xff\xd8\xff\xe0\x00\x10JFIF" + payload
            result = validate(data, "photo.jpg", "image/jpeg")
            self.assertFalse(result.allowed, "ffd8ff %s was allowed" % label)

    def test_trailing_ftyp_markup_is_refused(self):
        ftyp = struct.pack(">I", 24) + b"ftypmp42" + b"\x00" * 12
        for label, payload in (("script", SCRIPT), ("php", PHP)):
            data = base_jpeg() + ftyp + payload
            result = validate(data, "photo.jpg", "image/jpeg")
            self.assertFalse(result.allowed, "ftyp %s was allowed" % label)

    def test_motionphoto_mdat_markup_is_refused(self):
        ftyp = struct.pack(">I", 24) + b"ftypmp42" + b"\x00" * 12
        mdat = struct.pack(">I", 8 + len(SCRIPT + PHP)) + b"mdat" + SCRIPT + PHP
        data = base_jpeg() + ftyp + struct.pack(">I", 8) + b"free" + mdat
        result = validate(data, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed)

    def test_mpf_second_image_com_markup_is_refused(self):
        mpf_header = b"MPF\x00" + b"\x00" * 20
        carrier = jpeg_insert_after_sof(base_jpeg(), jpeg_segment(0xE2, mpf_header))
        second = jpeg_insert_after_sof(base_jpeg(), jpeg_segment(0xFE, SCRIPT + PHP))
        result = validate(carrier + second, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed)


class XmlDeclarationTest(unittest.TestCase):
    """<?xml counts nowhere in a picture: real cameras write XML trailers."""

    def test_xml_trailer_after_jpeg_is_accepted(self):
        trailer = b"\x00" * 120 + ascii_bytes('<?xml version="1.0" encoding="utf-8"?>') + b"<resx>" + b"x" * 400
        result = validate(base_jpeg() + trailer, "photo.jpg", "image/jpeg")
        self.assertFalse(has_finding(result, "FILECAGE_POLYGLOT"), result.findings)

    def test_xml_in_com_metadata_is_accepted(self):
        meta = jpeg_segment(0xFE, ascii_bytes('<?xml version="1.0"?><metadata/>'))
        data = jpeg_insert_after_sof(base_jpeg(), meta)
        result = validate(data, "photo.jpg", "image/jpeg")
        self.assertFalse(has_finding(result, "FILECAGE_POLYGLOT"), result.findings)

    def test_html_trailing_is_still_refused(self):
        trailer = ascii_bytes("<html><body><script>alert(1)</script></body></html>")
        result = validate(base_jpeg() + trailer, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed)


class BinarySignatureHidingPlacesTest(unittest.TestCase):
    def test_elf_in_entropy_data(self):
        ff_free_elf = ELF.replace(b"\xff", b"\xfe")
        data = jpeg_insert_before_eoi(base_jpeg(), ff_free_elf)
        result = validate(data, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed)

    def test_pe_in_dht_table(self):
        data = jpeg_insert_after_sof(base_jpeg(), dht_carrier(PE))
        result = validate(data, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed)

    def test_wasm_in_webp_unknown_chunk(self):
        result = validate(webp_with_chunk(b"\x00asm\x01\x00\x00\x00" + b"\x00" * 8), "image.webp", "image/webp")
        self.assertFalse(result.allowed)

    def test_pdf_signature_in_first_1024_bytes_in_dht(self):
        # %PDF- inside the first 1024 bytes, hidden in a structural segment
        payload = PDF
        data = jpeg_insert_after_sof(base_jpeg(), dht_carrier(payload))
        assert data.find(b"%PDF-") < 1024
        result = validate(data, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))


class PhpTagWhitespaceTest(unittest.TestCase):
    def test_php_tag_with_whitespace_in_trailing_is_refused(self):
        result = validate(base_jpeg() + b"\xff\xd8\xff" + PHP, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed)

    def test_short_php_echo_attack_is_caught(self):
        # the shortest real attack must still be caught
        result = validate(base_jpeg() + PHP_SHORT, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed, "short php echo attack was allowed")

    def test_short_svg_attack_is_caught(self):
        result = validate(base_jpeg() + SVG, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed, "short svg attack was allowed")

    def test_asp_attack_is_caught(self):
        result = validate(base_jpeg() + ASP, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed, "asp attack was allowed")

    def test_binary_inside_string_then_closer_in_code_is_refused(self):
        # bytes inside a string literal are neutral the way the language reads
        # them, but the closing tag after the literal is a code position, so
        # this shape is refused. What must stay accepted is the closer hiding
        # inside the noise of the literal itself, the next test.
        payload = b"<?=`\x00\xff\xfe binary junk`?>"
        data = jpeg_insert_before_eoi(base_jpeg(), payload)
        result = validate(data, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed, "closer at a code position after the literal was allowed")

    def test_quote_then_noise_then_closer_is_not_code(self):
        # the exact false-positive shape measured on the honest corpus: a quote
        # byte after the marker, then noise holding the closer inside the "literal"
        noise = bytes((index * 31 + 7) % 256 for index in range(64)).replace(b"\xff", b"\xfe")
        payload = b'<%"' + noise[:10] + b"%>" + noise[10:30] + b'"' + noise[30:]
        data = jpeg_with_scan(16, 16, entropy=payload.replace(b"\xff", b"\xfe"))
        result = validate(data, "photo.jpg", "image/jpeg")
        self.assertTrue(result.allowed, result.findings)

    def test_printable_attack_with_quotes_still_caught(self):
        payload = b'<?=system("cat /etc/passwd")?>'
        data = jpeg_insert_before_eoi(base_jpeg(), payload)
        result = validate(data, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed, "printable attack with a quoted argument was allowed")

    def test_short_fragments_without_context_are_accepted(self):
        # fragments too short to carry a payload slip through and can do nothing
        for fragment in (b"<?=", b"<svg/x;", b"<%\x00\x01"):
            data = base_jpeg() + b"\x00\x01\x02" + fragment + b"\x03\x04\x05"
            result = validate(data, "photo.jpg", "image/jpeg")
            self.assertFalse(has_finding(result, "FILECAGE_ACTIVE_CONTENT"),
                             "%r was flagged" % fragment)


if __name__ == "__main__":
    unittest.main()
