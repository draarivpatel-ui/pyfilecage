"""Adversarial tests for embedded payloads hidden inside image containers."""
from __future__ import annotations

import unittest
import zlib

from helpers import (
    ascii_bytes, bmp, compressed_text_png, concat_bytes, has_finding, insert_before_png_iend,
    jpeg, pdf, png, png_chunk, u32le_bytes, validate, webp_vp8,
)

ELF = b"\x7fELF" + b"\x02\x01\x01\x00" + b"\x00" * 32
WASM = b"\x00asm\x01\x00\x00\x00" + b"\x00" * 8
ZSTD = b"\x28\xb5\x2f\xfd" + b"\x00" * 8
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 8
SQLITE = ascii_bytes("SQLite format 3\x00") + b"\x01" * 16
JAVA_CLASS = b"\xca\xfe\xba\xbe" + b"\x00" * 12


def pe_bytes():
    header = bytearray(b"MZ" + b"\x00" * 0x3A)
    header += u32le_bytes(0x40)
    return bytes(header) + b"PE\x00\x00" + b"\x00" * 32


def png_with_idat_payload(plain):
    compressed = zlib.compress(plain)
    base = png(idat=False, iend=False)
    return base + png_chunk("IDAT", compressed) + png_chunk("IEND", b"")


def png_with_text_chunk(payload, chunk_type="tEXt"):
    return insert_before_png_iend(png(), png_chunk(chunk_type, payload))


def webp_with_trailing(trailing):
    base = webp_vp8(4, 4)
    return base + trailing


class EmbeddedBinarySignatureTest(unittest.TestCase):
    def test_elf_in_png_ancillary_chunk(self):
        data = png_with_text_chunk(ascii_bytes("comment\x00") + ELF)
        result = validate(data, "image.png", "image/png")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_elf_after_jpeg_end_of_image(self):
        result = validate(jpeg(4, 4) + ELF, "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_pe_after_jpeg_end_of_image(self):
        result = validate(jpeg(4, 4) + pe_bytes(), "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_mz_without_pe_header_is_not_flagged(self):
        result = validate(jpeg(4, 4) + b"MZ" + b"\x00" * 64, "photo.jpg", "image/jpeg")
        self.assertFalse(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_elf_after_bmp_declared_size(self):
        result = validate(bmp(2, 2) + ELF, "image.bmp", "image/bmp")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_wasm_after_webp_declared_end(self):
        result = validate(webp_with_trailing(WASM), "image.webp", "image/webp")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_zstd_in_png_ancillary_chunk(self):
        data = png_with_text_chunk(ascii_bytes("comment\x00") + ZSTD)
        result = validate(data, "image.png", "image/png")
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_ole_in_png_ancillary_chunk(self):
        data = png_with_text_chunk(ascii_bytes("comment\x00") + OLE)
        result = validate(data, "image.png", "image/png")
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_sqlite_in_uncompressed_itxt(self):
        keyword = ascii_bytes("comment")
        payload = keyword + b"\x00\x00\x00\x00\x00" + SQLITE
        data = png_with_text_chunk(payload, "iTXt")
        result = validate(data, "image.png", "image/png")
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_java_class_after_jpeg_end(self):
        result = validate(jpeg(4, 4) + JAVA_CLASS, "photo.jpg", "image/jpeg")
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_elf_after_png_iend(self):
        data = png() + ELF
        result = validate(data, "image.png", "image/png")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_clean_images_have_no_polyglot_finding(self):
        for data, name, mime in (
            (png(), "image.png", "image/png"),
            (jpeg(4, 4), "photo.jpg", "image/jpeg"),
            (bmp(2, 2), "image.bmp", "image/bmp"),
            (webp_vp8(4, 4), "image.webp", "image/webp"),
        ):
            result = validate(data, name, mime)
            self.assertFalse(has_finding(result, "FILECAGE_POLYGLOT"), name)


class InflatedPngImageDataTest(unittest.TestCase):
    def test_script_inside_inflated_idat(self):
        data = png_with_idat_payload(ascii_bytes("<script>alert(1)</script>") + b"\x00" * 32)
        result = validate(data, "image.png", "image/png")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_ACTIVE_CONTENT"))

    def test_elf_inside_inflated_idat(self):
        data = png_with_idat_payload(b"\x00" + ELF)
        result = validate(data, "image.png", "image/png")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_html_root_inside_inflated_idat(self):
        data = png_with_idat_payload(ascii_bytes("\x00<html><body>") + b"\x00" * 8)
        result = validate(data, "image.png", "image/png")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))


class MalformedPngTextChunkTest(unittest.TestCase):
    def test_itxt_invalid_compression_method_is_limited(self):
        keyword = ascii_bytes("comment")
        compressed = zlib.compress(ascii_bytes("<script>alert(2)</script>"))
        payload = keyword + b"\x00\x01\x09\x00\x00" + compressed
        data = png_with_text_chunk(payload, "iTXt")
        result = validate(data, "image.png", "image/png")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_PNG_TEXT_SCAN_LIMIT"))

    def test_ztxt_invalid_compression_method_is_limited(self):
        keyword = ascii_bytes("comment")
        compressed = zlib.compress(ascii_bytes("<script>alert(3)</script>"))
        payload = keyword + b"\x00\x09" + compressed
        data = png_with_text_chunk(payload, "zTXt")
        result = validate(data, "image.png", "image/png")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_PNG_TEXT_SCAN_LIMIT"))

    def test_valid_compressed_text_chunk_has_no_scan_limit(self):
        result = validate(compressed_text_png("zTXt"), "image.png", "image/png")
        self.assertFalse(has_finding(result, "FILECAGE_PNG_TEXT_SCAN_LIMIT"))


class ImageDocumentPolyglotTest(unittest.TestCase):
    def test_html_root_in_png_text_chunk(self):
        data = png_with_text_chunk(ascii_bytes("comment\x00<html><body onload=alert(1)>"))
        result = validate(data, "image.png", "image/png")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))

    def test_xml_declaration_in_jpeg_trailing(self):
        result = validate(jpeg(4, 4) + ascii_bytes("<?xml version=\"1.0\"?><x/>"), "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_POLYGLOT"))


class HtmlActiveVectorTest(unittest.TestCase):
    def check_active(self, body, label):
        result = validate(pdf(body), "document.pdf", "application/pdf")
        self.assertFalse(result.allowed, label)
        self.assertTrue(has_finding(result, "FILECAGE_ACTIVE_CONTENT"), label)

    def test_img_onerror_in_pdf(self):
        self.check_active("<img src=x onerror=alert(1)>", "img onerror")

    def test_body_onload_in_pdf(self):
        self.check_active("<body onload=alert(1)>", "body onload")

    def test_meta_refresh_in_pdf(self):
        self.check_active('<meta http-equiv="refresh" content="0;url=javascript:alert(1)">', "meta refresh")

    def test_form_in_pdf(self):
        self.check_active('<form action="javascript:alert(1)"><input type=submit autofocus></form>', "form")

    def test_base_href_in_pdf(self):
        self.check_active('<base href="https://evil.invalid/">', "base")

    def test_input_autofocus_in_pdf(self):
        self.check_active('<input autofocus onfocus=alert(1)>', "input autofocus")

    def test_video_onerror_in_pdf(self):
        self.check_active('<video src=x onerror=alert(1)>', "video")

    def test_marquee_in_pdf(self):
        self.check_active('<marquee onstart=alert(1)>', "marquee")

    def test_details_ontoggle_in_pdf(self):
        self.check_active('<details open ontoggle=alert(1)>', "details")

    def test_frame_in_pdf(self):
        self.check_active('<frame src="javascript:alert(1)">', "frame")

    def test_img_onerror_in_jpeg_trailing(self):
        result = validate(jpeg(4, 4) + ascii_bytes("<img src=x onerror=alert(1)>"), "photo.jpg", "image/jpeg")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_ACTIVE_CONTENT"))

    def test_uppercase_img_in_pdf(self):
        self.check_active("<IMG SRC=x ONERROR=alert(1)>", "uppercase img")

    def test_plain_text_mentioning_tags_is_binary_only(self):
        # The word alone, without a tag delimiter after the name, is not markup.
        result = validate(pdf("the sequence <imagine nothing here"), "document.pdf", "application/pdf")
        self.assertFalse(has_finding(result, "FILECAGE_ACTIVE_CONTENT"))


if __name__ == "__main__":
    unittest.main()
