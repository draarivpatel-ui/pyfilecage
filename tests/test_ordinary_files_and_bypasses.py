"""Ordinary compressed files must pass, and known scanner bypasses must not."""
from __future__ import annotations

import io
import random
import struct
import sys
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from pyfilecage import inspect_file_bytes, inspect_image_dimensions, validate_upload  # noqa: E402

SVG_NS = 'xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"'


def codes(result):
    return [item.code for item in result.findings]


def jpeg(payload):
    sof = b"\xff\xc0\x00\x11\x08" + struct.pack(">HH", 100, 100) + b"\x03\x01\x22\x00\x02\x11\x01\x03\x11\x01"
    return b"\xff\xd8" + sof + b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00" + payload + b"\xff\xd9"


def ooxml(extra, data=b""):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<d/>")
        for name, content in extra:
            archive.writestr(name, content)
    return buffer.getvalue() + data


class OrdinaryFileTests(unittest.TestCase):
    def setUp(self):
        self.random = random.Random(1223)

    def noise(self, size):
        return bytes(self.random.getrandbits(8) for _ in range(size))

    def test_compressed_photo_data_is_not_server_code(self):
        data = jpeg(self.noise(400000).replace(b"PK", b"pk"))
        self.assertIn(b"<%", data)
        result = validate_upload({"bytes": data, "filename": "photo.jpg", "content_type": "image/jpeg"}, "images-safe")
        self.assertTrue(result.allowed, codes(result))

    def test_docx_with_a_photo_passes(self):
        data = ooxml([("word/media/image1.jpg", self.noise(400000))])
        self.assertIn(b"<%", data)
        result = validate_upload({"bytes": data, "filename": "report.docx"}, "documents-safe")
        self.assertTrue(result.allowed, codes(result))

    def test_server_code_in_an_image_is_still_found(self):
        for payload in (b"<% Runtime.getRuntime().exec(request.getParameter(\"c\")); %>",
                        b"<?=`$_GET[0]`?>", b"<?= system($_GET['command']) . 'some more text to fill it' ?>", b"<svg onload=alert(1)>",
                        b"<?=/*" + b"\x80" * 80 + b"*/system($_GET[1])?>", b"<%/*" + b"\x80" * 80 + b"*/ run(); %>"):
            with self.subTest(payload=payload):
                result = inspect_file_bytes(jpeg(self.noise(3000).replace(b"<", b"a") + payload + self.noise(300)))
                self.assertIn("FILECAGE_ACTIVE_CONTENT", codes(result))

    def test_short_pdf_names_in_binary_streams_pass_but_real_keys_do_not(self):
        head = b"%PDF-1.7\n1 0 obj\n<</Length 40>>\nstream\n"
        tail = b"\nendstream\nendobj\n"
        noise = b"\x81\x92\xa3\xb4\xc5\xd6\xe7\xf8" * 3
        for name in (b"/JS\x00", b"/js)", b"/AA\x01", b"/aa]"):
            with self.subTest(name=name):
                self.assertTrue(inspect_file_bytes(head + noise + name + noise + tail).allowed)
        for name in (b"/JS(app.alert)", b"/JS <6170>", b"/J#53 12 0 R", b"/AA<</O 3 0 R>>", b"/AA %c\n4 0 R", b"/JS 00000000012 0 R"):
            with self.subTest(name=name):
                self.assertIn("FILECAGE_PDF_ACTIVE_CONTENT", codes(inspect_file_bytes(head + noise + name + noise + tail)))

    def test_short_echo_at_the_end_of_a_file_is_found(self):
        result = inspect_file_bytes(b"GIF89a\x01\x00\x01\x00\x00\x00\x00;<?=`id`")
        self.assertIn("FILECAGE_ACTIVE_CONTENT", codes(result))

    def test_padding_does_not_hide_a_short_pdf_key(self):
        for body in (b"/AA" + b" " * 70 + b"<</O 3 0 R>>", b"/JS" + b"\n" * 70 + b"(app.alert(1))",
                     b"/AA %" + b"c" * 400 + b"\n<</O 3 0 R>>", b"/AA 3 %" + b"c" * 400 + b"\n0 R"):
            data = b"%PDF-1.7\n1 0 obj\n<<\n%\x80\x81\x82\x83\n" + body + b">>\nendobj\n"
            self.assertIn("FILECAGE_PDF_ACTIVE_CONTENT", codes(inspect_file_bytes(data)))

    def test_text_family_extensions(self):
        for name, data in (
            ("bmi.csv", b"BMI,age\n22,30\n"), ("one.csv", b"name\nann\nbob\n"), ("semi.csv", b"a;b\n1;2\n"),
            ("quoted.csv", b'id,note\n1,"two\nlines"\n2,x\n'), ("list.txt", b"apples, 3\npears, 4\n"), ("data.txt", b'{"a": 1}'),
        ):
            with self.subTest(name=name):
                result = validate_upload({"bytes": data, "filename": name}, "documents-safe")
                self.assertTrue(result.allowed, codes(result))
                self.assertEqual(result.safe_filename, name)
        self.assertFalse(validate_upload({"bytes": b"plain words", "filename": "a.json"}, "documents-safe").allowed)


class BypassTests(unittest.TestCase):
    def assert_svg_blocked(self, body):
        data = ("<svg " + SVG_NS + ">" + body + "</svg>").encode("utf-8")
        result = validate_upload({"bytes": data, "filename": "a.svg"}, {"allow_svg": True})
        self.assertIn("FILECAGE_SVG_ACTIVE_CONTENT", codes(result), body)

    def test_svg_bypasses(self):
        for body in (
            "<?x ' ?><script>alert(1)</script><?y ' ?>",
            '<g xmlns:\u00e9="http://www.w3.org/2000/svg"><\u00e9:script>alert(1)</\u00e9:script></g>',
            '<a xmlns:\u00e9="http://www.w3.org/1999/xlink" \u00e9:href="javascript:alert(1)">x</a>',
            '<style>a{background:url("https://evil.test/x" )}</style>',
            "<style>a{background:url(https://evil.test/x</style>",
            '<image href="/\\evil.test/x.png"/>',
            '<image href="\\\\evil.test/x.png"/>',
            '<image><set attributeName="href" to="https://evil.test/x.png"/></image>',
            '<image><animate attributeName="xlink:href" values="#a;//evil.test/x.png"/></image>',
            '<base xmlns="http://www.w3.org/1999/xhtml" href="https://evil.test/"/><image href="x.png"/>',
        ):
            with self.subTest(body=body):
                self.assert_svg_blocked(body)

    def test_ordinary_svg_still_passes(self):
        data = ('<?xml version="1.0"?><!-- it\'s fine --><svg ' + SVG_NS + '><rect fill="url(#g)" style="fill:url( \'#g\' )"/>'
                '<a href="https://example.com">x</a><use href="#s"/><animate attributeName="x" values="0;5"/></svg>').encode()
        result = validate_upload({"bytes": data, "filename": "a.svg"}, {"allow_svg": True})
        self.assertTrue(result.allowed, codes(result))

    def test_macro_part_after_many_entries_or_trailing_bytes(self):
        filler = [("word/m/%d.xml" % index, "") for index in range(200)]
        for data in (ooxml(filler + [("word/vbaProject.bin", b"x")]), ooxml(filler + [("word/vbaProject.bin", b"x")], b"\n")):
            result = validate_upload({"bytes": data, "filename": "report.docx"}, "documents-safe")
            self.assertIn("FILECAGE_EXECUTABLE_TYPE", codes(result))

    def test_false_end_records_in_the_comment_do_not_hide_macros(self):
        class Stream(io.RawIOBase):
            def __init__(self):
                self.data = bytearray()

            def writable(self):
                return True

            def write(self, chunk):
                self.data += chunk
                return len(chunk)

        stream = Stream()
        with zipfile.ZipFile(stream, "w") as archive:
            for name in ("[Content_Types].xml", "word/document.xml", "word/vbaProject.bin"):
                archive.writestr(name, "<x/>")
            archive.comment = (b"PK\x05\x06" + b"\x00" * 18) * 4 + b"x"
        result = validate_upload({"bytes": bytes(stream.data), "filename": "report.docx"}, "documents-safe")
        self.assertIn("FILECAGE_EXECUTABLE_TYPE", codes(result))

    def test_gif_frame_larger_than_the_screen(self):
        def gif(width, height):
            return (b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff\x21\xf9\x04\x00\x00\x00\x00\x00,"
                    + struct.pack("<HHHH", 0, 0, width, height) + b"\x00\x02\x02\x4c\x01\x00;")
        self.assertEqual(inspect_image_dimensions(gif(1, 1)).pixels, 1)
        self.assertEqual(inspect_image_dimensions(gif(60000, 50000)).pixels, 3000000000)
        self.assertIn("FILECAGE_MAX_PIXELS", codes(inspect_file_bytes(gif(60000, 50000), "images-safe")))

    def test_a_second_size_header_counts(self):
        def frame(width, height):
            return b"\xff\xc0\x00\x0b\x08" + struct.pack(">HH", height, width) + b"\x01\x01\x11\x00"

        def header(width, height):
            return b"\x00\x00\x00\x0dIHDR" + struct.pack(">II", width, height) + b"\x08\x00\x00\x00\x00" + b"\x00" * 4
        scan = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x00\xff\xd9"
        thumbnail = b"\xff\xe1\x00\x0f" + frame(60000, 50000)
        for data, pixels in (
            (b"\xff\xd8" + frame(1, 1) + frame(60000, 50000) + scan, 3000000000),
            (b"\xff\xd8" + frame(1, 1) + b"ab\xff\x00" + frame(60000, 50000) + scan, 3000000000),
            (b"\xff\xd8" + thumbnail + frame(7, 3) + scan, 21),
            (b"\xff\xd8" + frame(7, 3), 21),
            (b"\x89PNG\r\n\x1a\n" + header(1, 1) + header(60000, 50000) + b"\x00\x00\x00\x00IDAT", 3000000000),
            (b"\x89PNG\r\n\x1a\n" + header(7, 3) + b"\x00\x00\x00\x00IDAT" + header(60000, 50000), 21),
        ):
            self.assertEqual(inspect_image_dimensions(data).pixels, pixels)

    def test_scan_time_stays_near_linear(self):
        svg = b'<svg xmlns="http://www.w3.org/2000/svg">'
        for data in (
            b"%PDF-1.4\n" + b"1 %" * 60000, b"%PDF-1.4\n" + b"1\n%" * 60000,
            svg + b"url(" * 40000 + b"</svg>", svg + b"<a " + b"a" * 160000 + b"></svg>",
        ):
            started = time.monotonic()
            inspect_file_bytes(data)
            self.assertLess(time.monotonic() - started, 5.0, data[:60])

    def test_many_markers_and_long_quoted_fields_stay_bounded(self):
        for data in (b"GIF89a\x01\x00\x01\x00\x00\x00\x00" + b"<%\x00" * 1000000, (b'"' + b"x\n" * 32000 + b'",1\n') * 20):
            started = time.monotonic()
            inspect_file_bytes(data)
            self.assertLess(time.monotonic() - started, 5.0, data[:20])

    def test_commented_pdf_object_headers_are_still_read(self):
        import zlib
        body = zlib.compress(b"1 0 <</S /JavaScript /JS (x)>>")
        data = b"%PDF-1.5\n7 %a\n%b\r\n 0 %c\nobj<</Type/ObjStm/N 1/First 4/Filter/FlateDecode>>stream\n" + body + b"\nendstream endobj"
        self.assertIn("FILECAGE_PDF_ACTIVE_CONTENT", codes(inspect_file_bytes(data)))

    def test_binary_comment_after_a_short_marker_is_still_code(self):
        filler = b"\x80" * 70
        for payload in (b"<?=/*" + filler + b"*/`$_GET[0]`?>", b"<?=#" + filler + b"\n`$_GET[0]`?>", b"<?='" + filler + b"'.`$_GET[0]`?>",
                        b"<?=system(/*" + filler + b"*/$_GET[0])?>", b"<%/*" + filler + b"*/ out.print(1); %>", b"<%--" + filler + b"--%><%eval request(\"c\")%>"):
            with self.subTest(payload=payload[:12]):
                self.assertIn("FILECAGE_ACTIVE_CONTENT", codes(inspect_file_bytes(jpeg(b"") + payload + filler)))

    def test_binary_comment_after_a_short_pdf_name_is_still_a_key(self):
        noise = b"\x81\x92\xa3\xb4\xc5\xd6\xe7\xf8" * 3
        comment = b"%" + b"\xff" * 300 + b"\n"
        for name in (b"/AA" + comment + b"<<", b"/AA 4" + comment + b"0 R", b"/JS" + comment + b"(x)", b"/AA" + b"\x00" * 100 + b"<<"):
            with self.subTest(name=name[:8]):
                data = b"%PDF-1.7\n1 0 obj\n<</Length 40>>\nstream\n" + noise + name + noise + b"\nendstream\nendobj\n"
                self.assertIn("FILECAGE_PDF_ACTIVE_CONTENT", codes(inspect_file_bytes(data)))


if __name__ == "__main__":
    unittest.main()
