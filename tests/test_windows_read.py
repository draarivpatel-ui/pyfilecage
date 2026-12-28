import os
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from pyfilecage import validate_file_path


def _chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


PNG = (
    b"\x89PNG\r\n\x1a\n"
    + _chunk(b"IHDR", struct.pack(">II", 1, 1) + b"\x08\x02\x00\x00\x00")
    + _chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00"))
    + _chunk(b"IEND", b"")
)


class ReadAsBytesTests(unittest.TestCase):
    """A file opened as text on Windows loses its line ends and everything after the byte 0x1A."""

    def test_a_png_is_read_whole(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "picture.png"
            path.write_bytes(PNG)
            result = validate_file_path(path, "images-safe")
        self.assertTrue(result.allowed, [finding.code for finding in result.findings])

    def test_content_after_0x1a_is_checked(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "picture.png"
            path.write_bytes(PNG + b"<script>alert(1)</script>")
            result = validate_file_path(path, "images-safe")
        self.assertFalse(result.allowed)
        self.assertNotEqual(result.code, "FILECAGE_PATH_IO_ERROR")

    def test_a_path_that_names_a_folder_does_not_open_the_file_before_it(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "picture.png"
            path.write_bytes(PNG)
            for ending in ("/", "/.", os.sep, os.sep + "."):
                with self.subTest(ending=ending):
                    result = validate_file_path(str(path) + ending, {"filename_action": "sanitize", "require_extension": False})
                    self.assertFalse(result.allowed)
                    self.assertIsNone(result.sha256)


if __name__ == "__main__":
    unittest.main()
