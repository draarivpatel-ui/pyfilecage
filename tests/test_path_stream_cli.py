from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import ascii_bytes, bmp, case_methods, gif, has_finding, jpeg, png, validate, webp_vp8
from pyfilecage import FileCage, FileCageError, validate_file_obj, validate_file_path
import pyfilecage.validation as validation_module
from pyfilecage.cli import main, neutralize_terminal, parse_args


_REQUIRES_DIR_FD = unittest.skipUnless(
    validation_module._POSIX_NOFOLLOW_DIR_FD_OPEN,
    "descriptor-relative path opens unsupported",
)


class RecordingStream:
    def __init__(self, chunks, seekable=True):
        self.chunks = list(chunks)
        self.calls = []
        self._seekable = seekable

    def read(self, size=-1):
        self.calls.append(size)
        if size is None or size < 0:
            raise AssertionError("unbounded read requested")
        if not self.chunks:
            return b""
        return self.chunks.pop(0)

    def seekable(self):
        return self._seekable


class ShortChunkStream:
    """Deterministic raw-IO style adapter yielding short/odd chunks, empty reads, or faults."""

    def __init__(
        self,
        data=b"",
        chunk_sizes=(3, 5, 7),
        *,
        seekable=False,
        empty_reads_at=(),
        read_error=None,
        seekable_error=None,
    ):
        self._data = bytes(data)
        self._chunk_sizes = tuple(chunk_sizes) if chunk_sizes else (1,)
        self._offset = 0
        self._step = 0
        self._seekable = seekable
        self._empty_reads_at = set(empty_reads_at)
        self._read_error = read_error
        self._seekable_error = seekable_error
        self.calls = []
        self.bytes_returned = 0

    def read(self, size=-1):
        self.calls.append(size)
        if size is None or size < 0:
            raise AssertionError("unbounded read requested")
        if self._read_error is not None:
            raise self._read_error
        step = self._step
        self._step += 1
        if step in self._empty_reads_at:
            return b""
        if self._offset >= len(self._data):
            return b""
        planned = self._chunk_sizes[step % len(self._chunk_sizes)]
        take = min(size, planned, len(self._data) - self._offset)
        chunk = self._data[self._offset : self._offset + take]
        self._offset += len(chunk)
        self.bytes_returned += len(chunk)
        return chunk

    def seekable(self):
        if self._seekable_error is not None:
            raise self._seekable_error
        return self._seekable


class ValidateFileObjTest(unittest.TestCase):
    def test_bytesio_png_passes(self):
        result = validate_file_obj(io.BytesIO(png()), filename="image.png", content_type="image/png")
        self.assertTrue(result.allowed)
        self.assertEqual(result.detected_format, "png")

    def test_read_sizes_are_always_bounded(self):
        stream = RecordingStream([png()[:10], png()[10:], b""])
        validate_file_obj(stream, filename="image.png", content_type="image/png", policy={"max_bytes": 1000})
        self.assertTrue(stream.calls)
        self.assertTrue(all(size == 1001 or (isinstance(size, int) and 0 < size <= 1001) for size in stream.calls))

    def test_no_unbounded_read_is_requested(self):
        stream = RecordingStream([png(), b""])
        validate_file_obj(stream, filename="image.png", content_type="image/png")
        self.assertNotIn(-1, stream.calls)
        self.assertNotIn(None, stream.calls)

    def test_stream_larger_than_cap_is_rejected(self):
        data = png() + b"x" * 200
        result = validate_file_obj(io.BytesIO(data), filename="image.png", content_type="image/png", policy={"max_bytes": len(png())})
        self.assertTrue(has_finding(result, "FILECAGE_MAX_BYTES"))
        self.assertIsNone(result.sha256)

    def test_exact_cap_stream_passes_size_check(self):
        data = png()
        result = validate_file_obj(io.BytesIO(data), filename="image.png", content_type="image/png", policy={"max_bytes": len(data)})
        self.assertFalse(has_finding(result, "FILECAGE_MAX_BYTES"))

    def test_oversized_chunk_is_truncated_to_remaining_cap(self):
        data = png() + b"extra"
        stream = RecordingStream([data])
        result = validate_file_obj(stream, filename="image.png", content_type="image/png", policy={"max_bytes": len(png())})
        self.assertTrue(has_finding(result, "FILECAGE_MAX_BYTES"))

    def test_text_stream_fails_as_io_error(self):
        result = validate_file_obj(io.StringIO("hello"), filename="a.txt", content_type="text/plain")
        self.assertTrue(has_finding(result, "FILECAGE_IO_ERROR"))

    def test_nonbytes_chunk_fails_as_io_error(self):
        result = validate_file_obj(RecordingStream([object()]), filename="a.bin", content_type="application/octet-stream")
        self.assertTrue(has_finding(result, "FILECAGE_IO_ERROR"))

    def test_none_chunk_terminates_read_cleanly(self):
        result = validate_file_obj(RecordingStream([png(), None]), filename="image.png", content_type="image/png")
        self.assertTrue(result.allowed)

    def test_nonseekable_stream_is_supported(self):
        result = validate_file_obj(RecordingStream([png(), b""], seekable=False), filename="image.png", content_type="image/png")
        self.assertTrue(result.allowed)

    def test_stream_without_read_raises_invalid_input(self):
        with self.assertRaises(FileCageError) as caught:
            validate_file_obj(object(), filename="a.bin")
        self.assertEqual(caught.exception.code, "FILECAGE_INVALID_INPUT")

    def test_filecage_stream_method(self):
        cage = FileCage({"preset": "images-safe"})
        self.assertTrue(cage.validate_file_obj(io.BytesIO(png()), filename="a.png", content_type="image/png").allowed)


class ShortChunkStreamAdapterTest(unittest.TestCase):
    def test_short_and_odd_chunks_assemble_valid_png(self):
        payload = png()
        stream = ShortChunkStream(payload, chunk_sizes=(1, 3, 5, 7, 2), seekable=False)
        result = validate_file_obj(
            stream,
            filename="image.png",
            content_type="image/png",
            policy={"max_bytes": len(payload)},
        )
        self.assertTrue(result.allowed, [item.to_dict() for item in result.findings])
        self.assertEqual(result.detected_format, "png")
        self.assertEqual(stream.bytes_returned, len(payload))
        self.assertGreater(len(stream.calls), 3)

    def test_short_chunks_remain_bounded_at_max_bytes_plus_one(self):
        payload = png() + b"x" * 200
        limit = len(png())
        stream = ShortChunkStream(payload, chunk_sizes=(3, 5, 7, 11), seekable=False)
        result = validate_file_obj(
            stream,
            filename="image.png",
            content_type="image/png",
            policy={"max_bytes": limit},
        )
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_MAX_BYTES"))
        self.assertEqual(stream.bytes_returned, limit + 1)
        self.assertEqual(result.size_bytes, limit + 1)
        self.assertIsNone(result.sha256)
        self.assertTrue(all(0 < req <= limit + 1 for req in stream.calls))

    def test_repeated_empty_reads_cannot_hang_validation_loop(self):
        stream = ShortChunkStream(
            png(),
            chunk_sizes=(5,),
            seekable=False,
            empty_reads_at=(0, 1, 2, 3, 4),
        )
        result = validate_file_obj(stream, filename="empty.png", content_type="image/png")
        self.assertFalse(result.allowed)
        self.assertEqual(len(stream.calls), 1)

        mid_empty = ShortChunkStream(
            png(),
            chunk_sizes=(4,),
            seekable=False,
            empty_reads_at=(2, 3, 4),
        )
        mid_result = validate_file_obj(mid_empty, filename="partial.png", content_type="image/png")
        self.assertFalse(mid_result.allowed)
        self.assertEqual(len(mid_empty.calls), 3)

    def test_hostile_runtime_error_from_read_returns_io_error(self):
        stream = ShortChunkStream(png(), read_error=RuntimeError("boom on read"))
        result = validate_file_obj(stream, filename="image.png", content_type="image/png")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_IO_ERROR"))

    def test_hostile_runtime_error_from_seekable_returns_io_error(self):
        stream = ShortChunkStream(png(), chunk_sizes=(4,), seekable_error=RuntimeError("boom on seekable"))
        result = validate_file_obj(
            stream,
            filename="image.png",
            content_type="image/png",
            policy={"max_bytes": len(png()) + 64},
        )
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_IO_ERROR"))

    def test_keyboard_interrupt_and_system_exit_are_not_swallowed(self):
        for exc_type in (KeyboardInterrupt, SystemExit):
            read_stream = ShortChunkStream(png(), read_error=exc_type())
            with self.assertRaises(exc_type):
                validate_file_obj(read_stream, filename="image.png", content_type="image/png")

            seekable_stream = ShortChunkStream(png(), chunk_sizes=(4,), seekable_error=exc_type())
            with self.assertRaises(exc_type):
                validate_file_obj(
                    seekable_stream,
                    filename="image.png",
                    content_type="image/png",
                    policy={"max_bytes": len(png()) + 64},
                )


class PathValidationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, data, mode=None):
        path = self.root / name
        path.write_bytes(data)
        if mode is not None:
            path.chmod(mode)
        return path

    def test_regular_png_path_passes(self):
        result = validate_file_path(self.write("image.png", png()))
        self.assertTrue(result.allowed, [item.to_dict() for item in result.findings])
        self.assertEqual(result.detected_format, "png")

    def test_terminal_dot_does_not_open_preceding_regular_file(self):
        path = self.write("regular_file", png())
        result = validate_file_path(
            str(path) + "/.",
            {"filename_action": "sanitize", "require_extension": False},
        )
        self.assertFalse(result.allowed)
        self.assertIsNone(result.sha256)
        self.assertTrue(
            has_finding(result, "FILECAGE_PATH_IO_ERROR")
            or has_finding(result, "FILECAGE_PATH_NOT_REGULAR")
        )

    def test_pathlike_object_supported(self):
        result = validate_file_path(self.write("image.png", png()))
        self.assertTrue(result.allowed)

    def test_string_path_supported(self):
        result = validate_file_path(str(self.write("image.png", png())))
        self.assertTrue(result.allowed)

    def test_executable_mode_rejected(self):
        if os.name == "nt":
            self.skipTest("Windows has no executable permission bits, the package skips this check there by design")
        path = self.write("image.png", png(), 0o755)
        result = validate_file_path(path)
        self.assertTrue(has_finding(result, "FILECAGE_EXECUTABLE_TYPE"))
        self.assertFalse(result.allowed)

    def test_nonexecutable_mode_passes_mode_check(self):
        path = self.write("image.png", png(), 0o644)
        result = validate_file_path(path)
        self.assertFalse(any(getattr(item, "actual", None) == "executable-mode" for item in result.findings))

    def test_symlink_rejected(self):
        target = self.write("target.png", png())
        link = self.root / "link.png"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        result = validate_file_path(link)
        self.assertTrue(has_finding(result, "FILECAGE_PATH_SYMLINK"))
        self.assertFalse(result.allowed)

    def test_intermediate_symlink_rejected(self):
        real = self.root / "real"
        real.mkdir()
        target = real / "target.png"
        target.write_bytes(png())
        linkparent = self.root / "linkparent"
        try:
            linkparent.symlink_to(real, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        result = validate_file_path(linkparent / "target.png")
        self.assertTrue(has_finding(result, "FILECAGE_PATH_SYMLINK"))
        self.assertFalse(result.allowed)

    @_REQUIRES_DIR_FD
    def test_component_open_error_fails_closed(self):
        real = self.root / "real"
        real.mkdir()
        target = real / "target.png"
        target.write_bytes(png())
        original_open = os.open

        def open_wrapper(path, flags, *args, **kwargs):
            if kwargs.get("dir_fd") is not None and path == "real":
                raise PermissionError(13, "injected component inspection failure")
            return original_open(path, flags, *args, **kwargs)

        with mock.patch("pyfilecage.validation.os.open", side_effect=open_wrapper):
            result = validate_file_path(target)
        self.assertTrue(has_finding(result, "FILECAGE_PATH_IO_ERROR"))
        self.assertFalse(result.allowed)

    @_REQUIRES_DIR_FD
    def test_component_stat_error_fails_closed(self):
        real = self.root / "real"
        real.mkdir()
        target = real / "target.png"
        target.write_bytes(png())
        original_stat = os.stat

        def stat_wrapper(path, *args, **kwargs):
            if kwargs.get("dir_fd") is not None and path == "real":
                raise PermissionError(13, "injected component inspection failure")
            return original_stat(path, *args, **kwargs)

        with mock.patch("pyfilecage.validation.os.stat", side_effect=stat_wrapper):
            result = validate_file_path(target)
        self.assertTrue(has_finding(result, "FILECAGE_PATH_IO_ERROR"))
        self.assertFalse(result.allowed)

    @_REQUIRES_DIR_FD
    def test_unencodable_component_closes_owned_descriptors(self):
        real = self.root / "real"
        real.mkdir()
        target = real / "target.png"
        target.write_bytes(png())
        original_open = os.open
        original_close = os.close
        original_stat = os.stat
        live_fds = set()

        def open_wrapper(path, flags, *args, **kwargs):
            fd = original_open(path, flags, *args, **kwargs)
            live_fds.add(fd)
            return fd

        def close_wrapper(fd):
            original_close(fd)
            live_fds.discard(fd)

        def stat_wrapper(path, *args, **kwargs):
            if kwargs.get("dir_fd") is not None and path == "real":
                raise UnicodeEncodeError("utf-8", str(path), 0, 1, "injected unencodable component")
            return original_stat(path, *args, **kwargs)

        try:
            with mock.patch("pyfilecage.validation.os.close", side_effect=close_wrapper), \
                 mock.patch("pyfilecage.validation.os.open", side_effect=open_wrapper), \
                 mock.patch("pyfilecage.validation.os.stat", side_effect=stat_wrapper):
                result = validate_file_path(target)
        finally:
            leaked = sorted(live_fds)
            for fd in leaked:
                try:
                    original_close(fd)
                except OSError:
                    pass
                live_fds.discard(fd)

        self.assertTrue(has_finding(result, "FILECAGE_PATH_IO_ERROR"))
        self.assertFalse(result.allowed)
        self.assertEqual(leaked, [])

    @_REQUIRES_DIR_FD
    def test_close_error_does_not_retry_retired_parent_descriptor(self):
        real = self.root / "real"
        real.mkdir()
        target = real / "target.png"
        target.write_bytes(png())
        original_open = os.open
        original_close = os.close
        open_fds = []
        close_calls = []
        live_fds = set()
        retired_fd = None
        fd_following_retired = None

        def open_wrapper(path, flags, *args, **kwargs):
            fd = original_open(path, flags, *args, **kwargs)
            open_fds.append(fd)
            live_fds.add(fd)
            return fd

        def close_wrapper(fd):
            nonlocal retired_fd, fd_following_retired
            close_calls.append(fd)
            if retired_fd is None:
                retired_fd = fd
                fd_following_retired = open_fds[-1]
                original_close(fd)
                live_fds.discard(fd)
                raise OSError(4, "injected close error after releasing descriptor")
            original_close(fd)
            live_fds.discard(fd)

        try:
            with mock.patch("pyfilecage.validation.os.close", side_effect=close_wrapper), \
                 mock.patch("pyfilecage.validation.os.open", side_effect=open_wrapper):
                result = validate_file_path(target)
        finally:
            leaked = sorted(live_fds)
            for fd in leaked:
                try:
                    original_close(fd)
                except OSError:
                    pass
                live_fds.discard(fd)

        self.assertTrue(has_finding(result, "FILECAGE_PATH_IO_ERROR"))
        self.assertFalse(result.allowed)
        self.assertIsNotNone(retired_fd)
        self.assertIsNotNone(fd_following_retired)
        self.assertEqual(close_calls.count(retired_fd), 1)
        self.assertIn(fd_following_retired, close_calls)
        self.assertEqual(leaked, [])

    @_REQUIRES_DIR_FD
    def test_parent_swap_final_open_is_descriptor_relative(self):
        real = self.root / "real"
        real.mkdir()
        target = real / "target.png"
        target.write_bytes(png())
        outside = self.root / "outside"
        outside.mkdir()
        outside_target = outside / "target.png"
        try:
            os.link(str(target), str(outside_target))
        except (OSError, AttributeError):
            self.skipTest("hardlinks unavailable")
        original_open = os.open
        final_open_calls = []
        swapped = False

        def open_wrapper(path, flags, *args, **kwargs):
            nonlocal swapped
            is_final = path == "target.png" or path == str(target)
            if is_final and not swapped:
                swapped = True
                moved = self.root / "real-moved"
                os.rename(str(real), str(moved))
                try:
                    real.symlink_to(outside, target_is_directory=True)
                except (OSError, NotImplementedError):
                    os.rename(str(moved), str(real))
                    raise unittest.SkipTest("symlinks unavailable")
            fd = original_open(path, flags, *args, **kwargs)
            if is_final:
                final_open_calls.append((path, dict(kwargs)))
            return fd

        with mock.patch("pyfilecage.validation.os.open", side_effect=open_wrapper):
            result = validate_file_path(target)
        self.assertTrue(result.allowed, [item.to_dict() for item in result.findings])
        self.assertTrue(final_open_calls)
        self.assertTrue(any(
            path == "target.png" and kwargs.get("dir_fd") is not None
            for path, kwargs in final_open_calls
        ), final_open_calls)

    def test_fifo_rejected(self):
        fifo = self.root / "pipe.png"
        try:
            os.mkfifo(str(fifo))
        except (OSError, AttributeError):
            self.skipTest("FIFO unavailable")
        result = validate_file_path(fifo)
        self.assertTrue(has_finding(result, "FILECAGE_PATH_NOT_REGULAR"))

    @_REQUIRES_DIR_FD
    def test_special_file_rejected_before_final_open(self):
        fifo = self.root / "pipe.png"
        try:
            os.mkfifo(str(fifo))
        except (OSError, AttributeError):
            self.skipTest("FIFO unavailable")
        original_open = os.open
        final_open_attempts = []

        def open_wrapper(path, flags, *args, **kwargs):
            if path == "pipe.png" and kwargs.get("dir_fd") is not None:
                final_open_attempts.append((path, flags, dict(kwargs)))
            return original_open(path, flags, *args, **kwargs)

        with mock.patch("pyfilecage.validation.os.open", side_effect=open_wrapper):
            result = validate_file_path(fifo)
        self.assertTrue(has_finding(result, "FILECAGE_PATH_NOT_REGULAR"))
        self.assertEqual(final_open_attempts, [])

    def test_directory_rejected(self):
        result = validate_file_path(self.root)
        self.assertTrue(has_finding(result, "FILECAGE_PATH_NOT_REGULAR"))

    def test_nonexistent_path_is_io_failure(self):
        result = validate_file_path(self.root / "missing.png")
        self.assertTrue(has_finding(result, "FILECAGE_PATH_IO_ERROR"))

    def test_nul_path_is_unsafe_failure_not_crash(self):
        result = validate_file_path("bad\x00path.png")
        self.assertTrue(has_finding(result, "FILECAGE_PATH_UNSAFE"))

    def test_empty_path_raises_invalid_input(self):
        with self.assertRaises(FileCageError):
            validate_file_path("")

    def test_precheck_large_file_is_not_read_into_memory(self):
        path = self.write("large.bin", b"x" * 128)
        result = validate_file_path(path, {"max_bytes": 64})
        self.assertTrue(has_finding(result, "FILECAGE_PATH_TOO_LARGE"))
        self.assertTrue(has_finding(result, "FILECAGE_MAX_BYTES"))

    def test_path_basename_is_used_for_safe_filename(self):
        result = validate_file_path(self.write("photo.PNG", png()))
        self.assertEqual(result.safe_filename, "photo.png")

    def test_path_validation_can_use_preset(self):
        result = validate_file_path(self.write("image.png", png()), {"preset": "images-safe"})
        self.assertTrue(result.allowed)

    def test_filecage_path_method(self):
        cage = FileCage({"preset": "images-safe"})
        self.assertTrue(cage.validate_file_path(self.write("image.png", png())).allowed)


PATH_PASS_CASES = [
    ("PNG", "image.png", png()),
    ("JPEG", "photo.jpg", jpeg()),
    ("GIF", "image.gif", gif()),
    ("WebP", "image.webp", webp_vp8()),
    ("BMP", "image.bmp", bmp()),
    ("text", "notes.txt", ascii_bytes("hello\n")),
]


def _path_pass_body(self, label, name, data):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / name
        path.write_bytes(data)
        result = validate_file_path(path)
        self.assertTrue(result.allowed, label + ": " + repr([item.to_dict() for item in result.findings]))


@case_methods("path_pass", PATH_PASS_CASES, _path_pass_body)
class PathPassMatrixTest(unittest.TestCase):
    pass


class CliTest(unittest.TestCase):
    def run_cli(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def write_temp(self, name, data):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / name
        path.write_bytes(data)
        return path

    def test_help_exit_zero(self):
        code, out, err = self.run_cli(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("Usage:", out)
        self.assertEqual(err, "")

    def test_version_exit_zero(self):
        code, out, err = self.run_cli(["--version"])
        self.assertEqual((code, out.strip(), err), (0, "1.2.2", ""))

    def test_valid_png_exit_zero(self):
        path = self.write_temp("image.png", png())
        code, out, err = self.run_cli(["inspect", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("safe", out)
        self.assertIn("findings: none", out)

    def test_valid_png_json_exit_zero(self):
        path = self.write_temp("image.png", png())
        code, out, err = self.run_cli(["inspect", str(path), "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertTrue(parsed["allowed"])
        self.assertEqual(parsed["detected_format"], "png")

    def test_executable_file_exit_one(self):
        path = self.write_temp("program.exe", b"MZ\x90\x00")
        code, out, err = self.run_cli(["inspect", str(path)])
        self.assertEqual(code, 1)
        self.assertIn("FILECAGE_EXECUTABLE_TYPE", out)

    def test_nonexistent_file_exit_two(self):
        code, out, err = self.run_cli(["inspect", "/definitely/missing/file.png"])
        self.assertEqual(code, 2)
        self.assertIn("FILECAGE_PATH_IO_ERROR", out)

    def test_allow_option_can_permit_type(self):
        path = self.write_temp("image.png", png())
        code, out, err = self.run_cli(["inspect", str(path), "--allow", "image/png"])
        self.assertEqual(code, 0)

    def test_allow_option_can_deny_type(self):
        path = self.write_temp("image.png", png())
        code, out, err = self.run_cli(["inspect", str(path), "--allow", "image/jpeg"])
        self.assertEqual(code, 1)
        self.assertIn("FILECAGE_TYPE_NOT_ALLOWED", out)

    def test_preset_images_safe(self):
        path = self.write_temp("image.png", png())
        self.assertEqual(self.run_cli(["inspect", str(path), "--preset", "images-safe"])[0], 0)

    def test_max_bytes_rejection(self):
        path = self.write_temp("image.png", png())
        code, out, err = self.run_cli(["inspect", str(path), "--max-bytes", "5"])
        self.assertEqual(code, 1)
        self.assertIn("FILECAGE_MAX_BYTES", out)

    def test_max_pixels_rejection(self):
        path = self.write_temp("image.png", png(10, 10))
        code, out, err = self.run_cli(["inspect", str(path), "--max-pixels", "99"])
        self.assertEqual(code, 1)
        self.assertIn("FILECAGE_MAX_PIXELS", out)

    def test_rtlo_neutralized_in_text_output(self):
        path = self.write_temp("report\u202egnp.png", png())
        code, out, err = self.run_cli(["inspect", str(path)])
        self.assertNotIn("\u202e", out + err)

    def test_ansi_neutralized_in_text_output(self):
        if os.name == "nt":
            self.skipTest("Windows forbids the ESC byte in file names")
        path = self.write_temp("bad\x1b[31m.png", png())
        code, out, err = self.run_cli(["inspect", str(path)])
        self.assertNotIn("\x1b", out + err)

    def test_neutralize_terminal_removes_controls(self):
        source = "a\x00\x1b[31m\u202e\u061c b"
        cleaned = neutralize_terminal(source)
        for char in ("\x00", "\x1b", "\u202e", "\u061c"):
            self.assertNotIn(char, cleaned)
        self.assertIn("a", cleaned)
        self.assertIn("b", cleaned)


CLI_ERROR_CASES = [
    ("no arguments", []),
    ("unknown command", ["scan"]),
    ("inspect missing file", ["inspect"]),
    ("unknown option", ["inspect", "x", "--bogus"]),
    ("two files", ["inspect", "a", "b"]),
    ("allow missing value", ["inspect", "x", "--allow"]),
    ("preset missing value", ["inspect", "x", "--preset"]),
    ("max bytes missing value", ["inspect", "x", "--max-bytes"]),
    ("max pixels missing value", ["inspect", "x", "--max-pixels"]),
    ("zero max bytes", ["inspect", "x", "--max-bytes", "0"]),
    ("negative max bytes", ["inspect", "x", "--max-bytes", "-1"]),
    ("decimal max bytes", ["inspect", "x", "--max-bytes", "1.5"]),
    ("zero max pixels", ["inspect", "x", "--max-pixels", "0"]),
]


def _cli_error_body(self, label, argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    self.assertEqual(code, 2, label)
    self.assertIn("pyfilecage:", err.getvalue(), label)


@case_methods("cli_error", CLI_ERROR_CASES, _cli_error_body)
class CliErrorMatrixTest(unittest.TestCase):
    pass


PARSE_CASES = [
    ("file only", ["inspect", "x"], {"file": "x"}),
    ("json", ["inspect", "x", "--json"], {"json": True}),
    ("single allow", ["inspect", "x", "--allow", "image/png"], {"allow": ["image/png"]}),
    ("comma allow", ["inspect", "x", "--allow", "image/png,image/jpeg"], {"allow": ["image/png", "image/jpeg"]}),
    ("spaced comma allow", ["inspect", "x", "--allow", "image/png, image/jpeg"], {"allow": ["image/png", "image/jpeg"]}),
    ("preset", ["inspect", "x", "--preset", "images-safe"], {"preset": "images-safe"}),
    ("max bytes", ["inspect", "x", "--max-bytes", "12"], {"max_bytes": 12}),
    ("max pixels", ["inspect", "x", "--max-pixels", "12"], {"max_pixels": 12}),
]


def _parse_body(self, label, argv, expected):
    parsed = parse_args(argv)
    for key, value in expected.items():
        self.assertEqual(parsed[key], value, label)


@case_methods("parse_args", PARSE_CASES, _parse_body)
class ParseArgsMatrixTest(unittest.TestCase):
    pass



class HostileStreamFailureTest(unittest.TestCase):
    def test_runtime_error_from_stream_fails_closed_as_io_error(self):
        class EvilStream:
            def read(self, size):
                raise RuntimeError("hostile stream failure")
        result = validate_file_obj(EvilStream(), filename="image.png", content_type="image/png")
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_IO_ERROR"))


if __name__ == "__main__":
    unittest.main()


class FallbackPostReadRecheckTest(unittest.TestCase):
    """Without descriptor-relative opens a swapped parent must still fail closed."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_parent_swap_after_open_fails_closed(self):
        real = self.root / "real"
        real.mkdir()
        target = real / "target.png"
        target.write_bytes(png())
        outside = self.root / "outside"
        outside.mkdir()
        try:
            os.link(str(target), str(outside / "target.png"))
        except (OSError, AttributeError):
            self.skipTest("hardlinks unavailable")
        original_open = os.open
        swapped = False

        def open_wrapper(path, flags, *args, **kwargs):
            nonlocal swapped
            if not swapped and str(path).endswith("target.png") and kwargs.get("dir_fd") is None:
                swapped = True
                moved = self.root / "real-moved"
                os.rename(str(real), str(moved))
                try:
                    real.symlink_to(outside, target_is_directory=True)
                except (OSError, NotImplementedError):
                    os.rename(str(moved), str(real))
                    raise unittest.SkipTest("symlinks unavailable")
            return original_open(path, flags, *args, **kwargs)

        with mock.patch.object(validation_module, "_POSIX_NOFOLLOW_DIR_FD_OPEN", False), \
             mock.patch("pyfilecage.validation.os.open", side_effect=open_wrapper):
            result = validate_file_path(target)
        self.assertTrue(swapped)
        self.assertFalse(result.allowed)
        self.assertTrue(has_finding(result, "FILECAGE_PATH_IO_ERROR"))

    def test_unchanged_fallback_path_passes(self):
        target = self.root / "target.png"
        target.write_bytes(png())
        with mock.patch.object(validation_module, "_POSIX_NOFOLLOW_DIR_FD_OPEN", False):
            result = validate_file_path(target)
        self.assertTrue(result.allowed, [item.to_dict() for item in result.findings])
