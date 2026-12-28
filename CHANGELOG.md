# Changelog

## 1.2.2 - 2026-12-28

- On Windows, `validate_file_path` refuses a path to a file that ends with `/` or `/.`, such as `picture.png/.`, as it already does on Linux and macOS. Windows drops that ending and opened `picture.png`.

## 1.2.1 - 2026-12-28

- `validate_file_path` and `pyfilecage inspect` work on Windows. The file was opened as text there, which changes line ends and stops at the byte 0x1A. Every PNG has both in its first eight bytes, so every PNG, and any other file with one of the two, was refused with `FILECAGE_PATH_IO_ERROR`. No file was accepted that should have been refused, because a read that is shorter than the file never passes.

## 1.2.0 - 2026-12-26

- The size of classic TIFF pictures is read from their directories, in either byte order, with several pages and with tiles. The widest and the tallest page or tile count for `max_width`, `max_height` and `max_pixels`, even when they are on different pages. Before, every classic TIFF was refused with `FILECAGE_DIMENSIONS_UNREADABLE` unless `enforce_image_dimensions` was off.
- Files with more than 64 pages, broken or circular directories, or a depth other than 1 are still refused as unreadable. BigTIFF files are still refused with `FILECAGE_UNRECOGNIZED_TYPE`.
- TIFF pictures are searched for embedded programs, ZIP archives and web scripts.

## 1.1.2 - 2026-12-24

- Raster images are scanned over the whole file, with signatures that carry enough fixed bits that chance cannot produce them inside compressed picture data. What 1.1.1 refused for a real reason stays refused.
- Embedded ZIP archives are detected through a validated end of central directory record in the last 65,557 bytes of the file, the window ZIP readers search: disk numbers and entry counts agree, the comment length fits the remaining bytes or trailing bytes that zipfile, unzip and 7-Zip still accept, and the central directory with its `PK\x01\x02` records sits where the offset and size fields say, including archives with bytes in front and ZIP64 chains. A validated local file header counts anywhere in the file, with the method, timestamp, and size fields read at their correct offsets, since validation carries enough fixed bits that chance cannot produce one even in compressed data.
- ELF, PE, Mach-O, Java class, WASM, OLE compound document, and SQLite signatures are validated against header fields and scanned over the whole file, since validation makes a chance hit inside compressed data practically impossible. Scanning trailing data and metadata for executables is new in this release, so a photo with a real program embedded in it is now refused. zstd keeps its placement rule: the start of trailing data or a text payload, or anywhere when the image structure cannot be walked at all.
- `<script`, `<iframe`, `<object`, `<embed`, and `<!doctype html` with their tag context, `<?php` followed by white space, and `%PDF-` inside the first 1,024 bytes are scanned over the whole file, as in 1.1.1.
- `<svg`, `<?=`, and `<%` are scanned over the whole file with strengthened context checks: enough printable text or white space must follow, read the way the language reads code, with string literals and comments counted as neutral bytes so hiding binary bytes inside them cannot smuggle a payload past the scan. The closing tag must then appear at a code position, outside any string or comment, or the file must end, which PHP accepts instead. That last rule is what keeps chance under one in a million per 3 MB file per marker: in random compressed data a closing tag almost always lands inside what the scan reads as a literal, where it does not count. The shortest working attacks, `<?=` with a shell expression and `<svg/onload=`, are still caught, as are attacks padded with binary bytes inside comments.
- An XML declaration `<?xml` no longer counts anywhere inside a picture. FujiFilm cameras write an XML trailer after the image data.
- A file whose first bytes look like a picture but whose structure cannot be walked is judged like an unknown binary: the whole file is scanned, and a three byte `FF D8 FF` start no longer switches off any check.
- JPEG entropy data is walked once with `bytes.find` and the walk is shared by every scan, and the case folded copy of the file is made once. Validating a 24 MB noise JPEG is within twice the time 1.1.1 takes.
- Inflated PNG `zTXt` and compressed `iTXt` text is scanned in addition to the raw byte scan, with the same context checks as plain text chunks. Inflated PNG pixels are treated as picture data and are not searched.
- Malformed PNG text chunk framing, trailing bytes after a compressed stream, and a missing IEND are incomplete scans that fail closed.
- Active HTML tags that can execute script or navigate without a script element are refused when they appear before a late PDF or other late container signature. They are not refused merely because ordinary SVG, XML, HTML, text, or image metadata mentions them.
- Executable signatures are checked for enough valid header fields to distinguish them from chance bytes.
- Path components are re-inspected after reading when descriptor-relative opens are unavailable, so a parent directory swapped for a symbolic link during validation fails closed.

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions and quick-start example for the published package.
- Pinned the publish workflow actions and hash-pinned its build tools.

## 1.1.0 - 2026-12-23

- Refused fewer ordinary text files while checking Office, SVG, PDF, and image files more completely.
- Tightened SVG scanning and corrected the README description of active-content detection.

## 1.0.0 - 2026-11-27

Initial release.

- CWE-434 upload validation with magic-byte verification, polyglot detection, active-content scanning, image dimension limits, path and stream validation, filename sanitization, a command line interface, and type information.
