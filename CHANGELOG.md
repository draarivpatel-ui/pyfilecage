# Changelog

## 1.1.3 - 2026-12-24

- Raster images are scanned over the whole file again, with signatures that carry enough fixed bits that chance cannot produce them inside compressed picture data. What 1.1.1 refused for a real reason stays refused.
- Embedded ZIP archives are detected through a validated end of central directory record in the last 65,557 bytes of the file, the window ZIP readers search: disk numbers and entry counts agree, the comment length fits the remaining bytes or trailing bytes that zipfile, unzip and 7-Zip still accept, and the central directory with its `PK\x01\x02` records sits where the offset and size fields say, including archives with bytes in front and ZIP64 chains. In metadata and trailing regions a validated local file header counts as well, with the method, timestamp, and size fields read at their correct offsets.
- ELF, PE, Mach-O, Java class, WASM, OLE compound document, and SQLite signatures are validated header fields and scanned over the whole file, since validation makes a chance hit inside compressed data practically impossible. zstd keeps its placement rule: the start of trailing data or a text payload, or anywhere when the image structure cannot be walked at all.
- `<script`, `<iframe`, `<object`, `<embed`, `<!doctype html`, `<?php` followed by white space, and `%PDF-` inside the first 1,024 bytes are scanned over the whole file, as in 1.1.1.
- `<svg`, `<?=`, and `<%` are scanned over the whole file with strengthened context checks: enough printable text or white space must follow, and for the server side markers the scan reads code the way the language does, so bytes hidden inside string literals and comments count as neutral code bytes and cannot smuggle a payload past it. The required lengths are computed so the chance of a hit in a 3 MB file of random bytes stays under one in a million per marker, and measured well under that. The shortest working attacks, `<?=` with a shell expression and `<svg/onload=`, are still caught.
- An XML declaration `<?xml` no longer counts anywhere inside a picture. FujiFilm cameras write an XML trailer after the image data.
- A file whose first bytes look like a JPEG or other picture but whose structure cannot be walked is judged like an unknown binary: the whole file is scanned, and a three byte `FF D8 FF` start no longer switches off any check.
- Speed: JPEG entropy data is walked once with `bytes.find` and the walk is shared by every scan, and the case folded copy of the file is made once. Validating a 24 MB noise JPEG is within twice the time 1.1.1 takes.
- Inflated PNG `zTXt` and compressed `iTXt` text is scanned as text derived from the file, in addition to the raw byte scan.

## 1.1.2 - 2026-12-24


- Image metadata and trailing data are scanned for embedded ELF, PE, Mach-O, Java class, WASM, OLE, SQLite, ZIP, document, and server-side code signatures. Compressed picture data is not scanned.
- Executable signatures are checked for enough valid header fields to distinguish them from chance bytes. zstd is refused only at the start of trailing data or a text payload with a valid frame header.
- Active HTML tags that can execute script or navigate without a script element are refused when they appear before a late PDF or other late container signature. They are not refused merely because ordinary SVG, XML, HTML, text, or image metadata mentions them.
- XML declarations in image metadata are accepted as metadata. HTML root and doctype signatures in image metadata or trailing data remain polyglot findings when they form markup.
- Inflated PNG pixels are treated as picture data and are not searched for signatures or markup.
- Malformed PNG text chunk framing, trailing bytes after a compressed stream, and a missing IEND are incomplete scans that fail closed.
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
