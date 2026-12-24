# Changelog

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
