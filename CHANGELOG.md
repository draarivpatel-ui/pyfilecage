# Changelog

## Unreleased

- Scanned image containers for embedded executable, archive, and document signatures: ELF, PE, Mach-O, Java class, WASM, zstd, OLE, and SQLite bytes inside PNG ancillary chunks, uncompressed or inflated PNG text, inflated PNG image data, and trailing regions of JPEG, WebP, BMP, and PNG files are now polyglot findings.
- Detected active HTML markup beyond script, frame, and object elements in binary containers: image, body, meta refresh, form, input, base, link, frame, applet, video, audio, marquee, details, and similar tags that execute script or navigate without a script element.
- Treated malformed PNG text chunk framing, trailing bytes after a compressed stream, and a missing IEND as an incomplete scan that fails closed instead of skipping the hidden bytes.
- Re-inspected path components after reading when descriptor-relative opens are unavailable, so a parent directory swapped for a symbolic link during validation fails closed.

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions and quick-start example for the published package.
- Pinned the publish workflow actions and hash-pinned its build tools.

## 1.1.0 - 2026-12-23

- Refused fewer ordinary text files while checking Office, SVG, PDF, and image files more completely.
- Tightened SVG scanning and corrected the README description of active-content detection.

## 1.0.0 - 2026-11-27

Initial release.

- CWE-434 upload validation with magic-byte verification, polyglot detection, active-content scanning, image dimension limits, path and stream validation, filename sanitization, a command line interface, and type information.
