"""Active-content, polyglot, PDF, SVG, and compressed-metadata scanners."""
from __future__ import annotations

import re
import zlib
from typing import List, Optional, Sequence, Tuple

from ._util import (
    ascii_at,
    bytes_equal_at,
    define_pattern,
    index_of_ascii_fold,
    index_of_bytes,
    scan_ascii_patterns,
    u32be,
    u32le,
)
from .errors import ERROR
from .models import Finding, make_finding
from .sniff import pdf_header_offset

GENERIC_ACTIVE_PATTERNS = (
    define_pattern("script-tag", "<script"),
    define_pattern("html-doctype", "<!doctype html"),
    define_pattern("iframe", "<iframe"),
    define_pattern("object", "<object"),
    define_pattern("embed", "<embed"),
    define_pattern("svg", "<svg"),
    define_pattern("php-tag", "<?php"),
    define_pattern("php-short-echo", "<?="),
    define_pattern("asp-tag", "<%"),
    define_pattern("html-img-tag", "<img"),
    define_pattern("html-image-tag", "<image"),
    define_pattern("html-body-tag", "<body"),
    define_pattern("html-meta-tag", "<meta"),
    define_pattern("html-form-tag", "<form"),
    define_pattern("html-input-tag", "<input"),
    define_pattern("html-base-tag", "<base"),
    define_pattern("html-link-tag", "<link"),
    define_pattern("html-frame-tag", "<frame"),
    define_pattern("html-frameset-tag", "<frameset"),
    define_pattern("html-applet-tag", "<applet"),
    define_pattern("html-video-tag", "<video"),
    define_pattern("html-audio-tag", "<audio"),
    define_pattern("html-source-tag", "<source"),
    define_pattern("html-marquee-tag", "<marquee"),
    define_pattern("html-details-tag", "<details"),
    define_pattern("html-select-tag", "<select"),
    define_pattern("html-textarea-tag", "<textarea"),
    define_pattern("html-button-tag", "<button"),
    define_pattern("html-keygen-tag", "<keygen"),
)

# Tag names whose elements can execute script, navigate, or load remote content
# without a script element. They need a tag delimiter after the name so that the
# plain word inside binary data or prose is not mistaken for markup.
HTML_ACTIVE_TAG_IDS = frozenset((
    "html-img-tag", "html-image-tag", "html-body-tag", "html-meta-tag", "html-form-tag",
    "html-input-tag", "html-base-tag", "html-link-tag", "html-frame-tag", "html-frameset-tag",
    "html-applet-tag", "html-video-tag", "html-audio-tag", "html-source-tag", "html-marquee-tag",
    "html-details-tag", "html-select-tag", "html-textarea-tag", "html-button-tag", "html-keygen-tag",
))

IMAGE_DOCUMENT_POLYGLOT_PATTERNS = (
    define_pattern("pdf-signature", "%PDF-"),
    define_pattern("html-doctype", "<!doctype html"),
    define_pattern("html-root", "<html"),
    define_pattern("xml-declaration", "<?xml"),
    define_pattern("svg-root", "<svg"),
)

EMBEDDED_BINARY_SIGNATURES = (
    ("elf-executable", b"\x7fELF"),
    ("wasm-executable", b"\x00asm\x01\x00\x00\x00"),
    ("macho-executable", b"\xfe\xed\xfa\xce"),
    ("macho-executable", b"\xce\xfa\xed\xfe"),
    ("macho-executable", b"\xfe\xed\xfa\xcf"),
    ("macho-executable", b"\xcf\xfa\xed\xfe"),
    ("macho-executable", b"\xca\xfe\xba\xbf"),
    ("macho-executable", b"\xbf\xba\xfe\xca"),
    ("java-class-executable", b"\xca\xfe\xba\xbe"),
    ("zstd-archive", b"\x28\xb5\x2f\xfd"),
    ("ole-container", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
    ("sqlite-container", b"SQLite format 3\x00"),
)


_TEXT_BYTES = frozenset((9, 10, 13)) | frozenset(range(32, 127))


def _is_hex_digit(value: int) -> bool:
    return (48 <= value <= 57) or (65 <= value <= 70) or (97 <= value <= 102)


def collect_pdf_name_positions(data: bytes) -> List[Tuple[int, str]]:
    """Collect PDF names and positions after decoding PDF ``#XX`` hex escapes."""
    found = []
    for index, value in enumerate(data):
        if value != 0x2F:
            continue
        chars = []
        cursor = index + 1
        while cursor < len(data) and len(chars) < 80:
            byte = data[cursor]
            delimiter = byte <= 32 or byte in (0x25, 0x28, 0x29, 0x3C, 0x3E, 0x5B, 0x5D, 0x7B, 0x7D, 0x2F)
            if delimiter:
                break
            if byte == 0x23 and cursor + 2 < len(data) and _is_hex_digit(data[cursor + 1]) and _is_hex_digit(data[cursor + 2]):
                chars.append(chr(int(chr(data[cursor + 1]) + chr(data[cursor + 2]), 16)))
                cursor += 3
            else:
                chars.append(chr(byte))
                cursor += 1
        if chars:
            found.append((index, "".join(chars).upper()))
    return found


def collect_pdf_names(data: bytes, names: set) -> None:
    """Collect PDF names after decoding PDF ``#XX`` hex escapes."""
    for _position, name in collect_pdf_name_positions(data):
        names.add(name)


def _inflate_capped(data: bytes, cap: int) -> Tuple[bytes, bool]:
    decompressor = zlib.decompressobj()
    output = decompressor.decompress(data, cap)
    limited = bool(decompressor.unconsumed_tail) or bool(decompressor.unused_data) or not decompressor.eof
    return output, limited


def mask_pdf_object_prefix(data: bytes) -> Tuple[bytes, Optional[str], int]:
    """Mask a stream-object prefix, stopping before a lexical stream/endobj token."""
    masked = bytearray()
    index = 0
    length = len(data)

    def keyword_at(keyword: bytes) -> bool:
        if not data[index:index + len(keyword)].lower() == keyword:
            return False
        previous = data[index - 1] if index > 0 else 32
        if (65 <= previous <= 90) or (97 <= previous <= 122) or (48 <= previous <= 57) or previous == 95:
            return False
        after = index + len(keyword)
        if after >= len(data):
            return True
        value_after = data[after]
        return value_after <= 32 or value_after in (0x25, 0x28, 0x29, 0x3C, 0x3E, 0x5B, 0x5D, 0x7B, 0x7D, 0x2F)

    while index < length:
        value = data[index]
        if value == 0x2F:
            masked.append(value)
            index += 1
            while index < length:
                current = data[index]
                delimiter = current <= 32 or current in (0x25, 0x28, 0x29, 0x3C, 0x3E, 0x5B, 0x5D, 0x7B, 0x7D, 0x2F)
                if delimiter:
                    break
                masked.append(current)
                index += 1
            continue
        if keyword_at(b"stream"):
            return bytes(masked), "stream", index
        if keyword_at(b"endobj"):
            return bytes(masked), "endobj", index
        if value == 0x25:
            masked.append(32)
            index += 1
            while index < length and data[index] not in (10, 13):
                masked.append(32)
                index += 1
            continue
        if value == 0x28:
            depth = 1
            escaped = False
            masked.append(32)
            index += 1
            while index < length and depth:
                current = data[index]
                masked.append(32)
                if escaped:
                    escaped = False
                elif current == 0x5C:
                    escaped = True
                elif current == 0x28:
                    depth += 1
                elif current == 0x29:
                    depth -= 1
                index += 1
            continue
        if value == 0x3C and index + 1 < length and data[index + 1] == 0x3C:
            masked.extend((value, data[index + 1]))
            index += 2
            continue
        if value == 0x3E and index + 1 < length and data[index + 1] == 0x3E:
            masked.extend((value, data[index + 1]))
            index += 2
            continue
        if value == 0x3C:
            masked.append(32)
            index += 1
            while index < length:
                current = data[index]
                masked.append(32)
                index += 1
                if current == 0x3E:
                    break
            continue
        masked.append(value)
        index += 1
    return bytes(masked), None, length


def has_interesting_pdf_stream_type(positions: List[Tuple[int, str]]) -> bool:
    if any(name == "FIRST" for _position, name in positions):
        return True
    for index in range(len(positions) - 1):
        if positions[index][1] == "TYPE" and positions[index + 1][1] in ("OBJSTM", "METADATA"):
            return True
    return False


_PDF_WS = rb"[\x00\t\n\x0c\r ]"
_PDF_PLAIN_HEADER_RE = re.compile(rb"(?<![0-9])\d+" + _PDF_WS + rb"+\d+" + _PDF_WS + rb"+obj(?![A-Za-z0-9_])")
_PDF_COMMENTED_HEADER_RE = re.compile(rb"(?<![0-9])\d+(?=(?:" + _PDF_WS + rb"+\d+)?" + _PDF_WS + rb"*%)")
_PDF_WS_RUN_RE = re.compile(_PDF_WS + rb"*")
_PDF_COMMENT_RE = re.compile(rb"%[^\r\n]*(?:\r\n|\r|\n)")
_PDF_DIGITS_RE = re.compile(rb"\d+")
_PDF_OBJ_RE = re.compile(rb"obj(?![A-Za-z0-9_])")


def find_pdf_object_headers(data: bytes) -> Tuple[List[Tuple[int, int]], bool]:
    """Find ``N G obj`` headers, also when comments separate the three tokens.

    A single regular expression that allows comments is quadratic on input such
    as ``1 %1 %1 %``. Headers with comments are therefore walked by hand with a
    byte budget. Running out of budget is reported so the caller fails closed.
    """
    headers = {match.start(): match.end() for match in _PDF_PLAIN_HEADER_RE.finditer(data)}
    budget = 4 * len(data) + 65536

    def skip_separator(position: int) -> int:
        nonlocal budget
        start = position
        while True:
            position = _PDF_WS_RUN_RE.match(data, position).end()
            comment = _PDF_COMMENT_RE.match(data, position) if data[position:position + 1] == b"%" else None
            if comment is None:
                if data[position:position + 1] == b"%":
                    budget -= len(data) - start
                    return -1
                budget -= position - start
                return position if position > start else -1
            position = comment.end()
            if position - start > budget:
                budget = -1
                return -1

    for match in _PDF_COMMENTED_HEADER_RE.finditer(data):
        if budget < 0:
            return sorted(headers.items()), True
        position = skip_separator(_PDF_DIGITS_RE.match(data, match.start()).end())
        generation = _PDF_DIGITS_RE.match(data, position) if position != -1 else None
        if generation is None:
            continue
        position = skip_separator(generation.end())
        keyword = _PDF_OBJ_RE.match(data, position) if position != -1 else None
        if keyword is not None:
            headers[match.start()] = keyword.end()
    return sorted(headers.items()), budget < 0


def _stream_data_start(data: bytes, stream_at: int) -> Tuple[int, bool]:
    cursor = stream_at + 6
    while cursor < len(data) and data[cursor] in (9, 32):
        cursor += 1
    if cursor + 1 < len(data) and data[cursor] == 13 and data[cursor + 1] == 10:
        return cursor + 2, True
    if cursor < len(data) and data[cursor] in (10, 13):
        return cursor + 1, True
    return cursor, False


def collect_compressed_pdf_names(data: bytes, names: set) -> bool:
    object_matches, scan_limited = find_pdf_object_headers(data)
    if not object_matches:
        return scan_limited or index_of_ascii_fold(data, "stream", 0) != -1

    interesting_streams = 0
    output_bytes = 0
    skip_before = 0
    for object_index, (header_start, body_start) in enumerate(object_matches):
        if header_start < skip_before or interesting_streams >= 64 or output_bytes >= 4194304:
            continue
        object_end = object_matches[object_index + 1][0] if object_index + 1 < len(object_matches) else len(data)
        object_probe, terminator, terminator_relative = mask_pdf_object_prefix(data[body_start:object_end])
        endobj_relative = terminator_relative if terminator == "endobj" else -1
        stream_relative = terminator_relative if terminator == "stream" else -1

        if stream_relative == -1:
            if endobj_relative == -1 and object_index + 1 < len(object_matches):
                scan_limited = True
            elif has_interesting_pdf_stream_type(collect_pdf_name_positions(object_probe)):
                scan_limited = True
            continue

        stream_at = body_start + stream_relative
        prefix_names = collect_pdf_name_positions(object_probe[:stream_relative])
        interesting = has_interesting_pdf_stream_type(prefix_names)
        if not interesting:
            continue
        if not any(name == "FILTER" for _pos, name in prefix_names):
            continue
        if any(name in ("DECODEPARMS", "DP") for _pos, name in prefix_names):
            scan_limited = True

        data_start, valid_eol = _stream_data_start(data, stream_at)
        if not valid_eol:
            scan_limited = True
            continue
        end_at = index_of_ascii_fold(data, "endstream", data_start)
        if end_at == -1:
            scan_limited = True
            continue
        if data_start >= end_at:
            scan_limited = True
            skip_before = end_at + 9
            continue

        compressed_segment = data[data_start:end_at]
        try:
            decompressor = zlib.decompressobj()
            inflated = decompressor.decompress(compressed_segment, 1048576)
        except (zlib.error, ValueError):
            scan_limited = True
            skip_before = end_at + 9
            continue
        capped_or_incomplete = bool(decompressor.unconsumed_tail) or not decompressor.eof
        consumed = len(compressed_segment) - len(decompressor.unconsumed_tail) - len(decompressor.unused_data)
        trailing = compressed_segment[consumed:]
        interesting_streams += 1
        output_bytes += len(inflated)
        collect_pdf_names(inflated, names)
        if capped_or_incomplete or trailing.strip(b"\x00\x09\x0a\x0c\x0d\x20"):
            scan_limited = True
        skip_before = end_at + 9

    if interesting_streams >= 64 or output_bytes >= 4194304:
        scan_limited = True
    return scan_limited


PDF_ACTIVE_NAMES = frozenset(("JAVASCRIPT", "JS", "LAUNCH", "OPENACTION", "AA", "EMBEDDEDFILE", "EMBEDDEDFILES", "URI"))


# Two-letter names turn up by chance in compressed image and font streams, so in
# raw bytes they count only next to other text or before the value their key needs.
# A comment may hold any bytes, so its start is enough.
_PDF_SHORT_NAME = rb"/[^\x00-\x20%()<>\[\]{}/]{2,6}" + _PDF_WS + rb"*"
_PDF_VALUE_START = rb"%|\d+(?:" + _PDF_WS + rb"+\d|" + _PDF_WS + rb"*%)"
_PDF_SHORT_NAME_VALUE_RES = {
    "JS": re.compile(_PDF_SHORT_NAME + rb"(?:[(<]|" + _PDF_VALUE_START + rb")"),
    "AA": re.compile(_PDF_SHORT_NAME + rb"(?:<<|" + _PDF_VALUE_START + rb")"),
}


def _is_text_around(data: bytes, position: int) -> bool:
    window = data[max(0, position - 12):position + 16]
    return sum(1 for value in window if value in _TEXT_BYTES) >= len(window) - 2


def scan_pdf_active_content(data: bytes, policy) -> List[Finding]:
    findings = []
    names = set()
    positions = collect_pdf_name_positions(data)
    for position, name in positions:
        value_re = _PDF_SHORT_NAME_VALUE_RES.get(name)
        if value_re is None or name in names or _is_text_around(data, position) or value_re.match(data, position):
            names.add(name)
    scan_limited = collect_compressed_pdf_names(data, names)
    for name in sorted(names):
        if name not in PDF_ACTIVE_NAMES:
            continue
        if name == "URI" and policy.allow_pdf_uri:
            continue
        findings.append(make_finding(ERROR["PDF_ACTIVE_CONTENT"], "PDF contains an active content action", {"token": "/" + name}))
    if scan_limited:
        findings.append(make_finding(ERROR["PDF_SCAN_LIMIT"], "PDF compressed object scan reached a safety limit or malformed stream"))
    return findings


_XML_ENTITY_RE = re.compile(r"&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);", re.IGNORECASE)


def decode_xml_entities(text: str) -> str:
    def replace(match) -> str:
        entity = match.group(1)
        lower = entity.lower()
        if lower == "amp":
            return "&"
        if lower == "lt":
            return "<"
        if lower == "gt":
            return ">"
        if lower == "quot":
            return '"'
        if lower == "apos":
            return "'"
        try:
            code_point = int(lower[2:], 16) if lower.startswith("#x") else int(lower[1:], 10)
            if code_point < 0 or code_point > 0x10FFFF:
                return match.group(0)
            return chr(code_point)
        except (ValueError, OverflowError):
            return match.group(0)
    return _XML_ENTITY_RE.sub(replace, text)


def compact_scheme_value(value: str) -> str:
    return re.sub(r"[\x00-\x20\x7f-\x9f]+", "", value).lower()


def local_xml_name(name: str) -> str:
    lower = name.lower()
    colon = lower.rfind(":")
    return lower if colon == -1 else lower[colon + 1:]


def _xml_name_char(char: str) -> bool:
    # Names may be non-ASCII, for example a prefix in <\u00e9:script>.
    return not char.isspace() and char not in "<>/=?\"'"


class XmlTag:
    __slots__ = ("raw", "name", "closing", "processing")

    def __init__(self, raw: str, name: str, closing: bool, processing: bool):
        self.raw = raw
        self.name = name
        self.closing = closing
        self.processing = processing


def scan_xml_tags(text: str) -> List[XmlTag]:
    """Scan XML-like tags while respecting quoted ``>`` and skipping text nodes."""
    tags = []
    position = 0
    while position < len(text):
        start = text.find("<", position)
        if start == -1:
            break
        if text.startswith("<!--", start):
            end_comment = text.find("-->", start + 4)
            position = len(text) if end_comment == -1 else end_comment + 3
            continue
        if text.startswith("<![CDATA[", start):
            end_cdata = text.find("]]>", start + 9)
            position = len(text) if end_cdata == -1 else end_cdata + 3
            continue
        quote = ""
        end = -1
        if text.startswith("<?", start):
            # Quotes have no meaning in a processing instruction: only ?> ends it.
            end_instruction = text.find("?>", start + 2)
            if end_instruction == -1:
                break
            end = end_instruction + 1
        for index in range(start + 1, len(text) if end == -1 else 0):
            char = text[index]
            if quote:
                if char == quote:
                    quote = ""
                continue
            if char in ('"', "'"):
                quote = char
                continue
            if char == ">":
                end = index
                break
        if end == -1:
            break
        raw = text[start:end + 1]
        position = end + 1
        cursor = 1
        processing = False
        closing = False
        if cursor < len(raw) and raw[cursor] == "?":
            processing = True
            cursor += 1
        elif cursor < len(raw) and raw[cursor] == "/":
            closing = True
            cursor += 1
        elif cursor < len(raw) and raw[cursor] == "!":
            continue
        while cursor < len(raw) and raw[cursor].isspace():
            cursor += 1
        name_start = cursor
        while cursor < len(raw) and _xml_name_char(raw[cursor]):
            cursor += 1
        name = raw[name_start:cursor]
        if name:
            tags.append(XmlTag(raw, name, closing, processing))
    return tags


_XML_ATTRIBUTE_RE = re.compile(r"(?<![^\s\"'<>/=])([^\s\"'<>/=]+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'=<>`]+))")


def parse_xml_attributes(raw_tag: str) -> List[dict]:
    attributes = []
    for match in _XML_ATTRIBUTE_RE.finditer(raw_tag):
        raw_value = match.group(2) if match.group(2) is not None else (match.group(3) if match.group(3) is not None else (match.group(4) or ""))
        attributes.append({
            "name": match.group(1).lower(),
            "localName": local_xml_name(match.group(1)),
            "value": decode_xml_entities(raw_value),
        })
    return attributes


_CSS_ESCAPE_RE = re.compile(r"\\([0-9a-fA-F]{1,6}\s?|.)", re.DOTALL)


def decode_css_escapes(text: str) -> str:
    def replace(match) -> str:
        escaped = match.group(1)
        if re.match(r"^[0-9a-fA-F]", escaped):
            try:
                code_point = int(escaped.rstrip(), 16)
                if 0 < code_point <= 0x10FFFF:
                    return chr(code_point)
            except (ValueError, OverflowError):
                pass
            return match.group(0)
        return escaped
    return _CSS_ESCAPE_RE.sub(replace, text)


# Only the start of the URL matters. The closing quote and parenthesis are not
# required because CSS closes both at the end of the stylesheet.
_CSS_URL_RE = re.compile(r"url\(\s*[\"']?([^()\"']*)", re.IGNORECASE)
_CSS_IMAGE_SET_RE = re.compile(r"image-set\((?:[^()\"']|\"[^\"]*\"|'[^']*'|\([^()]*\))*\)?", re.IGNORECASE)
_CSS_STRING_RE = re.compile(r"\"([^\"]*)\"|'([^']*)'")
_REMOTE_URL_PREFIXES = ("http:", "https:", "//")
_CSS_ACTIVE_URL_PREFIXES = _REMOTE_URL_PREFIXES + ("javascript:", "data:")


def _starts_with_url_prefix(value: str, prefixes: Tuple[str, ...] = _REMOTE_URL_PREFIXES) -> bool:
    # Browsers read a backslash as a slash in http URLs, so \\\\host is //host.
    return compact_scheme_value(value).replace("\\", "/").startswith(prefixes)


def scan_svg_css(text: str, add_once) -> None:
    decoded = decode_css_escapes(decode_xml_entities(text))
    if re.search(r"@import\b", decoded, re.IGNORECASE):
        add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG CSS imports an external stylesheet", {"pattern": "css-import"})
    for match in _CSS_URL_RE.finditer(decoded):
        if _starts_with_url_prefix(match.group(1), _CSS_ACTIVE_URL_PREFIXES):
            add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG CSS references a remote or active resource", {"pattern": "css-external-url"})
    # image-set() also loads plain quoted strings as image URLs.
    for match in _CSS_IMAGE_SET_RE.finditer(decoded):
        for string in _CSS_STRING_RE.finditer(match.group(0)):
            if _starts_with_url_prefix(string.group(1) if string.group(1) is not None else string.group(2), _CSS_ACTIVE_URL_PREFIXES):
                add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG CSS references a remote or active resource", {"pattern": "css-external-url"})


def scan_svg_active_content(data: bytes) -> List[Finding]:
    findings: List[Finding] = []
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        findings.append(make_finding(ERROR["INVALID_UTF8"], "SVG is not valid UTF-8"))
        return findings

    def add_once(code: str, message: str, details: Optional[dict] = None) -> None:
        key = None
        if details:
            key = details.get("pattern") or details.get("token")
        key = key or message
        for item in findings:
            item_key = getattr(item, "pattern", None) or getattr(item, "token", None) or item.message
            if item.code == code and item_key == key:
                return
        findings.append(make_finding(code, message, details))

    if re.search(r"<!doctype\b", text, re.IGNORECASE):
        add_once(ERROR["SVG_XXE"], "SVG contains a DOCTYPE declaration", {"pattern": "doctype"})
    if re.search(r"<!entity\b", text, re.IGNORECASE):
        add_once(ERROR["SVG_XXE"], "SVG contains an entity declaration", {"pattern": "entity"})

    remote_reference_elements = {"use", "image", "feimage", "link", "base"}
    remote_reference_attributes = {"src", "srcset", "data", "poster"}
    animation_elements = {"set", "animate", "animatetransform", "animatemotion"}
    for tag in scan_xml_tags(text):
        element_name = local_xml_name(tag.name)
        if tag.processing and element_name == "xml-stylesheet":
            add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG contains an XML stylesheet processing instruction", {"pattern": "xml-stylesheet"})
        if not tag.processing and not tag.closing:
            if element_name == "script":
                add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG contains a script element", {"pattern": "script-element"})
            if element_name == "foreignobject":
                add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG contains foreignObject HTML embedding", {"pattern": "foreignObject"})
            if element_name in ("iframe", "embed", "object"):
                add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG contains an embedded HTML frame or object", {"pattern": "html-embed"})

        attributes = parse_xml_attributes(tag.raw)
        for attribute in attributes:
            if not tag.processing and re.match(r"^on[a-z0-9_.:-]*$", attribute["name"], re.IGNORECASE):
                add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG contains an event handler attribute", {"pattern": "event-handler"})
            if attribute["localName"] == "href":
                value = compact_scheme_value(attribute["value"])
                if value.startswith(("javascript:", "data:")):
                    add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG contains an active href scheme", {"pattern": value.split(":", 1)[0] + "-href"})
                if not tag.processing and element_name in remote_reference_elements and _starts_with_url_prefix(value):
                    add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG element references a remote resource", {"pattern": "remote-" + element_name})
            if not tag.processing and attribute["localName"] in remote_reference_attributes:
                # XHTML elements can appear directly inside SVG; srcset holds a list of URLs.
                values = attribute["value"].split(",") if attribute["localName"] == "srcset" else [attribute["value"]]
                if any(_starts_with_url_prefix(value) for value in values):
                    add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG element references a remote resource", {"pattern": "remote-" + attribute["localName"]})

        if not tag.processing and element_name in animation_elements:
            attribute_name = next((attribute for attribute in attributes if attribute["name"] == "attributename"), None)
            if attribute_name and local_xml_name(attribute_name["value"].strip()) == "href":
                for attribute in attributes:
                    if attribute["name"] not in ("to", "values", "from", "by"):
                        continue
                    value = compact_scheme_value(attribute["value"])
                    if "javascript:" in value or "data:" in value:
                        add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG animation assigns an active href scheme", {"pattern": "animated-active-href"})
                    if any(_starts_with_url_prefix(part) for part in attribute["value"].split(";")):
                        add_once(ERROR["SVG_ACTIVE_CONTENT"], "SVG animation assigns a remote href", {"pattern": "animated-remote-href"})

    scan_svg_css(text, add_once)
    return findings


def png_logical_end(data: bytes) -> int:
    if not bytes_equal_at(data, 0, b"\x89PNG\r\n\x1a\n"):
        return -1
    position = 8
    while True:
        if position + 12 > len(data):
            return -1
        length = u32be(data, position)
        chunk_type = ascii_at(data, position + 4, 4)
        if length < 0 or length > 0x7FFFFFFF:
            return -1
        end = position + 12 + length
        if end > len(data):
            return -1
        if chunk_type == "IEND":
            return end
        position = end


def zero_byte_index(data: bytes, start: int, end: int) -> int:
    for index in range(start, end):
        if data[index] == 0:
            return index
    return -1


PNG_COMPRESSED_TEXT_STREAM_CAP = 1048576
PNG_COMPRESSED_TEXT_TOTAL_CAP = 4194304
PNG_CHUNK_CAP = 1024


def inspect_png_metadata(data: bytes) -> dict:
    """Walk PNG chunks and collect text chunks and binary regions to scan.

    Compressed text is only trusted when the zlib stream is consumed exactly;
    malformed or incomplete framing marks the scan as limited so the caller
    fails closed instead of skipping the hidden bytes.
    """
    metadata = {"text_chunks": [], "binary_slices": [], "limited": False}
    if not bytes_equal_at(data, 0, b"\x89PNG\r\n\x1a\n"):
        return metadata
    position = 8
    output_bytes = 0
    saw_iend = False
    while True:
        if position + 12 > len(data):
            break
        length = u32be(data, position)
        chunk_type = ascii_at(data, position + 4, 4)
        if length < 0 or length > 0x7FFFFFFF:
            break
        data_start = position + 8
        data_end = data_start + length
        end = position + 12 + length
        if end > len(data):
            break
        if chunk_type in ("zTXt", "iTXt"):
            keyword_end = zero_byte_index(data, data_start, min(data_end, data_start + 80))
            compressed_start = -1
            uncompressed_text_start = -1
            malformed_text_chunk = False
            if keyword_end > data_start:
                if chunk_type == "zTXt":
                    if keyword_end + 1 < data_end and data[keyword_end + 1] == 0:
                        compressed_start = keyword_end + 2
                    else:
                        malformed_text_chunk = True
                elif keyword_end + 2 < data_end:
                    compression_flag = data[keyword_end + 1]
                    compression_method = data[keyword_end + 2]
                    language_end = zero_byte_index(data, keyword_end + 3, data_end)
                    translated_end = -1 if language_end == -1 else zero_byte_index(data, language_end + 1, data_end)
                    text_start = data_end if translated_end == -1 else translated_end + 1
                    if compression_flag == 1 and compression_method == 0 and translated_end != -1:
                        compressed_start = text_start
                    elif compression_flag == 0 and compression_method == 0 and translated_end != -1:
                        uncompressed_text_start = text_start
                    else:
                        malformed_text_chunk = True
                else:
                    malformed_text_chunk = True
            else:
                malformed_text_chunk = True
            if compressed_start != -1 and compressed_start <= data_end:
                if output_bytes >= PNG_COMPRESSED_TEXT_TOTAL_CAP:
                    metadata["limited"] = True
                else:
                    stream_cap = min(PNG_COMPRESSED_TEXT_STREAM_CAP, PNG_COMPRESSED_TEXT_TOTAL_CAP - output_bytes)
                    try:
                        inflated, limited = _inflate_capped(data[compressed_start:data_end], stream_cap)
                        if limited:
                            output_bytes += stream_cap
                            metadata["limited"] = True
                        else:
                            output_bytes += len(inflated)
                            metadata["text_chunks"].append({"data": inflated, "position": data_start})
                            metadata["binary_slices"].append({"data": inflated, "position": compressed_start})
                    except (zlib.error, ValueError):
                        output_bytes += stream_cap
                        metadata["limited"] = True
            elif uncompressed_text_start != -1:
                metadata["binary_slices"].append({"data": data[uncompressed_text_start:data_end], "position": uncompressed_text_start})
            elif malformed_text_chunk:
                metadata["limited"] = True
        elif chunk_type != "IDAT" and chunk_type and chunk_type[0].islower():
            metadata["binary_slices"].append({"data": data[data_start:data_end], "position": data_start})
        if chunk_type == "IEND":
            saw_iend = True
            metadata["binary_slices"].append({"data": data[end:], "position": end})
            break
        position = end
    if not saw_iend:
        metadata["limited"] = True
    return metadata


def scan_png_compressed_text(metadata: dict, patterns: Sequence) -> Tuple[List[dict], bool]:
    hits = []
    for chunk in metadata["text_chunks"]:
        for pattern, _position in scan_ascii_patterns(chunk["data"], patterns, 0):
            hits.append({"pattern": pattern, "position": chunk["position"]})
    return hits, bool(metadata["limited"])


def inflated_png_image_data(data: bytes) -> Optional[dict]:
    """Inflate the concatenated IDAT stream of a PNG, fully bounded."""
    if not bytes_equal_at(data, 0, b"\x89PNG\r\n\x1a\n"):
        return None
    parts = []
    total_compressed = 0
    first_data_start = -1
    position = 8
    while True:
        if position + 12 > len(data):
            return None
        length = u32be(data, position)
        chunk_type = ascii_at(data, position + 4, 4)
        if length < 0 or length > 0x7FFFFFFF:
            return None
        data_start = position + 8
        data_end = data_start + length
        end = position + 12 + length
        if end > len(data):
            return None
        if chunk_type == "IDAT" and length > 0:
            if total_compressed + length > 4194304:
                return None
            if first_data_start == -1:
                first_data_start = data_start
            parts.append(data[data_start:data_end])
            total_compressed += length
        if chunk_type == "IEND":
            break
        position = end
    if not parts:
        return None
    try:
        inflated, limited = _inflate_capped(b"".join(parts), 4194304)
    except (zlib.error, ValueError):
        return None
    if limited:
        return None
    return {"data": inflated, "position": first_data_start}


def scan_embedded_binary_signatures(data: bytes, start: int = 0) -> List[dict]:
    """Find executable and container signatures hidden inside a byte region.

    The MZ scan only reports a PE executable when the real PE header pointer
    and signature are present, so a chance MZ pair in compressed data is not
    an executable finding.
    """
    output = []
    seen = set()

    def add(signature_id: str, position: int) -> None:
        if signature_id not in seen:
            seen.add(signature_id)
            output.append({"id": signature_id, "position": position})

    for signature_id, needle in EMBEDDED_BINARY_SIGNATURES:
        position = index_of_bytes(data, needle, start)
        if position != -1:
            add(signature_id, position)
    search = start
    while search < len(data):
        position = index_of_bytes(data, b"MZ", search)
        if position == -1:
            break
        pe_offset = u32le(data, position + 0x3C) if position + 0x40 <= len(data) else -1
        if 0 <= pe_offset < 4096 and bytes_equal_at(data, position + pe_offset, b"PE\x00\x00"):
            add("pe-executable", position)
            break
        search = position + 1
    return output


def scan_binary_slice(data: bytes, start: int, end: int, output: list, seen: set) -> None:
    if end <= start:
        return
    for hit in scan_embedded_binary_signatures(data[start:end], 0):
        if hit["id"] not in seen:
            seen.add(hit["id"])
            output.append({"id": hit["id"], "position": hit["position"] + start})


def scan_png_binary_signatures(metadata: dict) -> List[dict]:
    output = []
    seen = set()
    for slice_info in metadata["binary_slices"]:
        if not slice_info["data"]:
            continue
        for hit in scan_embedded_binary_signatures(slice_info["data"], 0):
            if hit["id"] not in seen:
                seen.add(hit["id"])
                output.append({"id": hit["id"], "position": hit["position"] + slice_info["position"]})
    return output


def scan_image_binary_signatures(data: bytes, format_name: str, png_metadata: Optional[dict]) -> List[dict]:
    """Scan the regions of an image that are not pixel data for embedded payloads."""
    if format_name == "png":
        return scan_png_binary_signatures(png_metadata or {"binary_slices": []})
    output = []
    seen = set()
    trailing_start = -1
    if format_name == "jpeg":
        end_of_image = index_of_bytes(data, b"\xff\xd9", 2)
        if end_of_image != -1:
            trailing_start = end_of_image + 2
    elif format_name == "webp" and len(data) >= 12 and ascii_at(data, 0, 4) == "RIFF" and ascii_at(data, 8, 4) == "WEBP":
        declared_end = 8 + u32le(data, 4)
        if 12 <= declared_end <= len(data):
            trailing_start = declared_end
    elif format_name == "bmp" and len(data) >= 14:
        declared_end = u32le(data, 2)
        if 14 <= declared_end <= len(data):
            trailing_start = declared_end
    if trailing_start != -1:
        scan_binary_slice(data, trailing_start, len(data), output, seen)
    return output


def find_zip_signature(data: bytes, start: int) -> int:
    signatures = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
    best = -1
    for signature in signatures:
        position = index_of_bytes(data, signature, start)
        if position != -1 and (best == -1 or position < best):
            best = position
    return best


_TEXT_FORMATS = frozenset(("svg", "html", "xml", "json", "csv", "text", "shebang"))
_SHORT_PATTERN_CLOSERS = {"php-short-echo": b"?>", "asp-tag": b"%>"}
# Compressed data holds each marker about 16 times per MiB.
_MAX_SHORT_PATTERN_CHECKS = 4096
# Code can go on after a comment or string that holds any bytes, so such a start or
# a run of readable text is enough. The runs are long enough to be rare by chance.
_SHORT_PATTERN_STARTS = {
    "php-short-echo": re.compile(rb"\s*(?:[#'\"$]|//|/\*)|[\t\n\r -~]{6}"),
    "asp-tag": re.compile(rb"\s*(?:--|//|/\*)|[\t\n\r -~]{12}"),
}


def _find_short_pattern(data: bytes, pattern) -> int:
    """Find a short marker in a binary format only where text follows it.

    ``<%`` alone occurs about once in every 64 KiB of compressed data, so in an
    ordinary photo the bare marker says nothing.
    """
    folded = data.lower()
    needle = pattern.lower.encode("ascii")
    position = folded.find(needle)
    checks = 0
    while position != -1:
        checks += 1
        if checks > _MAX_SHORT_PATTERN_CHECKS:
            return position  # Too many to check one by one, so fail closed.
        after = position + len(needle)
        if pattern.id == "svg" or pattern.id in HTML_ACTIVE_TAG_IDS:
            if data[after:after + 1] in (b" ", b"\t", b"\n", b"\f", b"\r", b"/", b">", b":"):
                return position
        elif _SHORT_PATTERN_STARTS[pattern.id].match(data, after):
            return position
        else:
            window = data[after:after + 64]
            closing = window.find(_SHORT_PATTERN_CLOSERS[pattern.id])
            if closing != -1:
                window = window[:closing]
            readable = sum(1 for value in window if value in _TEXT_BYTES)
            # PHP needs no closing tag at the end of a file.
            at_end = closing == -1 and after + len(window) == len(data)
            if 0 < closing < 8 or (at_end and window):
                if readable == len(window):
                    return position
            elif len(window) >= 8 and readable * 4 >= len(window) * 3:
                return position
        position = folded.find(needle, position + 1)
    return -1


def scan_raw_patterns(data: bytes, patterns: Sequence, format_name: str):
    if format_name in _TEXT_FORMATS:
        return scan_ascii_patterns(data, patterns, 0)
    short_ids = ("svg", "php-short-echo", "asp-tag") + tuple(sorted(HTML_ACTIVE_TAG_IDS))
    found = scan_ascii_patterns(data, [pattern for pattern in patterns if pattern.id not in short_ids], 0)
    for pattern in patterns:
        if pattern.id in short_ids:
            position = _find_short_pattern(data, pattern)
            if position != -1:
                found.append((pattern, position))
    return sorted(found, key=lambda item: item[1])


def scan_active_and_polyglot(data: bytes, sniffed, policy) -> List[Finding]:
    findings: List[Finding] = []
    image_format = sniffed.format in ("png", "jpeg", "gif", "webp", "bmp")
    png_metadata = None
    png_scan_limit_reported = False

    def png_needed() -> bool:
        return sniffed.format == "png" and (policy.scan_active_content or (policy.scan_polyglots and image_format))

    def add_png_scan_limit_finding() -> None:
        nonlocal png_scan_limit_reported
        if png_scan_limit_reported:
            return
        png_scan_limit_reported = True
        findings.append(make_finding(ERROR["PNG_TEXT_SCAN_LIMIT"], "PNG compressed metadata scan was incomplete because a safety limit was reached or compressed metadata could not be fully decoded", {"actual": "incomplete-scan"}))

    if png_needed():
        png_metadata = inspect_png_metadata(data)

    if policy.scan_active_content:
        if sniffed.format == "pdf" or pdf_header_offset(data) != -1:
            findings.extend(scan_pdf_active_content(data, policy))
        if sniffed.format == "svg":
            findings.extend(scan_svg_active_content(data))

        patterns = []
        for pattern in GENERIC_ACTIVE_PATTERNS:
            if sniffed.format == "html" and pattern.id == "html-doctype":
                continue
            if sniffed.format == "html" and pattern.id in HTML_ACTIVE_TAG_IDS:
                # In a document that is HTML these tags are the format itself.
                # They only betray hidden markup inside a binary container.
                continue
            if sniffed.format == "svg" and pattern.id in ("script-tag", "svg", "html-doctype", "iframe", "object", "embed"):
                continue
            patterns.append(pattern)
        active_patterns = set()
        for pattern, position in scan_raw_patterns(data, patterns, sniffed.format):
            active_patterns.add(pattern.id)
            findings.append(make_finding(ERROR["ACTIVE_CONTENT"], "file bytes contain active markup or server-side code", {
                "position": position,
                "pattern": pattern.id,
            }))
        if sniffed.format == "png":
            compressed_hits, png_scan_limited = scan_png_compressed_text(png_metadata, patterns)
            if png_scan_limited:
                add_png_scan_limit_finding()
            for hit in compressed_hits:
                if hit["pattern"].id in active_patterns:
                    continue
                active_patterns.add(hit["pattern"].id)
                findings.append(make_finding(ERROR["ACTIVE_CONTENT"], "compressed PNG text contains active markup or server-side code", {
                    "position": hit["position"],
                    "pattern": hit["pattern"].id,
                }))
            inflated = inflated_png_image_data(data)
            if inflated is not None:
                for pattern, position in scan_raw_patterns(inflated["data"], patterns, "png"):
                    if pattern.id in active_patterns:
                        continue
                    active_patterns.add(pattern.id)
                    findings.append(make_finding(ERROR["ACTIVE_CONTENT"], "inflated PNG image data contains active markup or server-side code", {
                        "position": position,
                        "pattern": pattern.id,
                    }))

    if policy.scan_polyglots and image_format:
        embedded_seen = set()

        def add_embedded(signature_id: str, position: int, source: str) -> None:
            if signature_id in embedded_seen:
                return
            embedded_seen.add(signature_id)
            findings.append(make_finding(ERROR["POLYGLOT"], "image contains an embedded document, executable, or archive signature", {
                "position": position,
                "pattern": signature_id,
                "actual": source,
            }))

        pdf_at = pdf_header_offset(data)
        if pdf_at != -1:
            add_embedded("pdf-signature", pdf_at, "file-bytes")
        zip_at = find_zip_signature(data, 2)
        if zip_at != -1:
            findings.append(make_finding(ERROR["POLYGLOT"], "image contains an embedded ZIP or JAR signature", {"position": zip_at, "pattern": "zip-signature"}))
        for pattern, position in scan_ascii_patterns(data, IMAGE_DOCUMENT_POLYGLOT_PATTERNS, 1):
            add_embedded(pattern.id, position, "file-bytes")
        for hit in scan_image_binary_signatures(data, sniffed.format, png_metadata):
            add_embedded(hit["id"], hit["position"], "structured-image-region")
        if sniffed.format == "png":
            compressed_hits, png_scan_limited = scan_png_compressed_text(png_metadata, IMAGE_DOCUMENT_POLYGLOT_PATTERNS)
            if png_scan_limited:
                add_png_scan_limit_finding()
            for hit in compressed_hits:
                add_embedded(hit["pattern"].id, hit["position"], "png-text")
            inflated = inflated_png_image_data(data)
            if inflated is not None:
                for pattern, position in scan_ascii_patterns(inflated["data"], IMAGE_DOCUMENT_POLYGLOT_PATTERNS, 0):
                    add_embedded(pattern.id, position, "png-image-data")
                for hit in scan_embedded_binary_signatures(inflated["data"], 0):
                    add_embedded(hit["id"], hit["position"] + inflated["position"], "png-image-data")
            logical_end = png_logical_end(data)
            if logical_end != -1 and logical_end < len(data):
                findings.append(make_finding(ERROR["TRAILING_DATA"], "PNG contains data after the IEND chunk", {
                    "position": logical_end,
                    "actual": len(data) - logical_end,
                }))
    elif sniffed.format == "png" and png_metadata is not None and png_metadata.get("limited") and policy.scan_active_content:
        add_png_scan_limit_finding()
    return findings
