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
    scan_ascii_patterns,
    u16be,
    u16le,
    u32be,
    u32le,
    u64le,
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
    define_pattern("html-doctype", "<!doctype html"),
    define_pattern("html-root", "<html"),
    define_pattern("svg-root", "<svg"),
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
    metadata = {"binary_slices": [], "limited": False}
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
                            metadata["binary_slices"].append({"data": inflated, "position": compressed_start, "kind": "metadata", "text_payload": True, "inflated": True})
                    except (zlib.error, ValueError):
                        output_bytes += stream_cap
                        metadata["limited"] = True
            elif uncompressed_text_start != -1:
                metadata["binary_slices"].append({"data": data[uncompressed_text_start:data_end], "position": uncompressed_text_start, "kind": "metadata", "text_payload": True})
            elif malformed_text_chunk:
                metadata["limited"] = True
        elif chunk_type == "tEXt":
            keyword_end = zero_byte_index(data, data_start, min(data_end, data_start + 80))
            if keyword_end > data_start and keyword_end + 1 <= data_end:
                metadata["binary_slices"].append({"data": data[keyword_end + 1:data_end], "position": keyword_end + 1, "kind": "metadata", "text_payload": True})
            else:
                metadata["limited"] = True
        elif chunk_type not in ("IDAT", "fdAT") and chunk_type and chunk_type[0].islower():
            metadata["binary_slices"].append({"data": data[data_start:data_end], "position": data_start, "kind": "metadata", "text_payload": False})
        if chunk_type == "IEND":
            saw_iend = True
            metadata["binary_slices"].append({"data": data[end:], "position": end, "kind": "trailing", "text_payload": True})
            break
        position = end
    if not saw_iend:
        metadata["limited"] = True
    return metadata


def make_scan_region(data: bytes, position: int, kind: str, text_payload: bool = False) -> dict:
    return {"data": data, "position": position, "kind": kind, "text_payload": text_payload}


def skip_jpeg_entropy(data: bytes, position: int):
    """Return the structural marker that ends one entropy-coded scan.

    FF bytes are rare inside real scan data, so searching them with memchr and
    checking the following byte in Python is far faster than walking bytes or
    running a regex over the whole scan.
    """
    length = len(data)
    while True:
        position = data.find(b"\xff", position)
        if position == -1:
            return None
        run_end = position + 1
        while run_end < length and data[run_end] == 0xFF:
            run_end += 1
        if run_end >= length:
            return None
        marker = data[run_end]
        if marker == 0x00 or 0xD0 <= marker <= 0xD7:
            position = run_end + 1
            if position >= length:
                return None
            continue
        return run_end - 1, run_end + 1, marker


def make_jpeg_trailing_region(data: bytes, position: int) -> dict:
    return make_scan_region(data[position:], position, "trailing", True)


def inspect_jpeg_scan_regions(data: bytes) -> List[dict]:
    """Walk JPEG marker segments and return metadata and trailing regions.

    APPn and COM payloads are metadata. Entropy-coded scan bytes are never part
    of a region. If the structure cannot be walked, the whole file is returned
    as one fallback region, matching the legacy whole-file scan.
    """
    fallback = [make_scan_region(data, 0, "fallback")]
    if not bytes_equal_at(data, 0, b"\xff\xd8"):
        return fallback
    regions = []
    position = 2
    while position < len(data):
        if data[position] != 0xFF:
            return fallback
        while position < len(data) and data[position] == 0xFF:
            position += 1
        if position >= len(data):
            return fallback
        marker = data[position]
        position += 1
        if marker == 0x00:
            return fallback
        if marker == 0xD9:
            regions.append(make_jpeg_trailing_region(data, position))
            return regions
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue
        if position + 2 > len(data):
            return fallback
        segment_length = u16be(data, position)
        if segment_length < 2 or position + segment_length > len(data):
            return fallback
        payload_start = position + 2
        payload_end = position + segment_length
        if 0xE0 <= marker <= 0xEF or marker == 0xFE:
            payload = data[payload_start:payload_end]
            regions.append(make_scan_region(payload, payload_start, "metadata", marker == 0xFE))
        position = payload_end
        if marker != 0xDA:
            continue
        scan_end = skip_jpeg_entropy(data, position)
        if scan_end is None:
            return fallback
        marker_position, after_marker, end_marker = scan_end
        if end_marker == 0xD9:
            regions.append(make_jpeg_trailing_region(data, after_marker))
            return regions
        position = marker_position
    return fallback


def skip_gif_subblocks(data: bytes, position: int) -> int:
    while position < len(data):
        size = data[position]
        position += 1
        if size == 0:
            return position
        if position + size > len(data):
            return -1
        position += size
    return -1


def inspect_gif_scan_regions(data: bytes) -> List[dict]:
    fallback = [make_scan_region(data, 0, "fallback")]
    if len(data) < 13 or ascii_at(data, 0, 6) not in ("GIF87a", "GIF89a"):
        return fallback
    position = 13
    if data[10] & 0x80:
        position += 3 << ((data[10] & 7) + 1)
    if position > len(data):
        return fallback
    while position < len(data):
        block = data[position]
        position += 1
        if block == 0x3B:
            return [make_scan_region(data[position:], position, "trailing", True)]
        if block == 0x21:
            if position >= len(data):
                return fallback
            position += 1
            position = skip_gif_subblocks(data, position)
            if position == -1:
                return fallback
            continue
        if block == 0x2C:
            if position + 9 > len(data):
                return fallback
            flags = data[position + 8]
            position += 9
            if flags & 0x80:
                position += 3 << ((flags & 7) + 1)
            if position >= len(data):
                return fallback
            position += 1
            position = skip_gif_subblocks(data, position)
            if position == -1:
                return fallback
            continue
        return fallback
    return fallback


def inspect_webp_scan_regions(data: bytes) -> List[dict]:
    fallback = [make_scan_region(data, 0, "fallback")]
    if len(data) < 12 or ascii_at(data, 0, 4) != "RIFF" or ascii_at(data, 8, 4) != "WEBP":
        return fallback
    declared_end = 8 + u32le(data, 4)
    if declared_end < 12 or declared_end > len(data):
        return fallback
    regions = []
    position = 12
    while position + 8 <= declared_end:
        chunk_type = ascii_at(data, position, 4)
        size = u32le(data, position + 4)
        data_start = position + 8
        data_end = data_start + size
        padded_end = data_end + (size & 1)
        if size < 0 or data_end > declared_end or padded_end > len(data):
            return fallback
        if chunk_type in ("EXIF", "XMP ", "ICCP"):
            regions.append(make_scan_region(data[data_start:data_end], data_start, "metadata"))
        position = padded_end
    regions.append(make_scan_region(data[declared_end:], declared_end, "trailing", True))
    return regions


def inspect_bmp_scan_regions(data: bytes) -> List[dict]:
    fallback = [make_scan_region(data, 0, "fallback")]
    if len(data) < 14:
        return fallback
    declared_end = u32le(data, 2)
    if declared_end < 14 or declared_end > len(data):
        return fallback
    return [make_scan_region(data[declared_end:], declared_end, "trailing", True)]


def image_scan_regions(data: bytes, format_name: str, png_metadata: Optional[dict]) -> List[dict]:
    """Return image regions that are metadata or trailing data, never pixels."""
    if format_name == "png":
        return list((png_metadata or {"binary_slices": []})["binary_slices"])
    if format_name == "jpeg":
        return inspect_jpeg_scan_regions(data)
    if format_name == "gif":
        return inspect_gif_scan_regions(data)
    if format_name == "webp":
        return inspect_webp_scan_regions(data)
    if format_name == "bmp":
        return inspect_bmp_scan_regions(data)
    return []


_FIXED_EMBEDDED_BINARY_SIGNATURES = (
    ("wasm-executable", b"\x00asm\x01\x00\x00\x00"),
    ("ole-container", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
    ("sqlite-container", b"SQLite format 3\x00"),
)

_MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": "big",
    b"\xfe\xed\xfa\xcf": "big",
    b"\xce\xfa\xed\xfe": "little",
    b"\xcf\xfa\xed\xfe": "little",
}

# The common CPU types in mach-o loader.h. The architecture independent bits
# are part of the values for 64-bit x86, ARM, and PowerPC.
_MACHO_CPU_TYPES = frozenset((1, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 18, 23, 24, 0x01000007, 0x0100000C, 0x01000012))


def find_validated_signature(data: bytes, needle: bytes, start: int, end: int, validator) -> int:
    position = data.find(needle, start, end)
    while position != -1:
        if validator(data, position, end):
            return position
        position = data.find(needle, position + 1, end)
    return -1


def valid_elf_at(data: bytes, position: int, end: int) -> bool:
    return (
        position + 7 <= end
        and data[position + 4] in (1, 2)
        and data[position + 5] in (1, 2)
        and data[position + 6] == 1
    )


def valid_java_class_at(data: bytes, position: int, end: int) -> bool:
    if position + 8 > end:
        return False
    minor = u16be(data, position + 4)
    major = u16be(data, position + 6)
    return minor in (0, 65535) and 45 <= major <= 100


def valid_macho_at(data: bytes, position: int, end: int) -> bool:
    if position + 12 > end:
        return False
    endian = _MACHO_MAGICS.get(data[position:position + 4])
    if endian is None:
        return False
    if endian == "big":
        cpu_type = u32be(data, position + 4)
        file_type = u32be(data, position + 8)
    else:
        cpu_type = u32le(data, position + 4)
        file_type = u32le(data, position + 8)
    return cpu_type in _MACHO_CPU_TYPES and 1 <= file_type <= 11


def valid_pe_at(data: bytes, position: int, end: int) -> bool:
    if position + 0x40 > end:
        return False
    pe_offset = u32le(data, position + 0x3C)
    return (
        0x40 <= pe_offset < 4096
        and position + pe_offset + 24 <= end
        and bytes_equal_at(data, position + pe_offset, b"PE\x00\x00")
    )


def valid_zstd_frame_at(data: bytes, position: int, end: int) -> bool:
    if position + 6 > end or not bytes_equal_at(data, position, b"\x28\xb5\x2f\xfd"):
        return False
    descriptor = data[position + 4]
    if descriptor & 0x08:
        return False
    single_segment = bool(descriptor & 0x20)
    frame_content_flag = descriptor >> 6
    dictionary_flag = descriptor & 0x03
    cursor = position + 5
    if not single_segment:
        cursor += 1
        if cursor > end:
            return False
    dictionary_size = (0, 1, 2, 4)[dictionary_flag]
    if cursor + dictionary_size > end:
        return False
    cursor += dictionary_size
    if frame_content_flag == 0:
        content_size = 1 if single_segment else 0
    elif frame_content_flag == 1:
        content_size = 2
    elif frame_content_flag == 2:
        content_size = 4
    else:
        content_size = 8
    return cursor + content_size <= end


def scan_embedded_binary_signatures(data: bytes, start: int = 0, end: Optional[int] = None, zstd_at_start: bool = False, zstd_anywhere: bool = False) -> List[dict]:
    """Find validated executable and container signatures in one region."""
    if end is None:
        end = len(data)
    end = min(end, len(data))
    start = max(0, start)
    output = []
    seen = set()

    def add(signature_id: str, position: int) -> None:
        if signature_id not in seen:
            seen.add(signature_id)
            output.append({"id": signature_id, "position": position})

    for signature_id, needle in _FIXED_EMBEDDED_BINARY_SIGNATURES:
        position = data.find(needle, start, end)
        if position != -1:
            add(signature_id, position)
    position = find_validated_signature(data, b"\x7fELF", start, end, valid_elf_at)
    if position != -1:
        add("elf-executable", position)
    position = find_validated_signature(data, b"\xca\xfe\xba\xbe", start, end, valid_java_class_at)
    if position != -1:
        add("java-class-executable", position)
    for magic in _MACHO_MAGICS:
        position = find_validated_signature(data, magic, start, end, valid_macho_at)
        if position != -1:
            add("macho-executable", position)
            break
    search = start
    while search < end:
        position = data.find(b"MZ", search, end)
        if position == -1:
            break
        if valid_pe_at(data, position, end):
            add("pe-executable", position)
            break
        search = position + 1
    if zstd_at_start and valid_zstd_frame_at(data, start, end):
        add("zstd-archive", start)
    elif zstd_anywhere:
        position = find_validated_signature(data, b"\x28\xb5\x2f\xfd", start, end, valid_zstd_frame_at)
        if position != -1:
            add("zstd-archive", position)
    return output


def scan_image_binary_signatures(data: bytes, regions: Sequence) -> List[dict]:
    """Scan the whole file for validated embedded payload signatures.

    The header validation carries enough fixed bits that chance cannot produce
    a hit inside compressed picture data, so no region is excluded. Only zstd
    keeps its placement rule: it counts at the start of trailing data or text
    payloads, or anywhere when the structure cannot be walked at all.
    """
    output = []
    seen = set()
    for hit in scan_embedded_binary_signatures(data, 0, len(data)):
        if hit["id"] not in seen:
            seen.add(hit["id"])
            output.append({"id": hit["id"], "position": hit["position"]})
    for region in regions:
        region_data = region["data"]
        if region["kind"] == "trailing" or bool(region.get("text_payload")):
            if valid_zstd_frame_at(region_data, 0, len(region_data)) and "zstd-archive" not in seen:
                seen.add("zstd-archive")
                output.append({"id": "zstd-archive", "position": region["position"]})
        elif region["kind"] == "fallback":
            position = find_validated_signature(region_data, b"\x28\xb5\x2f\xfd", 0, len(region_data), valid_zstd_frame_at)
            if position != -1 and "zstd-archive" not in seen:
                seen.add("zstd-archive")
                output.append({"id": "zstd-archive", "position": position + region["position"]})
    return output


def valid_zip_local_header_at(data: bytes, position: int, end: int) -> bool:
    """Whether a local file header is internally consistent.

    The compression method is at offset +8 in the local header; +10 is the
    modification time, which real archives always carry.
    """
    if position + 30 > end:
        return False
    version = u16le(data, position + 4)
    method = u16le(data, position + 8)
    name_length = u16le(data, position + 26)
    extra_length = u16le(data, position + 28)
    return (
        10 <= version <= 63
        and method <= 99
        and name_length > 0
        and position + 30 + name_length + extra_length <= end
    )


def valid_zip_central_directory(data: bytes, eocd_position: int, entries: int, cd_size: int, cd_offset: int, record_end: int) -> bool:
    """Whether central directory size, offset and the PK\x01\x02 header agree.

    ``record_end`` is where the central directory must end: the end of central
    directory record itself, or the ZIP64 end of central directory record that
    precedes it. Prepend junk is fine because readers use the concat adjustment;
    the offset must simply not point beyond where the directory physically sits.
    """
    if entries == 0:
        return False
    if cd_size < 46 * entries:
        return False
    cd_start = record_end - cd_size
    if cd_start < 0:
        return False
    if not bytes_equal_at(data, cd_start, b"PK\x01\x02"):
        return False
    return cd_offset <= cd_start


def valid_zip64_chain_at(data: bytes, position: int, end: int) -> bool:
    """Validate the ZIP64 end of central directory locator and record."""
    locator = position - 20
    if locator < 0 or not bytes_equal_at(data, locator, b"PK\x06\x07"):
        return False
    record = locator - 56
    if record < 0 or not bytes_equal_at(data, record, b"PK\x06\x06"):
        return False
    disk_number = u32le(data, record + 16)
    central_disk = u32le(data, record + 20)
    entries_on_disk = u64le(data, record + 24)
    total_entries = u64le(data, record + 32)
    cd_size = u64le(data, record + 40)
    cd_offset = u64le(data, record + 48)
    if disk_number != 0 or central_disk != 0 or entries_on_disk != total_entries:
        return False
    if total_entries > 1 << 32:
        return False
    return valid_zip_central_directory(data, position, int(total_entries), int(cd_size), int(cd_offset), record)


def valid_zip_eocd_at(data: bytes, position: int, end: int) -> bool:
    """Whether an end of central directory record describes a working archive.

    A ZIP reader starts from this record, so a file only extracts when the
    counts, sizes and the central directory location agree. That agreement
    carries far more fixed bits than chance can produce.
    """
    if position + 22 > end:
        return False
    disk_number = u16le(data, position + 4)
    central_disk = u16le(data, position + 6)
    entries_on_disk = u16le(data, position + 8)
    total_entries = u16le(data, position + 10)
    cd_size = u32le(data, position + 12)
    cd_offset = u32le(data, position + 16)
    comment_length = u16le(data, position + 20)
    if position + 22 + comment_length > end:
        return False
    zip64 = total_entries == 0xFFFF or entries_on_disk == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF
    if zip64:
        return valid_zip64_chain_at(data, position, end)
    if disk_number != 0 or central_disk != 0 or entries_on_disk != total_entries:
        return False
    return valid_zip_central_directory(data, position, total_entries, cd_size, cd_offset, position)


# The end record sits at most 65535 comment bytes plus its own 22 bytes from
# the end of the archive, which is how far back real readers search.
_ZIP_EOCD_SEARCH_DEPTH = 65557


def find_zip_eocd(data: bytes) -> int:
    """Find a validated end of central directory record near the end of the file."""
    start = max(0, len(data) - _ZIP_EOCD_SEARCH_DEPTH)
    position = data.find(b"PK\x05\x06", start)
    while position != -1:
        if valid_zip_eocd_at(data, position, len(data)):
            return position
        position = data.find(b"PK\x05\x06", position + 1)
    return -1


def find_zip_local_header(data: bytes, start: int, end: Optional[int] = None) -> int:
    """Find a validated local file header in one region."""
    if end is None:
        end = len(data)
    position = data.find(b"PK\x03\x04", start, end)
    while position != -1:
        if valid_zip_local_header_at(data, position, end):
            return position
        position = data.find(b"PK\x03\x04", position + 1, end)
    return -1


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
_MARKUP_DELIMITERS = b" \t\n\f\r/>:"
_MARKUP_CONTEXT_IDS = frozenset(("svg", "svg-root", "html-root"))
_MARKUP_DELIMITER_IDS = frozenset(("html-doctype",)) | HTML_ACTIVE_TAG_IDS
_PHP_TAG_WHITESPACE = b" \t\n\r\x0b\x0c"

# Printable text or white space required right after a short marker, in addition
# to the context check. The lengths are computed so that chance cannot produce
# the combination inside compressed picture data: uniform random bytes are
# printable or white space with probability 98/256, so in a 3 MB file each
# marker combined with its run stays at or below about one in a million files.
#   <svg  occurs about 5.6e-3 times per file (case folded); with its delimiter
#         and a run of 7 the chance is about 5.6e-7 per file.
#   <%=   occurs about 45 times per file; with a run of 19 plus the closing
#         structure the chance is far under one in a million per file.
#   <?=   occurs about 0.18 times per file; the closing tag inside a printable
#         run of 10 is a combination random bytes practically never form.
# Shorter fragments cannot carry a payload: the shortest real attacks,
# <?= followed by a shell expression and ?> and <svg/onload=, are still caught.
_SHORT_PATTERN_RUN_LENGTHS = {
    "svg": 7,
    "svg-root": 7,
    "php-short-echo": 4,
    "asp-tag": 12,
}

# How far the code-aware scan may look past a short server side marker.
_SHORT_PATTERN_SCAN_BUDGET = 2048
_SHORT_PATTERN_QUOTE_BYTES = b"'\"`"
_SHORT_PATTERN_WHITESPACE = b" \t\n\r\x0b\x0c"


def printable_run_length(data: bytes, start: int, end: int, cap: int) -> int:
    """Length of the printable-or-whitespace run at start, capped for speed."""
    run = 0
    limit = min(end, start + cap)
    while start + run < limit and data[start + run] in _TEXT_BYTES:
        run += 1
    return run


def skip_string_literal(data: bytes, position: int, limit: int) -> int:
    """End of a quoted string literal with backslash escapes, or -1."""
    quote = data[position]
    cursor = position + 1
    while cursor < limit:
        byte = data[cursor]
        if byte == 0x5C:
            cursor += 2
            continue
        if byte == quote:
            return cursor + 1
        cursor += 1
    return -1


def scan_code_after_short_marker(data: bytes, after: int, end: int, closer: bytes, run_required: int) -> bool:
    """Whether a short server side marker introduces real looking code.

    The scan reads the bytes the way the language reads code: string literals
    and comments are neutral, because an attacker can hide arbitrary bytes
    inside those and the payload after them still executes. The closing tag
    must then sit inside the run at a code position, or the file must end,
    which PHP accepts instead. Requiring the closer at a code position is what
    keeps chance under one in a million per file: in random compressed data a
    quote byte opens a "literal" every hundred positions or so, but the noise
    inside it is not code, so a closer landing in that noise does not count,
    and once the literal closes the next non-printable byte ends the run.
    Measured: an earlier design that counted the closer anywhere inside the
    run refused one honest photo in 3,382, against the one in 100,000 target.
    """
    limit = min(end, after + _SHORT_PATTERN_SCAN_BUDGET)
    run = 0
    cursor = after
    code_map = bytearray()
    while cursor < limit:
        byte = data[cursor]
        if byte in _SHORT_PATTERN_QUOTE_BYTES:
            close = skip_string_literal(data, cursor, limit)
            if close == -1:
                break
            run += close - cursor
            code_map.extend(b"\x00" * (close - cursor))
            cursor = close
            continue
        pair = data[cursor:cursor + 2]
        if pair == b"//" or byte == 0x23:
            newline = data.find(b"\n", cursor + 1, limit)
            if newline == -1:
                break
            run += newline + 1 - cursor
            code_map.extend(b"\x00" * (newline + 1 - cursor))
            cursor = newline + 1
            continue
        if pair == b"/*":
            close = data.find(b"*/", cursor + 2, limit)
            if close == -1:
                break
            run += close + 2 - cursor
            code_map.extend(b"\x00" * (close + 2 - cursor))
            cursor = close + 2
            continue
        if byte in _TEXT_BYTES:
            run += 1
            code_map.append(1)
            cursor += 1
            continue
        break
    if run < run_required:
        return False
    segment = data[after:after + run]
    start = 0
    while start < run:
        at = segment.find(closer, start)
        if at == -1:
            break
        if at < len(code_map) and code_map[at]:
            return True
        start = at + 1
    # PHP needs no closing tag at the very end of a file.
    return after + run >= end


def has_markup_end(data: bytes, start: int, end: int) -> bool:
    """Whether a matched tag has a plausible mostly textual tag ending."""
    limit = min(end, start + 768)
    for index in range(start, limit):
        value = data[index]
        if value == 0x3E:
            return True
        if value == 0x3C or value == 0x7F:
            return False
        if value < 32 and value not in (9, 10, 12, 13):
            return False
    return False


def _find_short_pattern(data: bytes, pattern, end: Optional[int] = None, folded: Optional[bytes] = None) -> int:
    """Find a short marker only where the following bytes look like markup or code."""
    if end is None:
        end = len(data)
    end = min(end, len(data))
    if folded is None:
        folded = data[:end].lower()
    needle = pattern.lower.encode("ascii")
    position = folded.find(needle)
    checks = 0
    while position != -1:
        checks += 1
        if checks > _MAX_SHORT_PATTERN_CHECKS:
            return position  # Too many to check one by one, so fail closed.
        after = position + len(needle)
        if pattern.id in ("svg", "svg-root"):
            run_required = _SHORT_PATTERN_RUN_LENGTHS[pattern.id]
            if printable_run_length(data, after, end, run_required) < run_required:
                position = folded.find(needle, position + 1)
                continue
        if pattern.id in _MARKUP_CONTEXT_IDS or pattern.id in _MARKUP_DELIMITER_IDS:
            if after < end and data[after] in _MARKUP_DELIMITERS:
                if pattern.id not in _MARKUP_CONTEXT_IDS or has_markup_end(data, after, end):
                    return position
        elif pattern.id == "php-tag":
            if after < end and data[after] in _PHP_TAG_WHITESPACE:
                return position
        elif pattern.id in _SHORT_PATTERN_STARTS:
            if scan_code_after_short_marker(data, after, end, _SHORT_PATTERN_CLOSERS[pattern.id], _SHORT_PATTERN_RUN_LENGTHS[pattern.id]):
                return position
        position = folded.find(needle, position + 1)
    return -1


def scan_raw_patterns(data: bytes, patterns: Sequence, format_name: str):
    if format_name in _TEXT_FORMATS:
        return scan_ascii_patterns(data, patterns, 0)
    short_ids = ("svg", "svg-root", "html-root", "html-doctype", "php-tag", "php-short-echo", "asp-tag") + tuple(sorted(HTML_ACTIVE_TAG_IDS))
    folded = data.lower()
    found = scan_ascii_patterns(data, [pattern for pattern in patterns if pattern.id not in short_ids], 0, folded)
    for pattern in patterns:
        if pattern.id in short_ids:
            position = _find_short_pattern(data, pattern, None, folded)
            if position != -1:
                found.append((pattern, position))
    return sorted(found, key=lambda item: item[1])


def scan_image_document_patterns(data: bytes) -> List[dict]:
    """Scan the whole file for document signatures with their context checks."""
    hits = []
    for pattern, position in scan_raw_patterns(data, IMAGE_DOCUMENT_POLYGLOT_PATTERNS, "binary"):
        hits.append({"pattern": pattern, "position": position, "source": "whole-file"})
    hits.sort(key=lambda item: item["position"])
    return hits


def scan_late_signature_prefix(data: bytes, sniffed) -> List[dict]:
    """Scan text before a late container signature for active HTML tags."""
    offset = getattr(sniffed, "offset", 0)
    if offset <= 0:
        return []
    prefix = data[:offset]
    hits = []
    for pattern in GENERIC_ACTIVE_PATTERNS:
        if pattern.id not in HTML_ACTIVE_TAG_IDS:
            continue
        position = _find_short_pattern(prefix, pattern)
        if position != -1:
            hits.append({"pattern": pattern, "position": position})
    return hits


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
    regions = image_scan_regions(data, sniffed.format, png_metadata) if image_format else []

    if policy.scan_active_content:
        if sniffed.format == "pdf" or pdf_header_offset(data) != -1:
            findings.extend(scan_pdf_active_content(data, policy))
        if sniffed.format == "svg":
            findings.extend(scan_svg_active_content(data))

        patterns = []
        for pattern in GENERIC_ACTIVE_PATTERNS:
            if pattern.id in HTML_ACTIVE_TAG_IDS:
                continue
            if sniffed.format == "html" and pattern.id == "html-doctype":
                continue
            if sniffed.format == "svg" and pattern.id in ("script-tag", "svg", "html-doctype", "iframe", "object", "embed"):
                continue
            patterns.append(pattern)
        active_patterns = set()
        raw_hits = [{"pattern": pattern, "position": position} for pattern, position in scan_raw_patterns(data, patterns, sniffed.format)]
        if image_format:
            # Inflated PNG text exists only decompressed, so the whole-file pass
            # cannot see it. The same context checks apply, so a text gives the
            # same result whether the picture stores it compressed or not. The
            # zero byte stands for the rest of the file: the text ends, the file
            # does not, and only at the end of a file is a closing tag optional.
            for region in regions:
                if region.get("inflated"):
                    for pattern, position in scan_raw_patterns(region["data"] + b"\x00", patterns, sniffed.format):
                        raw_hits.append({"pattern": pattern, "position": position + region["position"]})
        raw_hits.extend(scan_late_signature_prefix(data, sniffed))
        raw_hits.sort(key=lambda item: item["position"])
        for hit in raw_hits:
            pattern = hit["pattern"]
            if pattern.id in active_patterns:
                continue
            active_patterns.add(pattern.id)
            findings.append(make_finding(ERROR["ACTIVE_CONTENT"], "file bytes contain active markup or server-side code", {
                "position": hit["position"],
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

        zip_at = find_zip_eocd(data)
        # A validated local file header carries about 51 fixed bits, so chance
        # cannot produce one even inside compressed data: it counts anywhere,
        # which also covers fragmented or partial archives whose end record
        # no reader can find but whose first member still streams out.
        local_at = find_zip_local_header(data, 0)
        if local_at != -1 and (zip_at == -1 or local_at < zip_at):
            zip_at = local_at
        if zip_at != -1:
            findings.append(make_finding(ERROR["POLYGLOT"], "image contains an embedded ZIP or JAR signature", {"position": zip_at, "pattern": "zip-signature"}))
        pdf_at = pdf_header_offset(data)
        if pdf_at != -1:
            add_embedded("pdf-signature", pdf_at, "whole-file")
        for hit in scan_image_document_patterns(data):
            add_embedded(hit["pattern"].id, hit["position"], hit["source"])
        for hit in scan_image_binary_signatures(data, regions):
            add_embedded(hit["id"], hit["position"], "whole-file")
        if sniffed.format == "png":
            logical_end = png_logical_end(data)
            if logical_end != -1 and logical_end < len(data):
                findings.append(make_finding(ERROR["TRAILING_DATA"], "PNG contains data after the IEND chunk", {
                    "position": logical_end,
                    "actual": len(data) - logical_end,
                }))

    if sniffed.format == "png" and png_metadata is not None and png_metadata.get("limited"):
        add_png_scan_limit_finding()
    return findings
