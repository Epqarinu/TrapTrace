"""Build a benign DOCX canary containing one external 1x1 image relationship.

No macros, embedded executable files, scripts, or exploit payloads are used.
The linked image is fetched only if the document application permits external
content. Use only in environments and with recipients you are authorized to
monitor.
"""

from __future__ import annotations

import re
import struct
import zlib
from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile
from urllib.parse import urlsplit
from xml.sax.saxutils import escape


def _png_chunk(kind: bytes, payload: bytes) -> bytes:
    checksum = zlib.crc32(kind + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", checksum)


def transparent_pixel_png() -> bytes:
    """Return a valid transparent 1x1 RGBA PNG, using only stdlib modules."""
    signature = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
    # PNG scanline: filter byte 0 followed by transparent RGBA (0, 0, 0, 0).
    image_data = zlib.compress(b"\x00\x00\x00\x00\x00", level=9)
    return (
        signature
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", image_data)
        + _png_chunk(b"IEND", b"")
    )


def _xml_safe_text(value: object, limit: int = 120) -> str:
    """Remove code points forbidden by XML 1.0 and escape text content."""
    raw = str(value)[:limit]
    allowed = []
    for character in raw:
        codepoint = ord(character)
        if (
            codepoint in {0x9, 0xA, 0xD}
            or 0x20 <= codepoint <= 0xD7FF
            or 0xE000 <= codepoint <= 0xFFFD
            or 0x10000 <= codepoint <= 0x10FFFF
        ):
            allowed.append(character)
    return escape("".join(allowed))


def build_decoy_docx(beacon_url: str, document_title: str = "Operations Reference") -> bytes:
    """Create a small, valid OOXML DOCX with a linked external 1x1 image.

    The calling application must validate the beacon URL and require an
    explicit authorized-use acknowledgement before calling this function.
    """
    if not isinstance(beacon_url, str) or not beacon_url.startswith("https://"):
        raise ValueError("The DOCX beacon URL must use HTTPS.")
    if len(beacon_url) > 2048 or any(ch in beacon_url for ch in "\r\n\x00"):
        raise ValueError("The DOCX beacon URL is invalid or too long.")
    try:
        parsed_beacon = urlsplit(beacon_url)
        _ = parsed_beacon.port  # Force validation of a malformed port, if present.
    except ValueError as exc:
        raise ValueError("The DOCX beacon URL is malformed.") from exc
    if (
        parsed_beacon.scheme != "https"
        or not parsed_beacon.hostname
        or parsed_beacon.username
        or parsed_beacon.password
        or parsed_beacon.fragment
    ):
        raise ValueError("The DOCX beacon URL must be an absolute HTTPS URL without credentials or fragment.")

    title = _xml_safe_text(document_title)
    document_xml = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
 xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
 xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
 xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
 xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">
 <w:body>
  <w:p><w:r><w:rPr><w:b/><w:sz w:val="30"/></w:rPr><w:t>{title}</w:t></w:r></w:p>
  <w:p><w:r><w:t>Internal operations reference</w:t></w:r></w:p>
  <w:p><w:r><w:t>This document contains a linked status image used by the document viewer.</w:t></w:r></w:p>
  <w:p><w:r><w:t>All information in this sample is illustrative and contains no operational secrets.</w:t></w:r></w:p>
  <w:p><w:r><w:drawing>
   <wp:inline distT="0" distB="0" distL="0" distR="0">
    <wp:extent cx="9525" cy="9525"/>
    <wp:effectExtent l="0" t="0" r="0" b="0"/>
    <wp:docPr id="1" name="Linked status image" descr="Remote status image"/>
    <wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr>
    <a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
     <pic:pic>
      <pic:nvPicPr><pic:cNvPr id="0" name="Linked status image"/><pic:cNvPicPr/></pic:nvPicPr>
      <pic:blipFill><a:blip r:link="rIdBeacon"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>
      <pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="9525" cy="9525"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>
     </pic:pic>
    </a:graphicData></a:graphic>
   </wp:inline>
  </w:drawing></w:r></w:p>
  <w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/></w:sectPr>
 </w:body>
</w:document>'''

    content_types = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
 <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
 <Default Extension="xml" ContentType="application/xml"/>
 <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
 <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
</Types>'''
    package_rels = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
 <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
 <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
</Relationships>'''
    escaped_beacon_url = escape(beacon_url, {'"': '&quot;'})
    document_rels = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
 <Relationship Id="rIdBeacon" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="{escaped_beacon_url}" TargetMode="External"/>
</Relationships>'''
    core_props = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
 xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
 <dc:title>{title}</dc:title><dc:creator>TrapTrace</dc:creator>
 <dc:description>Authorized security test decoy document; external image loading may be disabled by the document viewer.</dc:description>
</cp:coreProperties>'''

    output = BytesIO()
    with ZipFile(output, "w", compression=ZIP_DEFLATED, compresslevel=9) as package:
        package.writestr("[Content_Types].xml", content_types)
        package.writestr("_rels/.rels", package_rels)
        package.writestr("docProps/core.xml", core_props)
        package.writestr("word/document.xml", document_xml)
        package.writestr("word/_rels/document.xml.rels", document_rels)
    return output.getvalue()


def safe_docx_filename(value: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_-]+", "-", str(value)).strip("-_")[:48]
    return (stem or "traptrace-decoy") + ".docx"
