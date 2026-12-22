from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from io import BytesIO
from zipfile import ZipFile

from decoy_docx import build_decoy_docx, safe_docx_filename, transparent_pixel_png


def test_transparent_pixel_is_a_valid_one_by_one_png():
    png = transparent_pixel_png()
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    assert png[12:16] == b"IHDR"
    width, height = struct.unpack(">II", png[16:24])
    assert (width, height) == (1, 1)
    assert png.endswith(b"IEND\xaeB`\x82")


def test_docx_contains_only_a_linked_external_image_relationship():
    beacon = "https://traptrace.example.test/t/" + ("A" * 48) + "/pixel.png"
    payload = build_decoy_docx(beacon, "Authorized Test Document")
    with ZipFile(BytesIO(payload)) as archive:
        assert archive.testzip() is None
        names = set(archive.namelist())
        assert "word/document.xml" in names
        assert "word/_rels/document.xml.rels" in names
        assert not any("vbaProject" in name or name.endswith((".exe", ".dll", ".js")) for name in names)

        relationships = ET.fromstring(archive.read("word/_rels/document.xml.rels"))
        relationship = next(item for item in relationships if item.attrib.get("Id") == "rIdBeacon")
        assert relationship.attrib["Target"] == beacon
        assert relationship.attrib["TargetMode"] == "External"
        assert relationship.attrib["Type"].endswith("/image")

        document = ET.fromstring(archive.read("word/document.xml"))
        ns = {"a": "http://schemas.openxmlformats.org/drawingml/2006/main"}
        blip = document.find(".//a:blip", ns)
        assert blip is not None
        assert blip.attrib.get("{http://schemas.openxmlformats.org/officeDocument/2006/relationships}link") == "rIdBeacon"


def test_docx_title_removes_xml_forbidden_control_characters():
    payload = build_decoy_docx("https://traptrace.example.test/pixel.png", "Ops\x01\x02 Reference")
    with ZipFile(BytesIO(payload)) as archive:
        document = ET.fromstring(archive.read("word/document.xml"))
        text = "".join(document.itertext())
        assert "Ops Reference" in text
        assert "\x01" not in text and "\x02" not in text


def test_docx_builder_rejects_non_https_or_malformed_url():
    for value in (
        "http://example.test/pixel.png",
        "file:///etc/passwd",
        "https://example.test/pixel.png\r\nInjected: yes",
        "https://user:pass@example.test/pixel.png",
        "https://example.test:bad-port/pixel.png",
        "https://example.test/" + ("a" * 2100),
    ):
        try:
            build_decoy_docx(value)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Expected URL rejection for {value!r}")


def test_docx_filename_is_safe():
    assert safe_docx_filename("Finance / Q4: confidential") == "Finance-Q4-confidential.docx"
