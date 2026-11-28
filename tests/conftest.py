from __future__ import annotations

import io
import re

import pytest
from nacl import pwhash
from PIL import Image, ImageDraw

try:
    import pymupdf
except ImportError:  # pragma: no cover
    import fitz as pymupdf

from filigrane.config import Config

MARKER = "SECRETMARKER-7f3a9c"
PASSPHRASE = "correct horse battery staple"


@pytest.fixture
def cfg(tmp_path) -> Config:
    return Config(
        data_dir=tmp_path / "data",
        cookie_secure=False,
        argon2_ops=pwhash.argon2id.OPSLIMIT_MIN,
        argon2_mem=pwhash.argon2id.MEMLIMIT_MIN,
        max_upload_mb=20,
    )


def make_pdf(pages: int = 2, with_image: bool = True) -> bytes:
    """A PDF with real text objects, an embedded photo and identifying metadata."""
    doc = pymupdf.open()
    photo = io.BytesIO()
    Image.new("RGB", (120, 160), (30, 60, 200)).save(photo, "PNG")
    for i in range(pages):
        page = doc.new_page(width=595, height=842)
        page.insert_text((72, 100), f"{MARKER} page {i + 1}", fontsize=14)
        page.insert_text((72, 140), "P<GBRDOE<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<", fontsize=10)
        if with_image:
            page.insert_image(pymupdf.Rect(400, 80, 520, 240), stream=photo.getvalue())
    doc.set_metadata({"author": "Fred Secret-Author", "producer": "SecretProducer 9", "title": MARKER})
    doc.set_xml_metadata(f"<x:xmpmeta xmlns:x='adobe:ns:meta/'><rdf>{MARKER}</rdf></x:xmpmeta>")
    out = doc.tobytes()
    doc.close()
    return out


def make_jpeg(size=(1600, 1000)) -> bytes:
    img = Image.new("RGB", size, (240, 240, 235))
    ImageDraw.Draw(img).rectangle((100, 100, 500, 600), fill=(30, 60, 200))
    exif = Image.Exif()
    exif[0x010F] = "SecretCam"  # Make
    exif[0x9286] = MARKER  # UserComment
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=92, exif=exif.tobytes())
    return buf.getvalue()


def make_noisy_png(size=(2400, 3300)) -> bytes:
    import os

    img = Image.frombytes("RGB", size, os.urandom(size[0] * size[1] * 3))
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def csrf_from(html: str) -> str:
    m = re.search(r'name="csrf" content="([^"]+)"', html)
    assert m, "no csrf meta tag"
    return m.group(1)
