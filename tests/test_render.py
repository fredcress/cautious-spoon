import io
from datetime import date

from PIL import Image, ImageChops

from filigrane import render

from .conftest import MARKER, make_jpeg, make_noisy_png, make_pdf, pymupdf

RED = render.WatermarkStyle(opacity=0.5, font_size=12, color="#ff0000", density=1.0, angle=30)
TEXT = "For Acme Lettings – Rental application – 28/11/2026 – #K7Q2"


def _render(sources, style=RED, **opts):
    return render.render_output(sources, TEXT, style, render.OutputOptions(**opts), "K7Q2", max_pages=40)


def _page_images(pdf: bytes, dpi: int = 50):
    doc = pymupdf.open(stream=pdf, filetype="pdf")
    try:
        for page in doc:
            pix = page.get_pixmap(dpi=dpi, colorspace=pymupdf.csRGB, alpha=False)
            yield Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
    finally:
        doc.close()


def _has_red(img: Image.Image) -> bool:
    r, g, _ = img.split()
    return ImageChops.subtract(r, g).getextrema()[1] > 60


def test_watermark_on_every_page_and_everywhere():
    result = _render([render.Source(make_pdf(pages=3)), render.Source(make_jpeg())])
    assert result.pages == 4
    for img in _page_images(result.pdf):
        w, h = img.size
        # Every cell of a 4x4 grid must carry watermark ink, so no region (photo, MRZ…) escapes.
        for gx in range(4):
            for gy in range(4):
                cell = img.crop((gx * w // 4, gy * h // 4, (gx + 1) * w // 4, (gy + 1) * h // 4))
                assert _has_red(cell), f"no watermark in cell {gx},{gy}"


def test_output_has_no_text_fonts_or_original_images():
    src = make_pdf(pages=2)
    result = _render([render.Source(src)])
    doc = pymupdf.open(stream=result.pdf, filetype="pdf")
    try:
        assert doc.page_count == 2
        assert doc.embfile_count() == 0
        for page in doc:
            assert page.get_text("text").strip() == ""
            assert page.get_fonts() == []
            assert list(page.annots()) == []
            assert page.get_links() == []
            images = page.get_images(full=True)
            assert len(images) == 1, "exactly one flattened bitmap per page"
            info = doc.extract_image(images[0][0])
            assert info["ext"] in ("jpeg", "jpg")
            assert info["width"] > 1000  # the full-page raster, not the 120x160 embedded photo
            assert not Image.open(io.BytesIO(info["image"])).getexif()
    finally:
        doc.close()
    assert MARKER.encode() not in result.pdf


def test_metadata_stripped():
    result = _render([render.Source(make_pdf()), render.Source(make_jpeg())])
    doc = pymupdf.open(stream=result.pdf, filetype="pdf")
    try:
        meta = doc.metadata
        for key in ("title", "author", "subject", "keywords", "creator", "producer", "creationDate", "modDate"):
            assert not meta.get(key), f"{key}={meta.get(key)!r}"
        assert not doc.get_xml_metadata()
    finally:
        doc.close()
    for needle in (b"SecretProducer", b"Secret-Author", b"SecretCam", MARKER.encode(), b"/Producer", b"/Author", b"Exif", b"MuPDF"):
        assert needle not in result.pdf, needle


def test_header_comment_blanking_is_generic():
    body = b"1 0 obj\n<</Type/Catalog>>\nendobj\n"
    for writer in (b"% Written by MuPDF 1.28.2", b"% Written by MuPDF 2.0.0rc1", b"%Created by SomeLib v9"):
        pdf = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + writer + b"\n\n" + body
        out = render.blank_header_comments(pdf)
        assert len(out) == len(pdf)  # xref offsets unchanged
        assert out.startswith(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")  # header + binary marker kept
        assert writer[2:] not in out and out.endswith(body)


def test_assert_clean_rejects_raw_mupdf_output():
    import pytest

    doc = pymupdf.open()
    doc.new_page()
    raw = doc.tobytes()
    doc.close()
    with pytest.raises(render.MetadataLeak):
        render.assert_clean(raw)


def test_masks_remove_content():
    # The blue photo sits at x 400–520, y 80–240 on a 595x842 page.
    masks = {"0": [[400 / 595, 80 / 842, 520 / 595, 240 / 842]]}
    plain = next(_page_images(_render([render.Source(make_pdf(1))]).pdf, dpi=72))
    masked = next(_page_images(_render([render.Source(make_pdf(1), masks)]).pdf, dpi=72))
    box = (410, 90, 510, 230)

    def blue(img):
        r, _, b = img.crop(box).split()
        return ImageChops.subtract(b, r).getextrema()[1]

    assert blue(plain) > 100
    assert blue(masked) < 40


def test_target_size_and_greyscale():
    src = render.Source(make_noisy_png())
    big = _render([src])
    limit = len(big.pdf) // 3
    small = _render([src], max_bytes=limit)
    assert small.target_met and len(small.pdf) <= limit
    grey = _render([render.Source(make_jpeg())], greyscale=True)
    doc = pymupdf.open(stream=grey.pdf, filetype="pdf")
    try:
        xref = doc[0].get_images(full=True)[0][0]
        assert doc.extract_image(xref)["colorspace"] == 1
    finally:
        doc.close()


def test_bundle_page_count_and_sniffing():
    assert render.count_pages(make_pdf(3), 40) == ("pdf", 3)
    assert render.count_pages(make_jpeg(), 40) == ("jpeg", 1)
    try:
        render.count_pages(b"MZ\x90\x00not a document", 40)
    except render.UnsupportedDocument:
        pass
    else:
        raise AssertionError("expected UnsupportedDocument")


def test_watermark_text_templates():
    t = render.watermark_text("Pour {recipient} – {purpose} – {date}{until} – #{id}", recipient="Agence X",
                              purpose="Location", issued=date(2026, 11, 28), valid_until=date(2026, 12, 31),
                              issue_id="K7Q2", lang="fr")
    assert t == "Pour Agence X – Location – 28/11/2026 – valable jusqu'au 31/12/2026 – #K7Q2"
    t = render.watermark_text("For {recipient} {recipient.__class__}", recipient="A", purpose="p",
                              issued=date(2026, 1, 1), valid_until=None, issue_id="ZZ99")
    assert "__class__" in t and "<class" not in t and t.endswith("#ZZ99")
