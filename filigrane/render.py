"""Rasterise → redact → watermark → rebuild PDF, entirely in memory.

Every output page is one JPEG bitmap on an otherwise empty PDF page: there are
no text objects, fonts, vector paths, annotations or original image streams to
lift out, and the watermark cannot be removed as a layer.
"""

from __future__ import annotations

import io
import math
import re
from dataclasses import dataclass, field
from datetime import date
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageColor, ImageDraw, ImageFont, ImageOps

try:
    import pymupdf
except ImportError:  # PyMuPDF < 1.24.3
    import fitz as pymupdf  # type: ignore[no-redef]

try:
    from pillow_heif import register_heif_opener

    register_heif_opener()
    HEIF_SUPPORTED = True
except ImportError:  # pragma: no cover
    HEIF_SUPPORTED = False

Image.MAX_IMAGE_PIXELS = 120_000_000  # refuse decompression bombs beyond ~2x this

A4_IN = (8.27, 11.69)
MAX_RENDER_PX = 6000  # longest side of a rendered page, whatever its declared size
QUALITY_STEPS = (85, 75, 65, 55, 45, 35)
MIN_EFFECTIVE_DPI = 60

FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
)

KIND_MIME = {"pdf": "application/pdf", "jpeg": "image/jpeg", "png": "image/png", "heic": "image/heic"}


class UnsupportedDocument(Exception):
    pass


@dataclass
class WatermarkStyle:
    opacity: float = 0.30  # 0..1
    font_size: float = 14  # points, so it looks the same at any DPI
    color: str = "#b00020"
    density: float = 1.0  # >1 packs rows and columns tighter
    angle: float = 30  # degrees, counter-clockwise


@dataclass
class Page:
    image: Image.Image  # RGB
    width_pt: float
    height_pt: float

    @property
    def px_per_pt(self) -> float:
        return self.image.width / self.width_pt


@dataclass
class Source:
    data: bytes
    masks: dict[str, list[list[float]]] = field(default_factory=dict)  # page index (str) -> [x0,y0,x1,y1] in 0..1


@dataclass
class OutputOptions:
    dpi: int = 150
    greyscale: bool = False
    max_bytes: int | None = None
    page_numbers: bool = True


@dataclass
class RenderResult:
    pdf: bytes
    pages: int
    quality: int
    effective_dpi: int
    target_met: bool


# -- input --------------------------------------------------------------------------


def sniff(data: bytes) -> str | None:
    head = data[:32]
    if head.startswith(b"%PDF-") or b"%PDF-" in data[:1024]:
        return "pdf"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head[4:8] == b"ftyp" and head[8:12] in (b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1"):
        return "heic"
    return None


def _open_pdf(data: bytes):
    try:
        doc = pymupdf.open(stream=data, filetype="pdf")
    except Exception as exc:  # noqa: BLE001 – MuPDF raises a variety of types
        raise UnsupportedDocument("This PDF could not be read.") from exc
    if doc.needs_pass:
        doc.close()
        raise UnsupportedDocument("Password-protected PDFs are not supported – remove the password first.")
    return doc


def _open_image(data: bytes) -> Image.Image:
    try:
        img = Image.open(io.BytesIO(data), formats=["JPEG", "PNG", "HEIF"] if HEIF_SUPPORTED else ["JPEG", "PNG"])
        img.load()
    except Exception as exc:  # noqa: BLE001
        raise UnsupportedDocument("This image could not be read.") from exc
    img = ImageOps.exif_transpose(img)
    if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
        rgba = img.convert("RGBA")
        flat = Image.new("RGB", rgba.size, "white")
        flat.paste(rgba, mask=rgba.getchannel("A"))
        return flat
    return img.convert("RGB")


def count_pages(data: bytes, max_pages: int) -> tuple[str, int]:
    """Validate an upload and return (kind, page count)."""
    kind = sniff(data)
    if kind is None:
        raise UnsupportedDocument("Unsupported file type – use PDF, JPEG, PNG or HEIC.")
    if kind == "heic" and not HEIF_SUPPORTED:
        raise UnsupportedDocument("HEIC support is not installed.")
    if kind == "pdf":
        doc = _open_pdf(data)
        try:
            n = doc.page_count
        finally:
            doc.close()
        if n == 0:
            raise UnsupportedDocument("This PDF has no pages.")
        if n > max_pages:
            raise UnsupportedDocument(f"This PDF has {n} pages; the limit is {max_pages}.")
        return kind, n
    _open_image(data)
    return kind, 1


def _render_pdf_page(page, dpi: int) -> Page:
    rect = page.rect
    zoom = dpi / 72
    longest = max(rect.width, rect.height) * zoom
    if longest > MAX_RENDER_PX:
        zoom *= MAX_RENDER_PX / longest
    pix = page.get_pixmap(matrix=pymupdf.Matrix(zoom, zoom), colorspace=pymupdf.csRGB, alpha=False, annots=True)
    img = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
    return Page(img, rect.width, rect.height)


def _image_page(data: bytes, dpi: int) -> Page:
    img = _open_image(data)
    box_w, box_h = A4_IN[0] * dpi, A4_IN[1] * dpi
    if img.width > img.height:
        box_w, box_h = box_h, box_w
    scale = min(1.0, box_w / img.width, box_h / img.height)
    if scale < 1.0:
        img = img.resize((max(1, round(img.width * scale)), max(1, round(img.height * scale))), Image.LANCZOS)
    return Page(img, img.width * 72 / dpi, img.height * 72 / dpi)


def load_pages(data: bytes, dpi: int, max_pages: int, only_first: bool = False) -> list[Page]:
    kind = sniff(data)
    if kind == "pdf":
        doc = _open_pdf(data)
        try:
            if doc.page_count > max_pages:
                raise UnsupportedDocument(f"Too many pages ({doc.page_count}); the limit is {max_pages}.")
            indices = range(1 if only_first else doc.page_count)
            return [_render_pdf_page(doc[i], dpi) for i in indices]
        finally:
            doc.close()
    if kind in ("jpeg", "png", "heic"):
        return [_image_page(data, dpi)]
    raise UnsupportedDocument("Unsupported file type – use PDF, JPEG, PNG or HEIC.")


def render_page_preview(data: bytes, index: int, dpi: int = 110) -> bytes:
    """Plain (unwatermarked) render of one page, for the redaction editor."""
    kind = sniff(data)
    if kind == "pdf":
        doc = _open_pdf(data)
        try:
            if not 0 <= index < doc.page_count:
                raise IndexError(index)
            page = _render_pdf_page(doc[index], dpi)
        finally:
            doc.close()
    else:
        if index != 0:
            raise IndexError(index)
        page = _image_page(data, dpi)
    return _jpeg(page.image, 80)


# -- processing ---------------------------------------------------------------------


def apply_masks(page: Page, rects: list[list[float]]) -> None:
    w, h = page.image.size
    draw = ImageDraw.Draw(page.image)
    for rect in rects:
        x0, y0, x1, y1 = (min(max(float(v), 0.0), 1.0) for v in rect)
        x0, x1 = sorted((x0, x1))
        y0, y1 = sorted((y0, y1))
        draw.rectangle((math.floor(x0 * w), math.floor(y0 * h), math.ceil(x1 * w), math.ceil(y1 * h)), fill="black")


@lru_cache(maxsize=32)
def get_font(size_px: int, font_path: str | None = None) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for path in (font_path, *FONT_CANDIDATES):
        if path and Path(path).is_file():
            return ImageFont.truetype(path, size_px)
    return ImageFont.load_default(size=size_px)


def parse_colour(value: str, fallback: str = "#b00020") -> tuple[int, int, int]:
    try:
        rgb = ImageColor.getrgb(value)
    except (ValueError, TypeError):
        rgb = ImageColor.getrgb(fallback)
    return tuple(rgb[:3])  # type: ignore[return-value]


def apply_watermark(page: Page, text: str, style: WatermarkStyle, font_path: str | None = None) -> None:
    """Tile `text` diagonally across the whole page in staggered rows."""
    img = page.image
    w, h = img.size
    font_px = max(6, round(style.font_size * page.px_per_pt))
    font = get_font(font_px, font_path)
    left, top, right, bottom = ImageDraw.Draw(Image.new("L", (1, 1))).textbbox((0, 0), text, font=font)
    tw, th = max(1, right - left), max(1, bottom - top)

    density = min(max(style.density, 0.3), 4.0)
    step_x = tw + max(font_px, int(font_px * 2.5 / density))
    step_y = max(th + 2, int(th * 3.0 / density))

    # Draw on a square big enough to cover the page at any rotation, rotate, crop the centre.
    side = int(math.hypot(w, h)) + 2 * step_x
    layer = Image.new("L", (side, side), 0)
    draw = ImageDraw.Draw(layer)
    for row, y in enumerate(range(-step_y, side + step_y, step_y)):
        offset = (step_x // 2) if row % 2 else 0
        for x in range(-step_x + offset, side + step_x, step_x):
            draw.text((x - left, y - top), text, font=font, fill=255)
    layer = layer.rotate(style.angle, resample=Image.BICUBIC)
    cx, cy = (side - w) // 2, (side - h) // 2
    layer = layer.crop((cx, cy, cx + w, cy + h))

    opacity = min(max(style.opacity, 0.0), 1.0)
    alpha = layer.point([round(v * opacity) for v in range(256)])
    img.paste(Image.new("RGB", (w, h), parse_colour(style.color)), (0, 0), alpha)


def draw_footer(page: Page, label: str, font_path: str | None = None) -> None:
    img = page.image
    font = get_font(max(8, round(8 * page.px_per_pt)), font_path)
    draw = ImageDraw.Draw(img)
    left, top, right, bottom = draw.textbbox((0, 0), label, font=font)
    pad = max(3, (bottom - top) // 3)
    x = img.width - (right - left) - 4 * pad
    y = img.height - (bottom - top) - 3 * pad
    draw.rectangle((x - pad, y - pad, x + (right - left) + pad, y + (bottom - top) + pad), fill="white")
    draw.text((x - left, y - top), label, font=font, fill=(60, 60, 60))


# -- output -------------------------------------------------------------------------


def _jpeg(img: Image.Image, quality: int) -> bytes:
    buf = io.BytesIO()
    # No exif/icc/comment arguments → nothing but pixels (and a bare JFIF header).
    img.save(buf, "JPEG", quality=quality, optimize=True)
    return buf.getvalue()


def _encode_pdf(pages: list[Page], quality: int, scale: float, greyscale: bool) -> bytes:
    out = pymupdf.open()
    try:
        for p in pages:
            im = p.image
            if scale < 1.0:
                im = im.resize((max(1, round(im.width * scale)), max(1, round(im.height * scale))), Image.LANCZOS)
            if greyscale:
                im = im.convert("L")
            pdf_page = out.new_page(width=p.width_pt, height=p.height_pt)
            pdf_page.insert_image(pdf_page.rect, stream=_jpeg(im, quality))
        out.set_metadata({})
        out.del_xml_metadata()
        # MuPDF adds its own /Info <</Producer(...)>> to new documents (in the catalog and/or
        # trailer, depending on version). Drop the key wherever it is, whatever it says.
        out.xref_set_key(out.pdf_catalog(), "Info", "null")
        out.xref_set_key(-1, "Info", "null")
        pdf = blank_header_comments(out.tobytes(garbage=4, deflate=True, clean=True))
    finally:
        out.close()
    assert_clean(pdf)
    return pdf


_FIRST_OBJECT = re.compile(rb"\d+\s+\d+\s+obj\b")


def blank_header_comments(pdf: bytes) -> bytes:
    """Blank every comment between the %PDF-x.y line and the first object (writers put
    '% Written by <library> <version>' there), keeping the binary-marker line that the
    spec recommends. Same-length padding, so xref byte offsets stay valid."""
    m = _FIRST_OBJECT.search(pdf, 0, 4096)
    end = m.start() if m else 0
    lines = pdf[:end].split(b"\n")
    for i, line in enumerate(lines):
        if i == 0 or not line.startswith(b"%"):
            continue  # line 0 is the %PDF-x.y header
        body = line[1:].rstrip(b"\r")
        if body and all(b >= 128 for b in body):
            continue  # binary marker, e.g. %âãÏÓ
        lines[i] = b"%" + b" " * (len(line) - 1)
    return b"\n".join(lines) + pdf[end:]


class MetadataLeak(RuntimeError):
    pass


def assert_clean(pdf: bytes) -> None:
    """Fail closed: refuse to hand out a file that still identifies its producer or carries
    metadata, e.g. if a future PyMuPDF/MuPDF writes it somewhere new."""
    doc = pymupdf.open(stream=pdf, filetype="pdf")
    try:
        leaked = {k: v for k, v in doc.metadata.items() if v and k not in ("format", "encryption")}
        if doc.get_xml_metadata():
            leaked["xmp"] = "present"
        for xref, where in ((-1, "trailer"), (doc.pdf_catalog(), "catalog")):
            kind, value = doc.xref_get_key(xref, "Info")
            if kind != "null":
                leaked[f"{where}/Info"] = value
    finally:
        doc.close()
    header = pdf[: (m.start() if (m := _FIRST_OBJECT.search(pdf, 0, 4096)) else 0)]
    if re.search(rb"%[^\r\n]*[A-Za-z]{3}", header[len(b"%PDF-1.7"):]):
        leaked["header comment"] = "present"
    if b"/Producer" in pdf or b"/Creator" in pdf:
        leaked["producer/creator key"] = "present"
    if leaked:
        raise MetadataLeak(f"output still carries metadata: {sorted(leaked)}")


def build_pages(sources: list[Source], text: str, style: WatermarkStyle, opts: OutputOptions,
                issue_id: str, max_pages: int, font_path: str | None = None, only_first: bool = False) -> list[Page]:
    pages: list[Page] = []
    for src in sources:
        loaded = load_pages(src.data, opts.dpi, max_pages, only_first=only_first)
        for i, page in enumerate(loaded):
            if rects := src.masks.get(str(i)):
                apply_masks(page, rects)
        pages.extend(loaded)
        if len(pages) > max_pages:
            raise UnsupportedDocument(f"Too many pages in total; the limit is {max_pages}.")
        if only_first and pages:
            break
    total = len(pages)
    for n, page in enumerate(pages, start=1):
        apply_watermark(page, text, style, font_path)
        if opts.page_numbers and total > 1 and not only_first:
            draw_footer(page, f"{n} / {total}  ·  #{issue_id}", font_path)
    return pages


def render_output(sources: list[Source], text: str, style: WatermarkStyle, opts: OutputOptions,
                  issue_id: str, max_pages: int, font_path: str | None = None) -> RenderResult:
    pages = build_pages(sources, text, style, opts, issue_id, max_pages, font_path)
    if not opts.max_bytes:
        pdf = _encode_pdf(pages, QUALITY_STEPS[0], 1.0, opts.greyscale)
        return RenderResult(pdf, len(pages), QUALITY_STEPS[0], opts.dpi, True)

    scale = 1.0
    best: RenderResult | None = None
    while True:
        for q in QUALITY_STEPS:
            pdf = _encode_pdf(pages, q, scale, opts.greyscale)
            result = RenderResult(pdf, len(pages), q, round(opts.dpi * scale), len(pdf) <= opts.max_bytes)
            if result.target_met:
                return result
            if best is None or len(pdf) < len(best.pdf):
                best = result
        scale *= 0.8
        if opts.dpi * scale < MIN_EFFECTIVE_DPI:
            return best  # smallest we could do; caller reports the target was missed


def render_preview(source: Source, text: str, style: WatermarkStyle, greyscale: bool,
                   max_pages: int, font_path: str | None = None, dpi: int = 100) -> bytes:
    opts = OutputOptions(dpi=dpi, greyscale=greyscale, page_numbers=False)
    page = build_pages([source], text, style, opts, "", max_pages, font_path, only_first=True)[0]
    img = page.image.convert("L") if greyscale else page.image
    return _jpeg(img, 75)


# -- watermark text -----------------------------------------------------------------

UNTIL = {"en": " – valid until {d}", "fr": " – valable jusqu'au {d}"}
_PLACEHOLDER = re.compile(r"\{(\w+)\}")


def format_date(d: date) -> str:
    return d.strftime("%d/%m/%Y")


def watermark_text(template: str, *, recipient: str, purpose: str, issued: date,
                   valid_until: date | None, issue_id: str, lang: str = "en") -> str:
    until = UNTIL.get(lang, UNTIL["en"]).format(d=format_date(valid_until)) if valid_until else ""
    values = {
        "recipient": recipient,
        "purpose": purpose,
        "date": format_date(issued),
        "valid_until": format_date(valid_until) if valid_until else "",
        "until": until,
        "id": issue_id,
    }
    # Plain substitution (not str.format) so templates cannot reach object attributes.
    text = _PLACEHOLDER.sub(lambda m: values.get(m.group(1), m.group(0)), template)
    text = " ".join(text.split())
    if issue_id and issue_id not in text:
        text += f" – #{issue_id}"
    return text
