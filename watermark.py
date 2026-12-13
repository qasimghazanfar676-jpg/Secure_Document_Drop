"""Visible and hidden document watermark (Person 2).

Public interface (fixed by the Week 2 contract, unchanged in Week 3):
    apply_watermark(data: bytes, mime: str, info: dict) -> (bytes, str)

Returns watermarked PNG bytes and "image/png". Required info keys, all str:
    purpose, recipient, link_public_id, viewed_at, ip

Accepted input: image/png, image/jpeg and application/pdf. For a PDF only the FIRST
page is rendered (single-PNG contract, proposed scope). The PDF renderer is pypdfium2,
which is pending Person 1's approval and a requirements.txt entry.

Rules this module follows:
    * everything happens in memory; nothing is written to disk
    * the input bytes are never modified and never returned
    * any failure raises WatermarkError; there is no fallback to unwatermarked output
    * the visible text includes purpose, recipient, public link ID, UTC viewing time
      and the viewer IP. The IP is a connection address, not a verified identity.
      Only those five info keys are read, so a raw token or original filename passed
      by mistake can never reach the output.
    * images whose shorter side is under 64 px are enlarged (shorter side 256 px) so the
      watermark stays readable; the size limits still apply to the enlarged result
    * the output is re-encoded from pixels, so no EXIF or other metadata is carried over
    * Week 3: after the visible stamp and before the final PNG encoding, a hidden mark
      (stego.py) carries {"v":1,"link":<public id>,"recipient":<recipient>}. It never
      contains the IP address, a token, a password, a key or a filename. If the hidden mark
      cannot be embedded the call raises WatermarkError; there is no fallback to output
      without the mark. The mark survives only lossless copies of the PNG (see stego.py).
"""

import io
import math
import re
import threading
import unicodedata

from PIL import Image, ImageDraw, ImageFont, ImageOps

import stego

REQUIRED_INFO_KEYS = ("purpose", "recipient", "link_public_id", "viewed_at", "ip")

MAX_INPUT_BYTES = 6 * 1024 * 1024       # the request limit; real files are capped at 5 MiB earlier
MAX_PIXELS = 25_000_000                 # same ceiling as validation.py
MAX_DIMENSION = 10_000                  # longest side, in pixels
MIN_DIMENSION = 64                      # a shorter side below this is enlarged first
UPSCALED_SHORT_SIDE = 256               # ... until its shorter side is this many pixels
MAX_PDF_PAGE_POINTS = 14_400            # 200 inches
PDF_RENDER_DPI = 150
MAX_PDF_RENDER_PIXELS = 8_000_000
MAX_TILES = 400

_FIELD_LIMITS = {
    "purpose": 60,
    "recipient": 60,
    "link_public_id": 32,
    "viewed_at": 32,
    "ip": 45,
}
_ALLOWED_MIMES = ("image/png", "image/jpeg", "application/pdf")
_PIL_FORMAT = {"image/png": "PNG", "image/jpeg": "JPEG"}
_BIDI_AND_FORMAT = {"Cf", "Cc", "Cs", "Co", "Cn", "Zl", "Zp"}

# PDFium is not thread-safe and Flask's development server is threaded.
_PDFIUM_LOCK = threading.Lock()


class WatermarkError(ValueError):
    """The document could not be watermarked. Messages never contain user data."""


def _clean_field(name, value):
    if not isinstance(value, str):
        raise WatermarkError(f"info[{name!r}] must be a string")
    text = unicodedata.normalize("NFKC", value)
    text = "".join(" " if unicodedata.category(c) in _BIDI_AND_FORMAT else c for c in text)
    text = " ".join(text.split())
    if not text:
        raise WatermarkError(f"info[{name!r}] must not be empty")
    limit = _FIELD_LIMITS[name]
    if len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return text


def _watermark_lines(info):
    """The sanitized visible text lines tiled across the document."""
    if not isinstance(info, dict):
        raise WatermarkError("info must be a dict")
    missing = [key for key in REQUIRED_INFO_KEYS if key not in info]
    if missing:
        raise WatermarkError("info is missing required keys")
    clean = {name: _clean_field(name, info[name]) for name in _FIELD_LIMITS}
    return [
        f"FOR {clean['purpose'].upper()} ONLY",
        f"Issued to: {clean['recipient']}",
        f"Link #{clean['link_public_id']}",
        f"Viewed (UTC): {clean['viewed_at']}",
        f"Viewer IP: {clean['ip']}",
    ]


def _open_image(data, mime):
    """Open and fully decode an image, enforcing format and size limits first."""
    try:
        image = Image.open(io.BytesIO(data), formats=[_PIL_FORMAT[mime]])
        width, height = image.size  # header only: nothing is decoded yet
        if (
            width > MAX_DIMENSION or height > MAX_DIMENSION
            or width * height > MAX_PIXELS
        ):
            raise WatermarkError("image dimensions are outside the allowed range")
        image.load()
        image = ImageOps.exif_transpose(image)
        return _ensure_min_size(_flatten(image))
    except WatermarkError:
        raise
    except Exception as exc:  # corrupt data, truncated file, bomb warnings, ...
        raise WatermarkError("image could not be decoded") from exc


def _flatten(image):
    """RGB copy on a white background, so transparent areas cannot hide the watermark."""
    if image.mode in ("RGBA", "LA", "PA") or "transparency" in image.info:
        rgba = image.convert("RGBA")
        canvas = Image.new("RGB", rgba.size, (255, 255, 255))
        canvas.paste(rgba, mask=rgba.getchannel("A"))
        return canvas
    if image.mode in ("I;16", "I;16L", "I;16B", "I"):
        image = image.point(lambda v: v / 256).convert("L")
    return image.convert("RGB")


def _ensure_min_size(image):
    """Enlarge a very small image so the watermark stays readable, within the size limits."""
    width, height = image.size
    if min(width, height) >= MIN_DIMENSION:
        return image
    scale = UPSCALED_SHORT_SIDE / min(width, height)
    size = (max(1, round(width * scale)), max(1, round(height * scale)))
    if max(size) > MAX_DIMENSION or size[0] * size[1] > MAX_PIXELS:
        raise WatermarkError("image dimensions are outside the allowed range")
    return image.resize(size, Image.Resampling.BICUBIC)


def _render_pdf_first_page(data):
    try:
        import pypdfium2 as pdfium
    except ImportError as exc:
        raise WatermarkError("PDF renderer (pypdfium2) is not installed") from exc
    try:
        with _PDFIUM_LOCK:
            pdf = pdfium.PdfDocument(data)
            try:
                if len(pdf) < 1:
                    raise WatermarkError("PDF has no pages")
                page = pdf[0]
                try:
                    width_pt, height_pt = page.get_size()
                    if not (
                        math.isfinite(width_pt) and math.isfinite(height_pt)
                        and 0 < width_pt <= MAX_PDF_PAGE_POINTS
                        and 0 < height_pt <= MAX_PDF_PAGE_POINTS
                    ):
                        raise WatermarkError("PDF page size is outside the allowed range")
                    scale = min(
                        PDF_RENDER_DPI / 72.0,
                        math.sqrt(MAX_PDF_RENDER_PIXELS / (width_pt * height_pt)),
                        MAX_DIMENSION / max(width_pt, height_pt),
                    )
                    bitmap = page.render(scale=scale, may_draw_forms=False)
                    image = bitmap.to_pil()
                    image.load()
                finally:
                    page.close()
            finally:
                pdf.close()
    except WatermarkError:
        raise
    except Exception as exc:
        raise WatermarkError("PDF could not be rendered") from exc
    width, height = image.size
    if width * height > MAX_PIXELS:
        raise WatermarkError("rendered PDF page is outside the allowed range")
    return _ensure_min_size(_flatten(image))


def _make_tile(lines, font_px):
    """Rotated text tiles: (halo mask, text mask), both mode 'L'."""
    font = ImageFont.load_default(size=font_px)
    stroke = max(1, font_px // 12)
    line_height = int(font_px * 1.3)
    probe = ImageDraw.Draw(Image.new("L", (1, 1)))
    width = max(probe.textbbox((0, 0), line, font=font, stroke_width=stroke)[2] for line in lines)
    pad = stroke * 2 + 2
    size = (width + 2 * pad, line_height * len(lines) + 2 * pad)
    halo, text = Image.new("L", size, 0), Image.new("L", size, 0)
    halo_draw, text_draw = ImageDraw.Draw(halo), ImageDraw.Draw(text)
    for index, line in enumerate(lines):
        position = (pad, pad + index * line_height)
        halo_draw.text(position, line, font=font, fill=255, stroke_width=stroke, stroke_fill=255)
        text_draw.text(position, line, font=font, fill=255)
    halo = halo.rotate(30, resample=Image.Resampling.BICUBIC, expand=True)
    text = text.rotate(30, resample=Image.Resampling.BICUBIC, expand=True)
    text = text.point(lambda v: int(v * 0.7))  # text stays slightly see-through
    return halo, text


def _fit_font_px(lines, short_side):
    """Largest font (up to a cap) whose widest line fits in about 85% of the short side."""
    px = max(8, min(56, short_side // 30))
    probe = ImageDraw.Draw(Image.new("L", (1, 1)))
    while px > 8:
        font = ImageFont.load_default(size=px)
        if max(probe.textlength(line, font=font) for line in lines) <= short_side * 0.85:
            break
        px -= 2
    return px


def _stamp(image, lines):
    width, height = image.size
    halo_tile, text_tile = _make_tile(lines, _fit_font_px(lines, min(width, height)))
    tile_w, tile_h = text_tile.size
    step_x, step_y = int(tile_w * 0.95), int(tile_h * 0.95)
    rows = height // step_y + 3
    cols = width // step_x + 3
    if rows * cols > MAX_TILES:
        raise WatermarkError("watermark tiling exceeds the resource limit")
    halo_mask, text_mask = Image.new("L", image.size, 0), Image.new("L", image.size, 0)
    text_top = text_tile.getbbox()[1]
    for row in range(-1, rows - 1):
        shift = (step_x // 2) if row % 2 else 0
        for col in range(-1, cols - 1):
            position = (col * step_x + shift, row * step_y - text_top)
            halo_mask.paste(halo_tile, position, halo_tile)
            text_mask.paste(text_tile, position, text_tile)
    image.paste((255, 255, 255), mask=halo_mask)
    image.paste((120, 0, 0), mask=text_mask)
    return image


def apply_watermark(data, mime, info):
    """Return (watermarked PNG bytes, "image/png"). Raises WatermarkError on any failure."""
    if not isinstance(data, bytes):
        raise WatermarkError("data must be bytes")
    if not data or len(data) > MAX_INPUT_BYTES:
        raise WatermarkError("data size is outside the allowed range")
    if mime not in _ALLOWED_MIMES:
        raise WatermarkError("unsupported document type")
    lines = _watermark_lines(info)
    try:  # validated before any expensive rendering; messages carry no user data
        payload = stego.build_trace_payload(info["link_public_id"], info["recipient"])
    except stego.StegoError as exc:
        raise WatermarkError("hidden watermark data is invalid") from exc

    image = _render_pdf_first_page(data) if mime == "application/pdf" else _open_image(data, mime)
    try:
        output = io.BytesIO()
        stamped = _stamp(image, lines)
        stego.embed(stamped, payload).save(output, format="PNG")  # after the visible stamp
    except WatermarkError:
        raise
    except stego.StegoError as exc:
        raise WatermarkError("hidden watermark could not be embedded") from exc
    except Exception as exc:
        raise WatermarkError("watermark could not be applied") from exc
    return output.getvalue(), "image/png"