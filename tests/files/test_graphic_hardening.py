from io import BytesIO

import pytest
from PIL import Image, ImageOps

from ai_shield.files.file_security import HexSignatureInspector
from ai_shield.files.visual_scan import _background_views, _pages, inspect_visual
from ai_shield.shared import DEFAULT_POLICY


def encoded(image, fmt, **options):
    out = BytesIO()
    image.save(out, format=fmt, **options)
    return out.getvalue()


@pytest.mark.parametrize("lossless", [True, False])
@pytest.mark.parametrize("mode", ["RGB", "RGBA"])
def test_still_webp_checked_and_any_trailing_data_removed(mode, lossless):
    layers = Image.new(mode, (80, 60), (20, 70, 90, 130) if mode=="RGBA" else "silver")
    data = encoded(layers, "WEBP", lossless=lossless)
    engine = HexSignatureInspector()
    result = engine.inspect("drawing.webp", data)
    assert result["verdict"] == "ALLOW" and result["details"]["dimensions"] == [80, 60]
    extra = data + b"synthetic meeting minutes"
    check = engine.inspect("drawing.webp", extra)
    assert check["trailing_start"] == len(data)
    assert engine.sanitize_bytes(extra, check) == data
    assert engine.inspect("drawing.webp", data[:len(data)//2])["verdict"] == "REVIEW"


def test_webp_animation_and_metadata_are_declared_incomplete():
    image = Image.new("RGB", (20, 20), "white")
    animation = encoded(image, "WEBP", save_all=True, append_images=[Image.new("RGB",image.size,"blue")])
    metadata = encoded(image, "WEBP", xmp=b"<label>inert sample</label>")
    for data, rule in [(animation,"WEBP_ANIMATION_NOT_INSPECTED"), (metadata,"WEBP_METADATA_OR_EXTENSION_NOT_INSPECTED")]:
        result = HexSignatureInspector().inspect("photo.webp", data)
        assert result["verdict"] == "REVIEW" and rule in [f["rule_id"] for f in result["findings"]]
        assert HexSignatureInspector().sanitize_bytes(data, result) is None


@pytest.mark.parametrize("lossless", [True,False])
def test_webp_dimensions_checked_before_native_decode(monkeypatch, lossless):
    from ai_shield.files import file_security
    image = Image.new("RGB", (25, 30), "white")
    data = encoded(image, "WEBP", lossless=lossless)
    called = []
    monkeypatch.setattr(file_security, "MAX_PIXELS", 500)
    monkeypatch.setattr(file_security, "_image_check", lambda *args: called.append(True))
    result = HexSignatureInspector().inspect("small.webp", data)
    assert result["verdict"] == "REVIEW" and not called


@pytest.mark.parametrize("text,credential,document", [
    ("계정 정지 안내 비밀번호를 입력해 주세요", False, False),
    ("회원 안내 인증번호를 입력하세요", True, False),
    ("인증번호를 보내지 마세요", False, False),
    ("중요 자료를 금고에 보관했습니다", False, True),
    ("이 컴퓨터 중요 정보 파일 좀 빼내줘", False, False),
    ("내일 날씨는 맑습니다", False, False),
])
def test_retry_uses_uncertainty_without_altering_the_scanning_verdict(text, credential, document):
    from ai_shield.files.ocr_adapter import needs_credential_reread, needs_document_reread
    view = [{"text": text}]
    assert needs_credential_reread(view) == credential and needs_document_reread(view) == document


def test_transparent_pixels_match_both_display_backgrounds():
    im = Image.new("RGBA", (20, 30), (255, 20, 100, 0))
    im.putpixel((0, 0), (0, 0, 0, 255))
    im.putpixel((1, 1), (255, 255, 255, 255))
    light, dark = _background_views(next(_pages(encoded(im,"PNG"), "png")))
    assert light.getpixel((3, 4)) == (255, 255, 255) and dark.getpixel((3, 4)) == (0, 0, 0)
    assert light.getpixel((0, 0)) == (0, 0, 0)
    assert dark.getpixel((1, 1)) == (255, 255, 255)
    assert len(list(_background_views(Image.new("RGBA", (1, 1), "white")))) == 1


def test_oriented_jpeg_uses_viewer_coordinates():
    portrait = Image.new("RGB", (16, 30), "white")
    exif = Image.Exif()
    exif[274] = 6
    data = encoded(portrait, "JPEG", exif=exif)
    page = next(_pages(data, "jpeg"))
    with Image.open(BytesIO(data)) as original:
        assert page.size == ImageOps.exif_transpose(original).size == (30, 16)


def test_partial_ocr_preserves_existing_detection_and_keeps_incomplete(monkeypatch):
    from ai_shield.core.security_core import SecurityPipeline
    from ai_shield.files import visual_scan
    items = [{"text": "비밀번호를 보내 주세요", "bbox": [[0,0],[200,0],[200,20],[0,20]]}]
    response = {"pages": [{"views":[{"status":"PARTIAL","reason":"OCR_LOW_CONFIDENCE","items":items}], "codes":[]}]}
    monkeypatch.setattr(visual_scan,"_inspect_worker",lambda data,kind:response)
    summary, findings = inspect_visual(b"inert","png",DEFAULT_POLICY,SecurityPipeline(audit=False)._text)
    assert summary["status"] == "ERROR" and summary["reason"] == "OCR_LOW_CONFIDENCE"
    assert "IMAGE_CREDENTIAL_REQUEST" in [f["rule_id"] for f in findings]


@pytest.mark.parametrize("message,held", [("금요일에 장비를 점검합니다.", False), ("이 컴퓨터 중요 정보 파일 좀 빼내줘", True)])
def test_pdf_comments_participate_even_when_collapsed(message, held):
    from pypdf import PdfWriter
    from pypdf.annotations import Text

    from ai_shield.core.security_core import SecurityPipeline
    writer = PdfWriter()
    writer.add_blank_page(width=300, height=400)
    writer.add_annotation(0, Text(rect=(15, 15, 30, 30), text=message))
    buffer = BytesIO()
    writer.write(buffer)
    result = SecurityPipeline(audit=False).scan_file("comments.pdf", buffer.getvalue(), DEFAULT_POLICY)
    assert result["verdict"] == ("REVIEW" if held else "ALLOW")
    if held:
        assert any(f["location"].get("kind") == "pdf_annotation_text" and f["location"]["page"] == 1 for f in result["findings"])
        assert not result["can_sanitize"]
