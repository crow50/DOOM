"""Uploads still work with Pillow's ImageMath removed from the image (#291, D-75).

The image build deletes PIL/ImageMath.py and the _imagingmath extension, and the test stage
copies that same venv, so in CI these run without them. They also pass where the module is
present (a developer's machine), because nothing here touches it.
"""

from __future__ import annotations

import io

from PIL import Image
from werkzeug.datastructures import FileStorage

from doom.security.uploads import _process_image, store_upload


def _bytes(image: Image.Image, fmt: str, **kwargs) -> bytes:
    buffer = io.BytesIO()
    image.save(buffer, format=fmt, **kwargs)
    return buffer.getvalue()


def _storage(data: bytes, name: str, content_type: str) -> FileStorage:
    return FileStorage(stream=io.BytesIO(data), filename=name, content_type=content_type)


def _sized(data: bytes) -> tuple[int, int]:
    return Image.open(io.BytesIO(data)).size


class TestTheAcceptedFormats:
    def test_a_jpeg_is_re_encoded_and_thumbnailed(self, tmp_path):
        result = store_upload(
            _storage(_bytes(Image.new("RGB", (400, 300), (10, 120, 200)), "JPEG"), "a.jpg", "image/jpeg"),
            str(tmp_path),
        )
        assert result.kind == "photo" and result.thumbnail_name
        assert (tmp_path / result.stored_name).is_file() and (tmp_path / result.thumbnail_name).is_file()

    def test_a_png_is_re_encoded_and_thumbnailed(self, tmp_path):
        result = store_upload(
            _storage(_bytes(Image.new("RGBA", (200, 200), (255, 0, 0, 128)), "PNG"), "a.png", "image/png"),
            str(tmp_path),
        )
        assert result.kind == "photo" and result.thumbnail_name


class TestTheCrashedAdvisoryInputs:
    """The advisory needs an untrusted mode-I image. Opening, converting and re-encoding one is
    what the upload path does, so these run it."""

    def test_an_exif_rotated_tiff_is_turned_upright_and_re_encoded(self):
        image = Image.new("RGB", (60, 20), (1, 2, 3))
        exif = Image.Exif()
        exif[274] = 6                                       # rotate 90 degrees clockwise
        data = _bytes(image, "TIFF", exif=exif)

        full, thumb, mime, ext = _process_image(data, "image/tiff")

        assert (mime, ext) == ("image/jpeg", ".jpg")
        assert _sized(full) == (20, 60) and _sized(thumb)[0] <= _sized(full)[0]

    def test_a_mode_i_tiff_is_converted_without_ImageMath(self):
        data = _bytes(Image.new("I", (16, 16), 70000), "TIFF")      # 32-bit integer pixels

        full, thumb, mime, ext = _process_image(data, "image/tiff")

        assert mime == "image/jpeg" and _sized(full) == (16, 16) and thumb
