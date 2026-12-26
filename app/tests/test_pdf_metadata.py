"""A stored PDF carries no author, title, producer details or XMP (CONTROL-14.2.8)."""

from __future__ import annotations

import io

import pytest
from pypdf import PdfReader, PdfWriter
from pypdf.generic import DecodedStreamObject, NameObject
from werkzeug.datastructures import FileStorage

from doom.security import av
from doom.security.uploads import UploadRejected, store_upload

SECRETS = [b"Jane Q. Private", b"Quarterly Acme Plan", b"Microsoft Word", b"jane@example.com", b"/home/jane"]


@pytest.fixture(autouse=True)
def no_scanner(monkeypatch):
    monkeypatch.setattr(av, "scan", lambda *a, **k: None)


def _pdf(pages=2, with_xmp=True, encrypt=False) -> bytes:
    writer = PdfWriter()
    for _ in range(pages):
        writer.add_blank_page(width=200, height=200)
    writer.add_metadata({
        "/Author": "Jane Q. Private", "/Title": "Quarterly Acme Plan",
        "/Creator": "Microsoft Word", "/Producer": "Microsoft Word",
        "/Subject": "jane@example.com", "/Keywords": "/home/jane",
    })
    if with_xmp:
        xmp = DecodedStreamObject()
        xmp.set_data(b"<x:xmpmeta><dc:creator>Jane Q. Private</dc:creator></x:xmpmeta>")
        xmp.update({NameObject("/Type"): NameObject("/Metadata"), NameObject("/Subtype"): NameObject("/XML")})
        writer._root_object[NameObject("/Metadata")] = writer._add_object(xmp)
        writer.pages[0][NameObject("/Metadata")] = writer._add_object(xmp)
    if encrypt:
        writer.encrypt("hunter2")
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _store(data: bytes, tmp_path, name="plan.pdf"):
    return store_upload(FileStorage(io.BytesIO(data), filename=name, content_type="application/pdf"),
                        str(tmp_path))


def test_the_input_really_carries_the_secrets():
    raw = _pdf()
    assert all(secret in raw for secret in SECRETS[:2])


def test_a_stored_pdf_carries_none_of_the_metadata(tmp_path):
    result = _store(_pdf(), tmp_path)
    stored = (tmp_path / result.stored_name).read_bytes()
    for secret in SECRETS:
        assert secret not in stored, secret
    assert b"/Metadata" not in stored and b"/Author" not in stored
    reader = PdfReader(io.BytesIO(stored))
    assert len(reader.pages) == 2
    info = dict(reader.metadata or {})
    assert "/Author" not in info and "/Title" not in info and "/Creator" not in info


def test_the_stored_size_and_hash_are_those_of_what_was_stored(tmp_path):
    result = _store(_pdf(), tmp_path)
    stored = (tmp_path / result.stored_name).read_bytes()
    import hashlib
    assert result.byte_size == len(stored) and result.sha256 == hashlib.sha256(stored).hexdigest()
    assert result.content_type == "application/pdf" and result.kind == "document"


def test_an_encrypted_pdf_is_refused_with_what_to_do(tmp_path):
    with pytest.raises(UploadRejected, match="password"):
        _store(_pdf(encrypt=True), tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("payload", [b"%PDF-1.7\nnot really a pdf", b"%PDF-1.4\n" + b"\x00" * 200, b"%PDF-"])
def test_a_pdf_that_cannot_be_rewritten_is_refused_not_stored_as_received(tmp_path, payload):
    with pytest.raises(UploadRejected):
        _store(payload, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_text_and_markdown_are_stored_as_they_were(tmp_path):
    result = store_upload(FileStorage(io.BytesIO(b"# notes\n"), filename="n.md"), str(tmp_path))
    assert (tmp_path / result.stored_name).read_bytes() == b"# notes\n"
