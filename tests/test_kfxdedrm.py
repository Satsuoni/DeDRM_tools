"""KFX container handling: magic detection and actionable errors."""
import zipfile

import pytest

import k4mobidedrm
import kfxdedrm

DRMION_MAGIC = b"\xeaDRMION\xee"


def _kfx_zip(path, members):
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return str(path)


def test_kfx_zip_without_drmion_is_left_alone(tmp_path):
    book = kfxdedrm.KFXZipBook(_kfx_zip(tmp_path / "b.kfx-zip", {"a.kfx": b"plain", "b.res": b"x"}))
    book.processBook([])
    assert book.decrypted == {}
    out = tmp_path / "out.kfx-zip"
    book.getFile(str(out))
    assert out.read_bytes() == (tmp_path / "b.kfx-zip").read_bytes()
    assert book.getBookType() == "KFX-ZIP" and book.getBookExtension() == ".kfx-zip"
    assert book.getBookTitle() == "b"


def test_kfx_zip_with_drmion_but_no_voucher_raises(tmp_path):
    book = kfxdedrm.KFXZipBook(_kfx_zip(tmp_path / "b.kfx-zip", {"book.kfx": DRMION_MAGIC + b"\x00" * 32}))
    with pytest.raises(Exception, match="without a DRM voucher"):
        book.processBook(["B0123456789ABCDE"])


def test_kfx_zip_with_voucher_but_no_key_raises_actionable_error(tmp_path, monkeypatch):
    # a synthetic voucher: only what _voucher_document() looks for, and no key comes of it
    monkeypatch.setattr(kfxdedrm.KFXZipBook, "_derive_voucher",
                        lambda self, data, totalpids: (None, None))
    book = kfxdedrm.KFXZipBook(_kfx_zip(tmp_path / "b.kfx-zip", {
        "book.kfx": DRMION_MAGIC + b"\x00" * 32,
        "voucher": kfxdedrm.VOUCHER_MAGIC + b"ProtectedData",
    }))
    with pytest.raises(Exception, match="could not be derived") as excinfo:
        book.processBook([])
    assert "without a DRM voucher" not in str(excinfo.value)
    assert excinfo.value.__cause__ is not None


def test_oracle_falls_back_to_drmion_check(tmp_path, monkeypatch):
    import kfx_stages

    key = b"K" * 16
    monkeypatch.setattr(kfx_stages, "verify_page",
                        lambda source, derived: {"verdict": "REJECTED"})
    monkeypatch.setattr(kfxdedrm, "_key_opens_drmion",
                        lambda derived, source: True)
    assert kfxdedrm._key_passes_oracle(key, tmp_path) is True

    monkeypatch.setattr(kfxdedrm, "_key_opens_drmion",
                        lambda derived, source: False)
    assert kfxdedrm._key_passes_oracle(key, tmp_path) is False


def test_bare_drmion_kfx_gives_actionable_error(tmp_path):
    kfx = tmp_path / "book.kfx"
    kfx.write_bytes(DRMION_MAGIC + b"\x00" * 16)
    with pytest.raises(k4mobidedrm.DrmException, match="kfx-zip archive containing a DRM voucher"):
        k4mobidedrm.GetDecryptedBook(str(kfx), [], [], [], [])


def test_missing_input_file(tmp_path):
    with pytest.raises(k4mobidedrm.DrmException, match="does not exist"):
        k4mobidedrm.GetDecryptedBook(str(tmp_path / "nope.azw3"), [], [], [], [])
