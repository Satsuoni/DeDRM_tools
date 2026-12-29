"""KFX container handling: magic detection and actionable errors."""
import zipfile

import pytest

import k4mobidedrm
import kfxdedrm
from drm_fixtures import build_drmion, drmion_encrypted_page, drmion_plaintext_page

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


GOOD_KEY = b"G" * 16
WRONG_KEY = b"W" * 16
TEXT = b"some book content " * 40
# header 00 5d, which the first-page oracle looks for, and another valid LZMA header
USUAL_PROPS = {"lc": 3, "lp": 0, "pb": 2}
OTHER_PROPS = {"lc": 2, "lp": 1, "pb": 1}


def test_oracle_accepts_only_the_right_key_for_another_lzma_header(tmp_path):
    book = _kfx_zip(tmp_path / "b.kfx-zip", {
        "book.kfx": build_drmion([drmion_encrypted_page(GOOD_KEY, TEXT, OTHER_PROPS)])})
    assert kfxdedrm._key_passes_oracle(GOOD_KEY, book) is True
    assert kfxdedrm._key_passes_oracle(WRONG_KEY, book) is False


def test_oracle_plaintext_component_does_not_vouch_for_a_wrong_key(tmp_path):
    # a PlainText page reads the same whatever the key
    book = _kfx_zip(tmp_path / "b.kfx-zip", {
        "book.kfx": build_drmion([drmion_encrypted_page(GOOD_KEY, TEXT, USUAL_PROPS)]),
        "res.kfx": build_drmion([drmion_plaintext_page(TEXT)])})
    assert kfxdedrm._key_passes_oracle(GOOD_KEY, book) is True
    assert kfxdedrm._key_passes_oracle(WRONG_KEY, book) is False


def test_oracle_lucky_padding_does_not_vouch_for_a_wrong_key(tmp_path):
    # about 1 wrong key in 256 leaves valid padding on a single uncompressed page
    component = build_drmion([drmion_encrypted_page(GOOD_KEY, TEXT)])
    book = _kfx_zip(tmp_path / "b.kfx-zip", {
        "book.kfx": build_drmion([drmion_encrypted_page(GOOD_KEY, TEXT, USUAL_PROPS)]),
        "res.kfx": component})

    def parses(key):
        try:
            kfxdedrm.DrmIon(kfxdedrm.BytesIO(component[8:-8]),
                            lambda _name: kfxdedrm._DerivedKeyVoucher(key)).parse(kfxdedrm.BytesIO())
            return True
        except Exception:
            return False

    lucky = next(key for key in (n.to_bytes(16, "big") for n in range(100000)) if parses(key))
    assert kfxdedrm._key_passes_oracle(lucky, book) is False


# what a decompressed KFX page starts with
CONT_TEXT = b"CONT" + TEXT


@pytest.mark.parametrize("props", [None, OTHER_PROPS], ids=["uncompressed", "compressed"])
def test_oracle_accepts_only_the_right_key_for_a_cont_page(tmp_path, monkeypatch, props):
    # without the DRMION parse, so it is the CONT head that proves the key
    monkeypatch.setattr(kfxdedrm, "_key_opens_drmion", lambda derived, source: False)
    book = _kfx_zip(tmp_path / "b.kfx-zip", {
        "book.kfx": build_drmion([drmion_encrypted_page(GOOD_KEY, CONT_TEXT, props)])})
    assert kfxdedrm._key_passes_oracle(GOOD_KEY, book) is True
    assert kfxdedrm._key_passes_oracle(WRONG_KEY, book) is False


def test_oracle_lucky_padding_on_a_cont_page_does_not_vouch_for_a_wrong_key(tmp_path):
    component = build_drmion([drmion_encrypted_page(GOOD_KEY, CONT_TEXT)])
    book = _kfx_zip(tmp_path / "b.kfx-zip", {"book.kfx": component})

    def parses(key):
        try:
            kfxdedrm.DrmIon(kfxdedrm.BytesIO(component[8:-8]),
                            lambda _name: kfxdedrm._DerivedKeyVoucher(key)).parse(kfxdedrm.BytesIO())
            return True
        except Exception:
            return False

    lucky = next(key for key in (n.to_bytes(16, "big") for n in range(100000)) if parses(key))
    assert kfxdedrm._key_passes_oracle(lucky, book) is False


def test_bare_drmion_kfx_gives_actionable_error(tmp_path):
    kfx = tmp_path / "book.kfx"
    kfx.write_bytes(DRMION_MAGIC + b"\x00" * 16)
    with pytest.raises(k4mobidedrm.DrmException, match="kfx-zip archive containing a DRM voucher"):
        k4mobidedrm.GetDecryptedBook(str(kfx), [], [], [], [])


def test_missing_input_file(tmp_path):
    with pytest.raises(k4mobidedrm.DrmException, match="does not exist"):
        k4mobidedrm.GetDecryptedBook(str(tmp_path / "nope.azw3"), [], [], [], [])
