import gc
import warnings
import zipfile

import pytest

from standalone import remove_drm


@pytest.mark.parametrize("content, expected", [
    (b"%PDF-1.4\n", "PDF"),
    (b"just some unknown bytes", None),
])
def test_determine_file_type_from_header(tmp_path, content, expected):
    path = tmp_path / "input.bin"
    path.write_bytes(content)
    assert remove_drm.determine_file_type(str(path)) == expected


def make_plain_zip(tmp_path):
    path = tmp_path / "input.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("a.txt", "hello")
    return str(path)


def test_determine_file_type_plain_zip(tmp_path):
    assert remove_drm.determine_file_type(make_plain_zip(tmp_path)) == "ZIP"


def test_determine_file_type_kfx_zip(tmp_path):
    path = tmp_path / "input.kfx-zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("metadata.kfx", b"plain")
        archive.writestr("book.kfx", b"\xeaDRMION\xee" + b"\x00" * 16)
    assert remove_drm.determine_file_type(str(path)) == "KFX-ZIP"


def test_determine_file_type_closes_its_own_handles(tmp_path, monkeypatch):
    # Stub the helpers from other modules: only this function's handles count.
    import ineptepub
    import lcpdedrm
    monkeypatch.setattr(lcpdedrm, "isLCPbook", lambda path: False)
    monkeypatch.setattr(ineptepub, "adeptBook", lambda path: False)
    path = make_plain_zip(tmp_path)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        assert remove_drm.determine_file_type(path) == "ZIP"
        gc.collect()
    assert [w for w in caught if issubclass(w.category, ResourceWarning)] == []
