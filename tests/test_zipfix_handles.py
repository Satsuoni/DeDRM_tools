"""zipfix.repairBook must not leave files open when a member is rejected."""
import gc
import warnings
import zipfile

import zipfix


def test_repair_book_closes_files_when_header_names_differ(tmp_path):
    # the case the fallback exists for: open() rejects the member after opening the file
    src, dst = tmp_path / "in.epub", tmp_path / "out.epub"
    with zipfile.ZipFile(src, "w") as zf:
        zf.writestr("mimetype", b"application/epub+zip")
        zf.writestr("OEBPS/stored.bin", bytes(range(256)))
    # the first occurrence is the local header, the second the central directory
    src.write_bytes(src.read_bytes().replace(b"OEBPS/stored.bin", b"OEBPS/STORED.bin", 1))

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        assert zipfix.repairBook(str(src), str(dst)) == 0
        gc.collect()
    assert [w for w in caught if issubclass(w.category, ResourceWarning)] == []
    with zipfile.ZipFile(dst) as zf:
        assert zf.read("OEBPS/STORED.bin") == bytes(range(256))
