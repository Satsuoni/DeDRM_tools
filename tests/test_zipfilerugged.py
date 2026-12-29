"""zipfilerugged.ZipFile: reading from a file-like object."""
import io
import zipfile

import zipfilerugged


def test_read_from_file_object():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("stored.txt", b"stored", compress_type=zipfile.ZIP_STORED)
        zf.writestr("deflated.txt", b"deflated " * 100, compress_type=zipfile.ZIP_DEFLATED)

    with zipfilerugged.ZipFile(buf) as zf:
        assert zf.namelist() == [b"stored.txt", b"deflated.txt"]
        assert zf.read(b"stored.txt") == b"stored"
        assert zf.read(b"deflated.txt") == b"deflated " * 100
