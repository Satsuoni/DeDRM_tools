"""Regression coverage for large uncompressed KFX DRMION components."""
import zipfile

from Cryptodome.Cipher import AES

import kfx_page_validation
from DeDRM_plugin.kfx_stages import _ion


# Binary Ion encoding is kept in the fixture so the test exercises the public
# validator rather than a production fixture helper or a mocked module.
def _varuint(value):
    groups = [value & 0x7F]
    value >>= 7
    while value:
        groups.append(value & 0x7F)
        value >>= 7
    groups.reverse()
    groups[-1] |= 0x80
    return bytes(groups)


def _blob(data):
    if len(data) < 14:
        return bytes([(0xA << 4) | len(data)]) + data
    return b"\xAE" + _varuint(len(data)) + data


def _struct(fields):
    body = b"".join(_varuint(sid) + value for sid, value in fields)
    if len(body) < 14:
        return bytes([(0xD << 4) | len(body)]) + body
    return b"\xDE" + _varuint(len(body)) + body


def _annotated(annotations, payload):
    sequence = b"".join(_varuint(sid) for sid in annotations)
    inner = _varuint(len(sequence)) + sequence + payload
    if len(inner) < 14:
        return bytes([(0xE << 4) | len(inner)]) + inner
    return b"\xEE" + _varuint(len(inner)) + inner


def _large_uncompressed_component(key):
    encrypted_page_sid = (
        _ion._SYMBOL_ID_MIN
        + _ion.PROTECTED_DATA_PLANE.index("com.amazon.drm.EncryptedPage@1.0")
    )
    pages = []
    for index in range(3):
        iv = bytes([index + 1]) * 16
        plaintext = b"\x00\x5d" + bytes([index + 1]) * (700 * 1024 - 2)
        padding = 16 - len(plaintext) % 16
        plaintext += bytes([padding]) * padding
        ciphertext = AES.new(key, AES.MODE_CBC, iv).encrypt(plaintext)
        page = _struct([
            (_ion.CIPHER_IV_SID, _blob(iv)),
            (_ion.CIPHER_TEXT_SID, _blob(ciphertext)),
        ])
        pages.append(_annotated([encrypted_page_sid], page))
    return b"\xeaDRMION\xee" + b"".join(pages)


def test_large_uncompressed_component_accepts_key_and_rejects_wrong_key(tmp_path):
    key = bytes(range(100, 116))
    wrong_key = bytes(range(16))
    raw = _large_uncompressed_component(key)
    assert len(raw) > 2 * 1024 * 1024

    source = tmp_path / "large-uncompressed.kfx-zip"
    with zipfile.ZipFile(source, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("large", raw)

    assert kfx_page_validation.check_uncompressed(str(source), key) == (True, 3)
    assert kfx_page_validation.check_uncompressed(str(source), wrong_key) == (False, 3)
