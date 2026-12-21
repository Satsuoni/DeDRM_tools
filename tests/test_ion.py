"""Amazon Ion binary parser: decimal decoding (A3)."""
import io

import pytest

import ion
from ion import SKeyList

def _parser(payload, valuelen):
    parser = ion.BinaryIonParser(io.BytesIO(payload))
    parser.valuelen = valuelen
    parser.localremaining = -1
    return parser


@pytest.mark.parametrize("payload, expected", [
    (b"\x80\x01\x02", 258),                     # exponent 0, mantissa 0x0102
    (b"\x80\x81\x02", -258),                    # sign bit in first mantissa byte
    (b"\x82\x01", 100),                         # exponent +2
    (b"\xc1\x7b", 12.3),                        # exponent -1 -> 123 * 10**-1
    (b"\x80\x01\x00\x00\x00\x00\x00\x00\x00", 1 << 56),   # full 8-byte mantissa
    (b"\x80\x7f\xff\xff\xff\xff\xff\xff\xff", (1 << 63) - 1),
])
def test_readdecimal(payload, expected):
    value = _parser(payload, len(payload)).readdecimal()
    assert value == pytest.approx(expected)


def test_readdecimal_zero_length_is_zero():
    assert _parser(b"", 0).readdecimal() == 0


def test_readdecimal_rejects_overlong_mantissa():
    payload = b"\x80" + b"\x01" * 9
    with pytest.raises(Exception):
        _parser(payload, len(payload)).readdecimal()



@pytest.fixture
def sample_keys():
    return {
        "k1": bytes.fromhex("00" * 16),
        "k2": bytes.fromhex("11" * 16),
        "k3": bytes.fromhex("aa" * 16),
    }


class TestSKeyListInit:
    def test_init_none_or_missing_file(self, tmp_path):
        sk_none = SKeyList(None)
        assert sk_none.secretkeys == {}
        assert sk_none.keycandidates == {}

        missing = tmp_path / "does_not_exist.txt"
        sk_missing = SKeyList(str(missing))
        assert sk_missing.filename is None
        assert sk_missing.secretkeys == {}
        assert sk_missing.keycandidates == {}

    def test_init_parses_valid_lines(self, tmp_path, sample_keys):
        key_file = tmp_path / "keys.txt"
        content = (
            f"voucher1$secret_key:{sample_keys['k1'].hex()}\n"
            f"voucher2$shared_key:{sample_keys['k2'].hex()}$shared_key:{sample_keys['k3'].hex()}\n"
            f"voucher3$shared_key:{sample_keys['k1'].hex()}$secret_key:{sample_keys['k2'].hex()}\n"
        )
        key_file.write_text(content, encoding="utf-8")

        sk = SKeyList(str(key_file))

        assert sk.filename == str(key_file)
        assert sk.secretkeys == {
            "voucher1": sample_keys["k1"],
            "voucher3": sample_keys["k2"],
        }
        assert sk.keycandidates == {
            "voucher2": [sample_keys["k2"], sample_keys["k3"]],
            "voucher3": [sample_keys["k1"]],
        }

    def test_init_skips_short_malformed_and_invalid_hex(self, tmp_path, sample_keys):
        key_file = tmp_path / "dirty_keys.txt"
        content = (
            "short_line\n"  # < 32 chars -> skipped
            "no_dollar_separator_but_longer_than_32_chars\n"  # len(lst) < 2 -> skipped
            "voucher_bad_hex$secret_key:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\n"  # ValueError -> ignored
            "voucher_bad_shared$shared_key:not_valid_hex_string_at_all\n"  # ValueError -> ignored
            f"voucher_ok$secret_key:{sample_keys['k1'].hex()}\n"
        )
        key_file.write_text(content, encoding="utf-8")

        sk = SKeyList(str(key_file))

        assert sk.secretkeys == {"voucher_ok": sample_keys["k1"]}
        assert sk.keycandidates == {"voucher_bad_shared": []}


class TestSKeyListRegisterKey:
    def test_register_key_writes_and_reloads_atomically(self, tmp_path, sample_keys):
        key_file = tmp_path / "keys.txt"
        key_file.write_text(
            f"voucher_a$shared_key:{sample_keys['k1'].hex()}\n", encoding="utf-8"
        )

        sk = SKeyList(str(key_file))
        sk.registerKey(sample_keys["k2"], vouchid="voucher_a", keyid="key_id_1")

        # Verify in-memory state
        assert sk.secretkeys["voucher_a"] == sample_keys["k2"]
        assert sk.secretkeys["key_id_1"] == sample_keys["k2"]

        # Verify persisted file via a fresh reload
        reloaded = SKeyList(str(key_file))
        assert reloaded.secretkeys["voucher_a"] == sample_keys["k2"]
        assert reloaded.secretkeys["key_id_1"] == sample_keys["k2"]
        assert reloaded.keycandidates["voucher_a"] == [sample_keys["k1"]]

        # Verify no temporary files were left behind
        assert list(tmp_path.iterdir()) == [key_file]

    def test_register_key_does_not_overwrite_existing_secret_key(self, tmp_path, sample_keys):
        key_file = tmp_path / "keys.txt"
        key_file.write_text(
            f"voucher_a$secret_key:{sample_keys['k1'].hex()}\n", encoding="utf-8"
        )

        sk = SKeyList(str(key_file))
        sk.registerKey(sample_keys["k2"], vouchid="voucher_a", keyid="voucher_a")

        assert sk.secretkeys["voucher_a"] == sample_keys["k1"]

    @pytest.mark.parametrize("bad_id", [None, ""])
    def test_register_key_ignores_empty_or_none_ids(self, tmp_path, sample_keys, bad_id):
        key_file = tmp_path / "keys.txt"
        key_file.write_text("", encoding="utf-8")

        sk = SKeyList(str(key_file))
        sk.registerKey(sample_keys["k1"], vouchid=bad_id, keyid=bad_id)

        assert sk.secretkeys == {}

    def test_register_key_updates_memory_only_when_file_missing_or_deleted(self, tmp_path, sample_keys):
        # Case 1: Initialized with a non-existent file
        missing = tmp_path / "missing.txt"
        sk_missing = SKeyList(str(missing))
        sk_missing.registerKey(sample_keys["k1"], vouchid="v1", keyid="k1")

        assert sk_missing.secretkeys == {"v1": sample_keys["k1"], "k1": sample_keys["k1"]}
        assert not missing.exists()

        # Case 2: File existed at init, then was deleted before registerKey()
        deleted_file = tmp_path / "deleted.txt"
        deleted_file.write_text("", encoding="utf-8")
        sk_deleted = SKeyList(str(deleted_file))
        deleted_file.unlink()

        sk_deleted.registerKey(sample_keys["k2"], vouchid="v2", keyid="k2")
        assert sk_deleted.secretkeys == {"v2": sample_keys["k2"], "k2": sample_keys["k2"]}
        assert not deleted_file.exists()
