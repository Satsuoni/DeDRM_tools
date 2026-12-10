"""Obok (Kobo) helpers: Linux library autodetection (C2), legacy key (C4)."""
import importlib.util
import os
import sys

import pytest

from conftest import OBOK_DIR


def _load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(OBOK_DIR, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


obok = _load("obok")
legacy_obok = _load("legacy_obok")


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home)) #does this even work on Windows?
    monkeypatch.setattr(obok, "KOBODIR_LINUX_ROOTS", ("~", str(tmp_path / "mnt") ))
    return home


def test_find_kobodir_prefers_known_wine_layout_and_skips_caches(fake_home):
    wine = fake_home / ".wine/drive_c/users/u/AppData/Local/Kobo/Kobo Desktop Edition"
    wine.mkdir(parents=True)
    (wine / "Kobo.sqlite").write_bytes(b"")
    decoy = fake_home / ".cache/stuff"
    decoy.mkdir(parents=True)
    (decoy / "Kobo.sqlite").write_bytes(b"")
    assert obok.find_kobodir_linux() == str(wine)


def test_find_kobodir_falls_back_to_bounded_home_walk(fake_home):
    odd = fake_home / "Downloads/kobo-backup"
    odd.mkdir(parents=True)
    (odd / "Kobo.sqlite").write_bytes(b"")
    assert obok.find_kobodir_linux() == str(odd)
    # too deep -> not found
    (odd / "Kobo.sqlite").unlink()
    deep = fake_home.joinpath(*["d"] * (obok.KOBODIR_LINUX_WALK_MAX_DEPTH + 2))
    deep.mkdir(parents=True)
    (deep / "Kobo.sqlite").write_bytes(b"")
    assert obok.find_kobodir_linux() is None


def test_cached_kobodir_writes_refreshes_and_clears_cache(fake_home):
    cache = fake_home / ".config/calibre/kobo location"
    lib = fake_home / "Kobo/Kobo Desktop Edition"
    lib.mkdir(parents=True)
    (lib / "Kobo.sqlite").write_bytes(b"")
    assert obok.cached_kobodir_linux() == str(lib)
    assert cache.read_text() == str(lib)
    # stale cache is discarded and nothing is cached when the library is gone
    (lib / "Kobo.sqlite").unlink()
    assert obok.cached_kobodir_linux() is None
    assert not cache.exists()


def test_kobolibrary_does_not_share_a_mutable_default():
    assert obok.KoboLibrary.__init__.__defaults__[0] is None



def test_legacy_cookie_key_derivation(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    cookies = {"Browser.cookies": ["@ByteArray(wsuid=0123456789abcdef)", "pwsdid=fedcba9876543210"]}
    monkeypatch.setattr(legacy_obok.legacy_obok, "plist_to_dictionary", lambda self, filename: cookies)
    monkeypatch.setenv("HOME", "/nonexistent")
    import hashlib, binascii
    expected = binascii.a2b_hex(hashlib.sha256(b"fedcba98765432100123456789abcdef").hexdigest()[32:])
    assert legacy_obok.legacy_obok().get_legacy_cookie_id == expected


# Windows MAC address lookup. A localized "ipconfig /all" (Korean, cp949)
# used to raise UnicodeDecodeError, and the fallback called the removed wmic.
KOREAN_IPCONFIG = """
Windows IP 구성

이더넷 어댑터 이더넷:
   설명. . . . . . . . . . . . : Realtek PCIe GbE Family Controller
   물리적 주소 . . . . . . . . : 00-1A-2B-3C-4D-5E
   DHCPv6 클라이언트 DUID. . . : 00-01-00-01-2A-BB-CC-DD-00-1A-2B-3C-4D-5E

무선 LAN 어댑터 Wi-Fi:
   미디어 상태 . . . . . . . . : 미디어 연결 끊김
   물리적 주소 . . . . . . . . : A4-B1-C2-D3-E4-F5

터널 어댑터 Teredo:
   물리적 주소 . . . . . . . . : 00-00-00-00-00-00-00-E0
""".replace("\n", "\r\n").encode("cp949")


class _Completed:
    def __init__(self, stdout):
        self.stdout = stdout


@pytest.fixture
def fake_commands(monkeypatch):
    """Map a command name to the bytes it prints; unknown commands do not exist."""
    outputs = {}
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd[0])
        if cmd[0] not in outputs:
            raise FileNotFoundError(cmd[0])
        return _Completed(outputs[cmd[0]])

    monkeypatch.setattr(obok.subprocess, "run", run)
    return outputs, calls


@pytest.fixture
def korean_console(monkeypatch):
    import ctypes, types
    kernel32 = types.SimpleNamespace(GetConsoleOutputCP=lambda: 0, GetOEMCP=lambda: 949)
    monkeypatch.setattr(ctypes, "windll", types.SimpleNamespace(kernel32=kernel32), raising=False)


def test_win_run_decodes_localized_output_with_oem_codepage(fake_commands, korean_console):
    outputs, _ = fake_commands
    outputs["ipconfig"] = KOREAN_IPCONFIG
    assert "물리적 주소" in obok.win_run(["ipconfig", "/all"])


def test_win_run_returns_empty_for_missing_command(fake_commands):
    assert obok.win_run(["wmic", "nic"]) == ""


def test_win_macaddrs_parses_korean_ipconfig(fake_commands, korean_console):
    outputs, calls = fake_commands
    outputs["ipconfig"] = KOREAN_IPCONFIG
    # the DUID and the 8-byte Teredo address are not MAC addresses
    assert obok.win_macaddrs() == ["00:1A:2B:3C:4D:5E", "A4:B1:C2:D3:E4:F5"]
    assert calls == ["ipconfig"]


def test_win_macaddrs_survives_undecodable_output(fake_commands):
    # no console code page available: still no exception, MACs still found
    outputs, _ = fake_commands
    outputs["ipconfig"] = KOREAN_IPCONFIG
    assert obok.win_macaddrs() == ["00:1A:2B:3C:4D:5E", "A4:B1:C2:D3:E4:F5"]


def test_win_macaddrs_falls_back_to_getmac_then_powershell(fake_commands):
    outputs, calls = fake_commands
    outputs["getmac"] = b'"A4-B1-C2-D3-E4-F5","\\Device\\Tcpip_{0}"\r\n'
    assert obok.win_macaddrs() == ["A4:B1:C2:D3:E4:F5"]
    assert calls == ["ipconfig", "getmac"]

    del outputs["getmac"]
    calls.clear()
    outputs["powershell"] = b"A4:B1:C2:D3:E4:F5\r\nA4:B1:C2:D3:E4:F5\r\n"
    assert obok.win_macaddrs() == ["A4:B1:C2:D3:E4:F5"]
    assert calls == ["ipconfig", "getmac", "powershell"]
    assert "wmic" not in calls


def test_getmacaddrs_on_windows_uses_win_macaddrs(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(obok, "win_macaddrs", lambda: ["00:1A:2B:3C:4D:5E"])
    lib = obok.KoboLibrary.__new__(obok.KoboLibrary)
    lib._serials = ["N123456789"]
    assert lib._KoboLibrary__getmacaddrs() == ["00:1A:2B:3C:4D:5E", "N123456789"]
