import json
import os
import sys

import pytest


def test_prefs_readonly_config_not_rewritten(tmp_path):
    """Opening a read-only config file should not raise or rewrite it on init."""
    import prefs as prefs_mod

    cfg_file = tmp_path / "dedrm.json"
    initial = {"serials": ["B00E123456789ABC"], "configured": True}
    cfg_file.write_text(json.dumps(initial), encoding="utf-8")
    mtime_before = cfg_file.stat().st_mtime_ns
    os.chmod(cfg_file, 0o444)
    try:
        dp = prefs_mod.DeDRM_Prefs(str(cfg_file))
        assert dp["serials"] == ["B00E123456789ABC"]
        assert dp["adeptkeys"] == {}
        assert dp["pids"] == []
        assert cfg_file.stat().st_mtime_ns == mtime_before
    finally:
        os.chmod(cfg_file, 0o644)


def test_standalone_config_flag_no_split_module(tmp_path, monkeypatch):
    """Importing standalone submodules must not create a duplicate standalone.__init__ module."""
    import standalone
    import standalone.passhash  # noqa: F401
    import standalone.remove_drm  # noqa: F401

    assert "standalone.__init__" not in sys.modules
    monkeypatch.chdir(tmp_path)
    cfg_file = tmp_path / "custom.json"
    cfg_file.write_text("{}", encoding="utf-8")
    prev = standalone.config_file_path
    try:
        used = standalone.handle_single_argument("--config", ["custom.json"])
        assert used == 1
        assert standalone.config_file_path == os.path.abspath(str(cfg_file))
    finally:
        standalone.config_file_path = prev
