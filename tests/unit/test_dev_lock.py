"""Regression cases for the development requirement and lock contract."""

import pytest
from packaging.markers import default_environment

from scripts.check_dev_lock import mismatches


def _check(tmp_path, direct, locked, **markers):
    manifest, lock = tmp_path / "requirements-dev.in", tmp_path / "requirements-dev.lock"
    manifest.write_text(direct, encoding="utf-8")
    lock.write_text(locked, encoding="utf-8")
    return mismatches(manifest, lock, default_environment() | markers)


def test_rejects_update_in_input_without_a_lock_change(tmp_path):
    finding, = _check(tmp_path, "pip==26.3\n", "pip==26.2\n")
    assert "lock selects 26.2, requires ==26.3" in finding


@pytest.mark.parametrize("minor", [10, 11, 12])
def test_accepts_compatible_version_markers(tmp_path, minor):
    direct = 'Audit-Tool>=4.2.1; python_version >= "3.11"\npytest\n'
    lock = 'audit_tool==4.2.4; python_full_version >= "3.11"\npytest==9.0.3\n'
    assert _check(
        tmp_path, direct, lock, python_version=f"3.{minor}", python_full_version=f"3.{minor}.0"
    ) == []


def test_requires_lock_entry_on_the_platform_that_needs_it(tmp_path):
    direct = 'colorama==0.4.6; sys_platform == "win32"\n'
    lock = 'colorama==0.4.6; sys_platform == "linux"\n'
    assert _check(tmp_path, direct, lock, sys_platform="linux") == []
    finding, = _check(tmp_path, direct, lock, sys_platform="win32")
    assert finding.startswith("win32 ") and "found 0" in finding


def test_checks_actual_interpreter_patch_marker(tmp_path):
    direct = 'tool==2; python_full_version >= "3.12.5"\n'
    assert _check(tmp_path, direct, "", python_full_version="3.12.0") == []
    finding, = _check(tmp_path, direct, "tool==1\n", python_full_version="3.12.9")
    assert "lock selects 1, requires ==2" in finding


def test_rejects_ambiguous_selected_versions(tmp_path):
    finding, = _check(tmp_path, "tool>=1\n", "tool==1\ntool==2\n")
    assert "found 2" in finding
