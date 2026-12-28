"""env_check 环境检查模块测试。"""
import subprocess

from src import env_check
from src.env_check import check_environment, java_major, parse_java_version


def _fake_proc(out: bytes):
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=out, stderr=b"")


def test_parse_java_version_java8():
    assert parse_java_version('openjdk version "1.8.0_332"\nOpenJDK Runtime') == "1.8.0_332"


def test_parse_java_version_java17():
    assert parse_java_version('openjdk version "17.0.20" 2026-07-21') == "17.0.20"


def test_parse_java_version_garbage():
    assert parse_java_version("no version here") == ""


def test_java_major():
    assert java_major("1.8.0_332") == 8
    assert java_major("17.0.20") == 17
    assert java_major("11.0.15+10") == 11
    assert java_major("") == 0
    assert java_major("garbage") == 0


def test_check_environment_java8_ok(monkeypatch):
    monkeypatch.setattr(env_check.shutil, "which", lambda name: r"C:\jdk8\bin\keytool.exe")
    monkeypatch.setattr(env_check.subprocess, "run",
                        lambda *a, **k: _fake_proc(b'openjdk version "1.8.0_332"\n'))
    info = check_environment()
    assert info.java_ok and info.python_ok
    assert info.java_version == "1.8.0_332"
    assert info.keytool_path == r"C:\jdk8\bin\keytool.exe"
    assert info.errors == []


def test_check_environment_java_too_old(monkeypatch):
    monkeypatch.setattr(env_check.shutil, "which", lambda name: "keytool")
    monkeypatch.setattr(env_check.subprocess, "run",
                        lambda *a, **k: _fake_proc(b'java version "1.7.0_80"\n'))
    info = check_environment()
    assert not info.java_ok
    assert any("Java 8" in e for e in info.errors)


def test_check_environment_keytool_missing(monkeypatch):
    monkeypatch.setattr(env_check.shutil, "which", lambda name: None)
    info = check_environment()
    assert not info.java_ok
    assert any("未找到 keytool" in e for e in info.errors)


def test_check_environment_python_too_old(monkeypatch):
    monkeypatch.setattr(env_check.shutil, "which", lambda name: "keytool")
    monkeypatch.setattr(env_check.subprocess, "run",
                        lambda *a, **k: _fake_proc(b'openjdk version "17.0.20"\n'))
    monkeypatch.setattr(env_check, "MIN_PYTHON", (99, 0))
    info = check_environment()
    assert not info.python_ok
    assert any("Python" in e for e in info.errors)
