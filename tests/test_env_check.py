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
    monkeypatch.setattr(env_check, "find_keytool", lambda: r"C:\jdk8\bin\keytool.exe")
    monkeypatch.setattr(env_check.subprocess, "run",
                        lambda *a, **k: _fake_proc(b'openjdk version "1.8.0_332"\n'))
    info = check_environment()
    assert info.java_ok and info.python_ok
    assert info.java_version == "1.8.0_332"
    assert info.keytool_path == r"C:\jdk8\bin\keytool.exe"
    assert info.errors == []


def test_check_environment_java_too_old(monkeypatch):
    monkeypatch.setattr(env_check, "find_keytool", lambda: "keytool")
    monkeypatch.setattr(env_check.subprocess, "run",
                        lambda *a, **k: _fake_proc(b'java version "1.7.0_80"\n'))
    info = check_environment()
    assert not info.java_ok
    assert any("Java 8" in e for e in info.errors)


def test_check_environment_keytool_missing(monkeypatch):
    monkeypatch.setattr(env_check, "find_keytool", lambda: None)
    info = check_environment()
    assert not info.java_ok
    assert any("未找到 keytool" in e for e in info.errors)


def test_check_environment_python_too_old(monkeypatch):
    monkeypatch.setattr(env_check, "find_keytool", lambda: "keytool")
    monkeypatch.setattr(env_check.subprocess, "run",
                        lambda *a, **k: _fake_proc(b'openjdk version "17.0.20"\n'))
    monkeypatch.setattr(env_check, "MIN_PYTHON", (99, 0))
    info = check_environment()
    assert not info.python_ok
    assert any("Python" in e for e in info.errors)


def test_find_keytool_returns_first_existing(monkeypatch):
    monkeypatch.setattr(env_check, "_keytool_candidates",
                        lambda: ["missing.exe", "ok.exe", "later.exe"])
    monkeypatch.setattr(env_check.os.path, "isfile", lambda p: p == "ok.exe")
    assert env_check.find_keytool() == "ok.exe"


def test_find_keytool_none_when_no_candidates(monkeypatch):
    monkeypatch.setattr(env_check, "_keytool_candidates", lambda: [])
    assert env_check.find_keytool() is None


def test_bundled_java_preferred(monkeypatch):
    """便携包内置 Java 8：优先使用内置 java.exe 执行 keytool 主类，不依赖系统 Java。"""
    calls = []

    def fake_run(cmd, *a, **k):
        calls.append(cmd)
        return _fake_proc(b'openjdk version "1.8.0_332"\n')

    bundled = r"C:\pkg\java\bin\java.exe"
    monkeypatch.setattr(env_check, "find_bundled_java", lambda: bundled)
    monkeypatch.setattr(env_check, "find_keytool", lambda: None)
    monkeypatch.setattr(env_check.subprocess, "run", fake_run)
    info = check_environment()
    assert info.java_ok and info.python_ok
    assert info.java_version == "1.8.0_332"
    assert info.keytool_path == bundled
    assert info.errors == []
    assert calls == [[bundled, "-version"]]


def test_keytool_command_bundled(monkeypatch):
    bundled = r"C:\pkg\java\bin\java.exe"
    monkeypatch.setattr(env_check, "find_bundled_java", lambda: bundled)
    assert env_check.keytool_command() == [bundled, "sun.security.tools.keytool.Main"]


def test_keytool_command_external(monkeypatch):
    monkeypatch.setattr(env_check, "find_bundled_java", lambda: None)
    monkeypatch.setattr(env_check, "find_keytool", lambda: r"C:\jdk\bin\keytool.exe")
    assert env_check.keytool_command() == [r"C:\jdk\bin\keytool.exe"]


def test_keytool_command_fallback(monkeypatch):
    monkeypatch.setattr(env_check, "find_bundled_java", lambda: None)
    monkeypatch.setattr(env_check, "find_keytool", lambda: None)
    assert env_check.keytool_command() == ["keytool"]


def test_bundled_java_startup_failure_shows_raw_error(monkeypatch):
    """内置 Java 启动失败时，错误消息应包含原始输出便于诊断。"""
    monkeypatch.setattr(env_check, "find_bundled_java",
                        lambda: r"C:\pkg\java\bin\java.exe")
    monkeypatch.setattr(
        env_check.subprocess, "run",
        lambda *a, **k: _fake_proc(b"Error: could not find java.dll\n"))
    info = check_environment()
    assert not info.java_ok
    assert info.java_version == ""
    assert any("内置 Java 启动失败" in e and "could not find java.dll" in e
               for e in info.errors), info.errors
