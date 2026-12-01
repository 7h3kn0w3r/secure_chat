#!/usr/bin/env python3
"""test_enforce_boundary.py — Unit tests for CI boundary enforcement script."""

import os
import sys
import tempfile
import xml.etree.ElementTree as ET

import importlib.util

spec = importlib.util.spec_from_file_location("enforce_boundary", os.path.join(os.path.dirname(__file__), "enforce-boundary.py"))
eb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(eb)

def test_pubspec_allowlist():
    with tempfile.NamedTemporaryFile("w+", delete=False, suffix=".yaml") as f:
        f.write("dependencies:\n  flutter:\n    sdk: flutter\n  dio: ^5.0.0\n")
        f.flush()
        violations = eb.check_pubspec(f.name)
        assert any("dio" in v for v in violations), "Failed to catch forbidden package dio"
    os.remove(f.name)
    print("[PASS] Pubspec forbidden package detection")

def test_dart_source_forbidden_import():
    tmpdir = tempfile.mkdtemp()
    dart_file = os.path.join(tmpdir, "bad.dart")
    with open(dart_file, "w") as f:
        f.write("import 'dart:io';\nvoid main() { HttpClient(); }\n")
    violations = eb.check_dart_sources(tmpdir)
    assert any("dart:io" in v for v in violations), "Failed to catch forbidden import dart:io"
    assert any("HttpClient" in v for v in violations), "Failed to catch forbidden symbol HttpClient"
    os.remove(dart_file)
    os.rmdir(tmpdir)
    print("[PASS] Dart source forbidden API detection")

def test_manifest_allow_backup():
    tmpdir = tempfile.mkdtemp()
    man_file = os.path.join(tmpdir, "AndroidManifest.xml")
    net_file = os.path.join(tmpdir, "network_security_config.xml")
    with open(man_file, "w") as f:
        f.write('<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:allowBackup="true"/></manifest>')
    with open(net_file, "w") as f:
        f.write('<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>')
    violations = eb.check_manifest(man_file, net_file)
    assert any("allowBackup" in v for v in violations), "Failed to catch allowBackup=true"
    assert any("cleartextTrafficPermitted" in v for v in violations), "Failed to catch cleartextTrafficPermitted=true"
    os.remove(man_file)
    os.remove(net_file)
    os.rmdir(tmpdir)
    print("[PASS] Android manifest security configuration detection")

if __name__ == "__main__":
    test_pubspec_allowlist()
    test_dart_source_forbidden_import()
    test_manifest_allow_backup()
    print("ALL CI ENFORCEMENT UNIT TESTS PASSED!")
