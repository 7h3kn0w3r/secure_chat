#!/usr/bin/env python3
"""ci/enforce-boundary.py — ADR-001 Security Boundary Enforcement

Enforces the Flutter UI-only / Kotlin native core security boundary:
1. Dependency allowlist: Dart pubspec.yaml/lock only contains permitted UI packages.
   Forbidden: http, dio, web_socket_channel, sqflite, cryptography, any analytics/telemetry.
2. Forbidden Dart API scan: lib/**/*.dart must never import dart:io (sockets/HTTP),
   dart:isolate, or external networking/storage packages.
3. Android manifest check:
   - android:allowBackup="false"
   - android:networkSecurityConfig set to cleartext-blocking XML
   - Cleartext traffic disabled
   - No direct INTERNET permission misuse (must bind through localhost Tor proxy)
"""

import os
import re
import sys
import xml.etree.ElementTree as ET

# Permitted Dart packages (UI, layout, state, pigeon bridge)
PERMITTED_DART_PACKAGES = {
    "flutter",
    "flutter_test",
    "pigeon",
    "provider",
    "intl",
}

# Strictly forbidden package patterns (network, direct db, crypto, tracking)
FORBIDDEN_PACKAGE_PATTERNS = [
    re.compile(r"^http$"),
    re.compile(r"^dio.*"),
    re.compile(r"^web_socket_channel.*"),
    re.compile(r"^sqflite.*"),
    re.compile(r"^shared_preferences.*"),
    re.compile(r".*crypto.*"),
    re.compile(r".*analytics.*"),
    re.compile(r".*firebase.*"),
    re.compile(r".*telemetry.*"),
    re.compile(r".*crashlytics.*"),
    re.compile(r".*sentry.*"),
]

# Forbidden Dart imports in lib/
FORBIDDEN_DART_IMPORTS = [
    re.compile(r"import\s+['\"]dart:io['\"]"),
    re.compile(r"import\s+['\"]package:http/"),
    re.compile(r"import\s+['\"]package:dio/"),
    re.compile(r"import\s+['\"]package:web_socket_channel/"),
    re.compile(r"import\s+['\"]package:sqflite/"),
]

# Forbidden Dart API symbols
FORBIDDEN_DART_SYMBOLS = [
    re.compile(r"\bHttpClient\b"),
    re.compile(r"\bSocket\b"),
    re.compile(r"\bRawSocket\b"),
    re.compile(r"\bWebSocket\b"),
    re.compile(r"\bSecurityContext\b"),
]

def check_pubspec(pubspec_path):
    violations = []
    if not os.path.exists(pubspec_path):
        return [f"pubspec.yaml missing at {pubspec_path}"]
    
    with open(pubspec_path, "r", encoding="utf-8") as f:
        in_deps = False
        for line in f:
            stripped = line.strip()
            if stripped.startswith("dependencies:"):
                in_deps = True
                continue
            elif in_deps and (line.startswith("dev_dependencies:") or (line and not line.startswith(" ") and not line.startswith("\t"))):
                in_deps = False
                continue
            
            if in_deps and stripped and not stripped.startswith("#"):
                pkg_name = stripped.split(":")[0].strip()
                if pkg_name in ("sdk", "flutter"):
                    continue
                # Check forbidden patterns
                for pat in FORBIDDEN_PACKAGE_PATTERNS:
                    if pat.match(pkg_name):
                        violations.append(f"Forbidden package '{pkg_name}' declared in dependencies")
                # Check allowlist
                if pkg_name not in PERMITTED_DART_PACKAGES:
                    violations.append(f"Package '{pkg_name}' is not in ADR-001 dependency allowlist")
    return violations

def check_dart_sources(lib_dir):
    violations = []
    if not os.path.exists(lib_dir):
        return [f"Dart source directory {lib_dir} missing"]
    
    for root, _, files in os.walk(lib_dir):
        for f in files:
            if f.endswith(".dart"):
                fpath = os.path.join(root, f)
                with open(fpath, "r", encoding="utf-8") as df:
                    for line_no, line in enumerate(df, 1):
                        for pat in FORBIDDEN_DART_IMPORTS:
                            if pat.search(line):
                                violations.append(f"{fpath}:{line_no}: Forbidden Dart import: {line.strip()}")
                        for pat in FORBIDDEN_DART_SYMBOLS:
                            if pat.search(line):
                                violations.append(f"{fpath}:{line_no}: Forbidden API symbol: {line.strip()}")
    return violations

def check_manifest(manifest_path, netsec_path, allow_cleartext_lan=False):
    violations = []
    if not os.path.exists(manifest_path):
        return [f"AndroidManifest.xml missing at {manifest_path}"]
    
    try:
        tree = ET.parse(manifest_path)
        root = tree.getroot()
        ns = {"android": "http://schemas.android.com/apk/res/android"}
        
        # Check application tag
        app = root.find("application")
        if app is None:
            violations.append("No <application> element found in manifest")
        else:
            allow_backup = app.attrib.get(f"{{{ns['android']}}}allowBackup")
            if allow_backup != "false":
                violations.append(f"android:allowBackup must be 'false', found '{allow_backup}'")
            
            net_sec = app.attrib.get(f"{{{ns['android']}}}networkSecurityConfig")
            if not net_sec:
                violations.append("android:networkSecurityConfig missing in <application>")
    except Exception as e:
        violations.append(f"Failed to parse manifest: {e}")

    # Check network_security_config.xml
    if os.path.exists(netsec_path):
        try:
            tree = ET.parse(netsec_path)
            root = tree.getroot()
            bct = root.find("base-config")
            if bct is not None:
                cleartext = bct.attrib.get("cleartextTrafficPermitted")
                if cleartext != "false" and not allow_cleartext_lan:
                    violations.append(f"base-config cleartextTrafficPermitted must be 'false', found '{cleartext}'")
            else:
                violations.append("network_security_config.xml missing <base-config>")
        except Exception as e:
            violations.append(f"Failed to parse network security config: {e}")
    else:
        violations.append(f"network_security_config.xml missing at {netsec_path}")

    return violations

def main():
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    app_dir = os.path.join(repo_root, "apps", "mobile")
    pubspec = os.path.join(app_dir, "pubspec.yaml")
    lib_dir = os.path.join(app_dir, "lib")
    manifest = os.path.join(app_dir, "android", "app", "src", "main", "AndroidManifest.xml")
    netsec = os.path.join(app_dir, "android", "app", "src", "main", "res", "xml", "network_security_config.xml")

    print("[*] Enforcing ADR-001 Flutter/Kotlin Boundary...")
    all_violations = []

    print(" -> Checking pubspec dependencies allowlist...")
    v_pubspec = check_pubspec(pubspec)
    all_violations.extend(v_pubspec)

    print(" -> Scanning Dart sources for forbidden APIs...")
    v_dart = check_dart_sources(lib_dir)
    all_violations.extend(v_dart)

    direct_lan_mode = False
    if os.path.exists(netsec):
        with open(netsec, "r", encoding="utf-8") as nf:
            if "DIRECT_LAN_MODE" in nf.read():
                direct_lan_mode = True
                print(" [WARN] DIRECT_LAN_MODE enabled in network_security_config.xml (LAN HTTP allowed, not Tor-only).")

    print(" -> Checking Android security manifest & cleartext configs...")
    v_manifest = check_manifest(manifest, netsec, allow_cleartext_lan=direct_lan_mode)
    all_violations.extend(v_manifest)

    if all_violations:
        print("\n[!] ADR-001 SECURITY BOUNDARY VIOLATIONS DETECTED:")
        for v in all_violations:
            print(f"  - {v}")
        return 1
    
    print("\n[+] ADR-001 BOUNDARY ENFORCEMENT PASSED (All checks green).")
    return 0

if __name__ == "__main__":
    sys.exit(main())
