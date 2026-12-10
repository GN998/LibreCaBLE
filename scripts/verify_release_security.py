#!/usr/bin/env python3
"""CI static security and R8 bytecode privacy gate for LibreCaBLE."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

APP_NAMESPACE = "com.dev.fido.bridge"
ANDROID_NS = "http://schemas.android.com/apk/res/android"

MANIFEST_PATH = Path("app/src/main/AndroidManifest.xml")
PROVIDER_XML_PATH = Path("app/src/main/res/xml/provider.xml")
ALLOWLIST_PATH = Path("app/src/main/assets/privileged_apps.json")
RELEASE_DEX_DIR = Path("app/build/intermediates/dex/release")
RELEASE_MAPPING_PATH = Path("app/build/outputs/mapping/release/mapping.txt")

PACKAGE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
SHA256_FINGERPRINT_RE = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){31}$")

CLASS_DESC_RE = re.compile(r"^\s*Class descriptor\s*:\s*'([^']+)'")
METHOD_NAME_RE = re.compile(r"^\s*name\s*:\s*'([^']+)'")
# Match both Dalvik (->d() and ART (.d:() dexdump formats for static Log.d/Log.v invocations
LOG_DV_INVOKE_RE = re.compile(
    r"\binvoke-static(?:/range)?\b.*Landroid/util/Log;(?:->|\.)([vd])\s*:?\s*\("
)
MAPPING_HEADER_RE = re.compile(r"^([^\s#]+)\s+->\s+([^\s:]+):$")

PROVIDER_SERVICE_DESC = (
    "Lcom/dev/fido/bridge/client/provider/BridgeCredentialProviderService;"
)
REQUIRED_PROVIDER_METHODS = {
    "<init>",
    "onBeginGetCredentialRequest",
    "onBeginCreateCredentialRequest",
    "onClearCredentialStateRequest",
}


def android_attr(elem: ET.Element, attr_name: str) -> str | None:
    return elem.get(f"{{{ANDROID_NS}}}{attr_name}")


def normalize_component_name(raw_name: str | None) -> str:
    if not raw_name:
        return ""
    if raw_name.startswith("."):
        return f"{APP_NAMESPACE}{raw_name}"
    if "." not in raw_name:
        return f"{APP_NAMESPACE}.{raw_name}"
    return raw_name


def verify_manifest_and_provider(errors: list[str]) -> None:
    if not MANIFEST_PATH.is_file():
        errors.append(f"Missing AndroidManifest.xml at {MANIFEST_PATH}")
        return

    try:
        root = ET.parse(MANIFEST_PATH).getroot()
    except ET.ParseError as exc:
        errors.append(f"Malformed XML in {MANIFEST_PATH}: {exc}")
        return

    permissions: dict[str, ET.Element] = {}
    for perm in root.findall("uses-permission"):
        name = android_attr(perm, "name")
        if name:
            permissions[name] = perm

    required_permissions = {
        "android.permission.INTERNET",
        "android.permission.BLUETOOTH_ADVERTISE",
        "android.permission.BLUETOOTH_SCAN",
        "android.permission.BLUETOOTH_CONNECT",
        "android.permission.CREDENTIAL_MANAGER_SET_ORIGIN",
        "android.permission.FOREGROUND_SERVICE",
        "android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE",
    }
    for req_perm in sorted(required_permissions):
        if req_perm not in permissions:
            errors.append(f"AndroidManifest.xml missing required permission: {req_perm}")

    # Enforce neverForLocation on BLUETOOTH_SCAN so BLE proximity EID scans never request fine location
    ble_scan_perm = permissions.get("android.permission.BLUETOOTH_SCAN")
    if ble_scan_perm is not None:
        flags = (android_attr(ble_scan_perm, "usesPermissionFlags") or "").split("|")
        if "neverForLocation" not in [f.strip() for f in flags]:
            errors.append(
                "BLUETOOTH_SCAN must declare android:usesPermissionFlags=\"neverForLocation\""
            )

    app_elem = root.find("application")
    if app_elem is None:
        errors.append("AndroidManifest.xml missing <application> element")
        return

    activities = {
        normalize_component_name(android_attr(el, "name")): el
        for el in app_elem.findall("activity")
    }
    services = {
        normalize_component_name(android_attr(el, "name")): el
        for el in app_elem.findall("service")
    }

    # Keep ClientQrPromptActivity internal so external apps cannot spoof CredentialProvider PendingIntents
    client_activity = activities.get(f"{APP_NAMESPACE}.client.ui.ClientQrPromptActivity")
    if client_activity is None:
        errors.append("AndroidManifest.xml missing ClientQrPromptActivity declaration")
    elif android_attr(client_activity, "exported") != "false":
        errors.append("ClientQrPromptActivity must enforce android:exported=\"false\"")

    # Keep FidoUriHandlerActivity singleTop to prevent duplicate QR scan instances tearing down tunnels
    auth_activity = activities.get(f"{APP_NAMESPACE}.authenticator.ui.FidoUriHandlerActivity")
    if auth_activity is None:
        errors.append("AndroidManifest.xml missing FidoUriHandlerActivity declaration")
    else:
        if android_attr(auth_activity, "exported") != "true":
            errors.append("FidoUriHandlerActivity must declare android:exported=\"true\"")
        if android_attr(auth_activity, "launchMode") != "singleTop":
            errors.append("FidoUriHandlerActivity must declare android:launchMode=\"singleTop\"")

    # Require connectedDevice foregroundServiceType and unexported boundary on BridgeForegroundService
    fgs = services.get(f"{APP_NAMESPACE}.core.session.BridgeForegroundService")
    if fgs is None:
        errors.append("AndroidManifest.xml missing BridgeForegroundService declaration")
    else:
        if android_attr(fgs, "exported") != "false":
            errors.append("BridgeForegroundService must enforce android:exported=\"false\"")
        fgs_types = (android_attr(fgs, "foregroundServiceType") or "").split("|")
        if "connectedDevice" not in [t.strip() for t in fgs_types]:
            errors.append(
                "BridgeForegroundService must declare android:foregroundServiceType=\"connectedDevice\""
            )

    # Enforce system-only BIND_CREDENTIAL_PROVIDER_SERVICE permission on BridgeCredentialProviderService
    provider_svc = services.get(
        f"{APP_NAMESPACE}.client.provider.BridgeCredentialProviderService"
    )
    if provider_svc is None:
        errors.append("AndroidManifest.xml missing BridgeCredentialProviderService declaration")
    else:
        if android_attr(provider_svc, "exported") != "true":
            errors.append("BridgeCredentialProviderService must declare android:exported=\"true\"")
        if (
            android_attr(provider_svc, "permission")
            != "android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE"
        ):
            errors.append(
                "BridgeCredentialProviderService must require android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE"
            )

    if not PROVIDER_XML_PATH.is_file():
        errors.append(f"Missing credential provider metadata XML at {PROVIDER_XML_PATH}")
        return

    try:
        provider_root = ET.parse(PROVIDER_XML_PATH).getroot()
    except ET.ParseError as exc:
        errors.append(f"Malformed XML in {PROVIDER_XML_PATH}: {exc}")
        return

    capabilities = {
        cap.get("name") or android_attr(cap, "name")
        for cap in provider_root.findall("./capabilities/capability")
    }
    if "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL" not in capabilities:
        errors.append(
            f"{PROVIDER_XML_PATH} must declare capability androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL"
        )


def verify_privileged_allowlist(errors: list[str]) -> None:
    if not ALLOWLIST_PATH.is_file():
        errors.append(f"Missing privileged browser allowlist at {ALLOWLIST_PATH}")
        return

    try:
        raw_text = ALLOWLIST_PATH.read_text(encoding="utf-8")
        payload = json.loads(raw_text)
    except Exception as exc:
        errors.append(
            f"{ALLOWLIST_PATH} is not valid JSON (ensure placeholder text is not committed): {exc}"
        )
        return

    if not isinstance(payload, dict):
        errors.append(f"{ALLOWLIST_PATH} root must be a JSON object")
        return

    apps = payload.get("apps")
    if not isinstance(apps, list) or not apps:
        errors.append(f"{ALLOWLIST_PATH} must contain a non-empty 'apps' array")
        return

    android_entry_count = 0
    for idx, entry in enumerate(apps):
        if not isinstance(entry, dict):
            errors.append(f"{ALLOWLIST_PATH} apps[{idx}] must be an object")
            continue
        if entry.get("type") != "android":
            continue

        android_entry_count += 1
        info = entry.get("info")
        if not isinstance(info, dict):
            errors.append(f"{ALLOWLIST_PATH} apps[{idx}].info must be an object")
            continue

        pkg = info.get("package_name")
        if not isinstance(pkg, str) or not PACKAGE_NAME_RE.match(pkg):
            errors.append(
                f"{ALLOWLIST_PATH} apps[{idx}].info.package_name is invalid: {pkg!r}"
            )
        elif pkg == APP_NAMESPACE:
            # Prevent self-trusting LibreCaBLE as a privileged web browser caller
            errors.append(
                f"{ALLOWLIST_PATH} must not allowlist {APP_NAMESPACE} to prevent self-looping"
            )

        signatures = info.get("signatures")
        if not isinstance(signatures, list) or not signatures:
            errors.append(
                f"{ALLOWLIST_PATH} apps[{idx}] ({pkg}) must declare a non-empty signatures array"
            )
            continue

        for sig_idx, sig in enumerate(signatures):
            if not isinstance(sig, dict):
                errors.append(
                    f"{ALLOWLIST_PATH} apps[{idx}].info.signatures[{sig_idx}] must be an object"
                )
                continue
            build_tag = sig.get("build")
            if not isinstance(build_tag, str) or not build_tag.strip():
                errors.append(
                    f"{ALLOWLIST_PATH} apps[{idx}] ({pkg}) signature[{sig_idx}] missing 'build' string"
                )
            fp = sig.get("cert_fingerprint_sha256")
            if not isinstance(fp, str) or not SHA256_FINGERPRINT_RE.match(fp):
                errors.append(
                    f"{ALLOWLIST_PATH} apps[{idx}] ({pkg}) signature[{sig_idx}] has invalid SHA-256 fingerprint"
                )

    if android_entry_count == 0:
        errors.append(f"{ALLOWLIST_PATH} contains zero 'type': 'android' browser entries")


def version_sort_key(path: Path) -> tuple[int, ...]:
    parts = re.findall(r"\d+", path.parent.name)
    return tuple(int(p) for p in parts)


def find_dexdump_binary() -> str | None:
    for env_var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        sdk_dir = os.environ.get(env_var)
        if not sdk_dir:
            continue
        build_tools = Path(sdk_dir) / "build-tools"
        if not build_tools.is_dir():
            continue
        candidates = [
            p for p in build_tools.glob("*/dexdump") if p.is_file() and os.access(p, os.X_OK)
        ]
        if candidates:
            return str(sorted(candidates, key=version_sort_key)[-1])
    return shutil.which("dexdump")


def collect_app_dex_descriptors() -> set[str]:
    """Resolve all DEX class descriptors originating from com.dev.fido.bridge, including R8-obfuscated and inlined targets."""
    descriptors: set[str] = set()
    if not RELEASE_MAPPING_PATH.is_file():
        return descriptors

    current_obf_desc: str | None = None
    with RELEASE_MAPPING_PATH.open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.rstrip("\r\n")
            if not line or line.lstrip().startswith("#"):
                continue
            header_match = MAPPING_HEADER_RE.match(line)
            if header_match:
                orig_class, obf_class = header_match.groups()
                current_obf_desc = f"L{obf_class.replace('.', '/')};"
                if orig_class.startswith(f"{APP_NAMESPACE}.") or orig_class == APP_NAMESPACE:
                    descriptors.add(current_obf_desc)
            elif current_obf_desc and f"{APP_NAMESPACE}." in line:
                # Track cross-class inlining targets that absorbed com.dev.fido.bridge methods
                descriptors.add(current_obf_desc)

    return descriptors


def verify_release_r8_dex(errors: list[str]) -> None:
    if not RELEASE_DEX_DIR.is_dir():
        errors.append(
            f"Release DEX directory not found at {RELEASE_DEX_DIR} (run :app:minifyReleaseWithR8 first)"
        )
        return

    dex_files = sorted(RELEASE_DEX_DIR.rglob("*.dex"))
    if not dex_files:
        errors.append(f"No release .dex files found under {RELEASE_DEX_DIR}")
        return

    dexdump_bin = find_dexdump_binary()
    if not dexdump_bin:
        errors.append("Unable to locate Android SDK 'dexdump' binary in ANDROID_HOME or PATH")
        return

    app_descriptors = collect_app_dex_descriptors()
    app_prefix = f"L{APP_NAMESPACE.replace('.', '/')}/"

    provider_class_found = False
    found_provider_methods: set[str] = set()
    leaked_log_calls: list[str] = []

    for dex_file in dex_files:
        proc = subprocess.Popen(
            [dexdump_bin, "-d", str(dex_file)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert proc.stdout is not None
        assert proc.stderr is not None

        current_class = ""
        current_method = "<unknown>"
        in_methods_section = False

        for line in proc.stdout:
            cls_match = CLASS_DESC_RE.match(line)
            if cls_match:
                current_class = cls_match.group(1)
                current_method = "<unknown>"
                in_methods_section = False
                if current_class == PROVIDER_SERVICE_DESC:
                    provider_class_found = True
                continue

            stripped = line.strip()
            if stripped.startswith(("Direct methods", "Virtual methods")):
                in_methods_section = True
                continue
            if stripped.startswith(("Static fields", "Instance fields")):
                in_methods_section = False
                continue

            if in_methods_section:
                method_match = METHOD_NAME_RE.match(line)
                if method_match:
                    current_method = method_match.group(1)
                    if current_class == PROVIDER_SERVICE_DESC:
                        found_provider_methods.add(current_method)
                    continue

            is_app_class = (
                current_class.startswith(app_prefix) or current_class in app_descriptors
            )
            if is_app_class:
                log_match = LOG_DV_INVOKE_RE.search(line)
                if log_match:
                    level = log_match.group(1)
                    leaked_log_calls.append(
                        f"{dex_file.name}: {current_class}::{current_method} invokes Log.{level}()"
                    )

        stderr_output = proc.stderr.read().strip()
        return_code = proc.wait()
        if return_code != 0:
            errors.append(f"dexdump failed on {dex_file} (exit {return_code}): {stderr_output}")

    # Enforce WebAuthn §14 PII hygiene by ensuring R8 stripped all Log.d/Log.v calls from app code
    if leaked_log_calls:
        preview = "; ".join(leaked_log_calls[:5])
        errors.append(
            f"R8 failed to strip {len(leaked_log_calls)} Log.d/Log.v invocation(s) in release DEX: {preview}"
        )

    # Ensure R8 keep rules preserved BridgeCredentialProviderService Binder entrypoints
    if not provider_class_found:
        errors.append(
            f"Release DEX is missing {PROVIDER_SERVICE_DESC}; check proguard-rules.pro keep rules"
        )
    else:
        missing_methods = sorted(REQUIRED_PROVIDER_METHODS - found_provider_methods)
        if missing_methods:
            errors.append(
                f"BridgeCredentialProviderService is missing kept Binder method(s) in release DEX: "
                f"{', '.join(missing_methods)}"
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--static-only",
        action="store_true",
        help="Validate Manifest, provider.xml, and privileged_apps.json without checking R8 DEX outputs",
    )
    args = parser.parse_args()

    errors: list[str] = []
    verify_manifest_and_provider(errors)
    verify_privileged_allowlist(errors)
    if not args.static_only:
        verify_release_r8_dex(errors)

    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        print(
            f"Security & R8 privacy gate FAILED with {len(errors)} error(s).",
            file=sys.stderr,
        )
        return 1

    scope = "static configuration" if args.static_only else "static configuration + R8 release DEX"
    print(f"Security & R8 privacy gate PASSED ({scope}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())