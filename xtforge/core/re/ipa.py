"""iOS `.ipa` archive analyzer (`re ipa`).

Parses `Payload/*.app/Info.plist`, `embedded.mobileprovision` (CMS-wrapped XML
plist), Frameworks/dylibs inventory, FairPlay `LC_ENCRYPTION_INFO_64` `cryptid`,
and main Mach-O hardening + `LC_CODE_SIGNATURE` metadata.
"""
from __future__ import annotations

import plistlib
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from ..route import guard
from .macho_deep import inspect_macho_codesign, inspect_macho_deep


def _extract_mobileprovision(raw: bytes) -> dict[str, Any]:
    """Extract the embedded XML plist from a CMS/PKCS#7 `.mobileprovision` blob."""
    start = raw.find(b"<?xml")
    if start == -1:
        start = raw.find(b"<plist")
    end = raw.rfind(b"</plist>")
    if start == -1 or end == -1 or end <= start:
        return {"present": True, "parsed": False}
    xml_bytes = raw[start:end + len(b"</plist>")]
    try:
        doc = plistlib.loads(xml_bytes)
    except Exception:
        return {"present": True, "parsed": False}
    if not isinstance(doc, dict):
        return {"present": True, "parsed": False}
    ent = doc.get("Entitlements") if isinstance(doc.get("Entitlements"), dict) else {}
    devices = doc.get("ProvisionedDevices")
    return {
        "present": True,
        "parsed": True,
        "name": doc.get("Name"),
        "app_id_name": doc.get("AppIDName"),
        "team_name": doc.get("TeamName"),
        "team_identifier": doc.get("TeamIdentifier"),
        "creation_date": str(doc.get("CreationDate") or ""),
        "expiration_date": str(doc.get("ExpirationDate") or ""),
        "provisioned_devices_count": len(devices) if isinstance(devices, list) else 0,
        "provisions_all_devices": bool(doc.get("ProvisionsAllDevices")),
        "get_task_allow": bool(ent.get("get-task-allow")) if isinstance(ent, dict) else False,
        "entitlements": {k: (str(v) if not isinstance(v, (bool, int, str, list)) else v) for k, v in ent.items()} if isinstance(ent, dict) else {},
    }


def inspect_ipa(path: str | Path) -> dict[str, Any]:
    """Inspect an iOS `.ipa` package without executing anything."""
    canon = guard.read_guard(path)
    if not zipfile.is_zipfile(canon):
        return {"ok": False, "error": f"not a valid .ipa (zip) archive: {canon}"}

    with zipfile.ZipFile(canon, "r") as zf:
        names = [n for n in zf.namelist() if not n.startswith("__MACOSX/")]
        app_dirs = sorted({
            n.split("/", 2)[1]
            for n in names
            if n.startswith("Payload/") and ".app/" in n and len(n.split("/")) >= 3
        })
        if not app_dirs:
            return {"ok": False, "error": "no Payload/*.app bundle found in .ipa"}
        app_prefix = f"Payload/{app_dirs[0]}/"

        info_plist: dict[str, Any] = {}
        info_name = app_prefix + "Info.plist"
        if info_name in names:
            try:
                raw_plist = zf.read(info_name)
                parsed = plistlib.loads(raw_plist)
                if isinstance(parsed, dict):
                    info_plist = parsed
            except Exception as exc:
                info_plist = {"parse_error": str(exc)}

        prov: dict[str, Any] = {"present": False}
        prov_name = app_prefix + "embedded.mobileprovision"
        if prov_name in names:
            prov = _extract_mobileprovision(zf.read(prov_name))

        frameworks = sorted({
            n[len(app_prefix):].split("/")[1]
            for n in names
            if n.startswith(app_prefix + "Frameworks/") and len(n[len(app_prefix):].split("/")) >= 2 and n[len(app_prefix):].split("/")[1]
        })
        plugins = sorted({
            n[len(app_prefix):].split("/")[1]
            for n in names
            if n.startswith(app_prefix + "PlugIns/") and len(n[len(app_prefix):].split("/")) >= 2 and n[len(app_prefix):].split("/")[1]
        })

        exe_name = info_plist.get("CFBundleExecutable")
        macho_report: dict[str, Any] | None = None
        codesign_report: dict[str, Any] | None = None
        if isinstance(exe_name, str) and exe_name:
            exe_entry = app_prefix + exe_name
            if exe_entry in names:
                with tempfile.NamedTemporaryFile(suffix=".macho") as tf:
                    with zf.open(exe_entry) as src:
                        while True:
                            chunk = src.read(1024 * 1024)
                            if not chunk:
                                break
                            tf.write(chunk)
                    tf.flush()
                    try:
                        macho_report = inspect_macho_deep(tf.name, func_limit=20)
                        codesign_report = inspect_macho_codesign(tf.name)
                    except Exception as exc:
                        macho_report = {"ok": False, "error": str(exc)}

    ats = info_plist.get("NSAppTransportSecurity")
    url_types = info_plist.get("CFBundleURLTypes")
    schemes: list[str] = []
    if isinstance(url_types, list):
        for entry in url_types:
            if isinstance(entry, dict) and isinstance(entry.get("CFBundleURLSchemes"), list):
                schemes.extend(str(s) for s in entry["CFBundleURLSchemes"])

    return {
        "ok": True,
        "path": str(canon),
        "app_bundle": app_dirs[0],
        "bundle_id": info_plist.get("CFBundleIdentifier"),
        "bundle_name": info_plist.get("CFBundleName") or info_plist.get("CFBundleDisplayName"),
        "version": info_plist.get("CFBundleShortVersionString"),
        "build": info_plist.get("CFBundleVersion"),
        "executable": info_plist.get("CFBundleExecutable"),
        "min_ios_version": info_plist.get("MinimumOSVersion"),
        "device_family": info_plist.get("UIDeviceFamily"),
        "url_schemes": schemes,
        "queried_schemes": info_plist.get("LSApplicationQueriesSchemes") or [],
        "ats_allows_arbitrary_loads": bool(ats.get("NSAllowsArbitraryLoads")) if isinstance(ats, dict) else False,
        "frameworks": frameworks,
        "plugins": plugins,
        "entry_count": len(names),
        "mobileprovision": prov,
        "macho": macho_report,
        "codesign": codesign_report,
    }
