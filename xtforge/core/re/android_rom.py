"""Android custom ROM bringup & debugging (`re android-rom`, `re android-logcat`, `re android-adb`).

Covers offline `build.prop` / `default.prop` posture checks, `logcat` / tombstone /
SELinux `avc: denied` crash parsing, and read-only `adb` device inspection.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

_AVC_RE = re.compile(
    r"avc:\s+denied\s+\{\s*([^}]+)\s*\}.*?scontext=(\S+)\s+tcontext=(\S+)\s+tclass=(\S+)"
)
_BT_RE = re.compile(r"#\d+\s+pc\s+([0-9a-fA-F]+)\s+(\S+)")


def inspect_rom_props(path: str | Path) -> dict[str, Any]:
    """Parse `build.prop` / `default.prop` and summarize custom ROM debug/security posture."""
    p = Path(path)
    if not p.is_file():
        return {"ok": False, "error": f"file_not_found: {p}"}
    props: dict[str, str] = {}
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        props[k.strip()] = v.strip()

    debuggable = props.get("ro.debuggable", "") == "1"
    adb_secure = props.get("ro.adb.secure", "") == "1"
    ro_secure = props.get("ro.secure", "") == "1"
    build_type = props.get("ro.build.type", "unknown")
    build_tags = props.get("ro.build.tags", "unknown")

    return {
        "ok": True,
        "prop_count": len(props),
        "build_type": build_type,
        "build_tags": build_tags,
        "android_release": props.get("ro.build.version.release", ""),
        "sdk": props.get("ro.build.version.sdk", ""),
        "fingerprint": props.get("ro.build.fingerprint", ""),
        "debuggable": debuggable,
        "ro_secure": ro_secure,
        "adb_secure": adb_secure,
        "verified_boot_state": props.get("ro.boot.verifiedbootstate", ""),
        "flash_locked": props.get("ro.boot.flash.locked", ""),
        "crypto_state": props.get("ro.crypto.state", ""),
        "usb_config": props.get("persist.sys.usb.config", props.get("sys.usb.config", "")),
        "notes": [
            n for n in (
                "ro.debuggable=1 (jdwp/root adbd enabled)" if debuggable else "",
                "test-keys build (custom ROM signing)" if "test-keys" in build_tags else "",
                "ro.adb.secure=0 (no RSA adb auth prompt)" if props.get("ro.adb.secure") == "0" else "",
            ) if n
        ],
    }


def parse_logcat_and_tombstone(path: str | Path, *, limit: int = 64) -> dict[str, Any]:
    """Extract fatal exceptions, native tombstone backtraces, and SELinux `avc: denied` events."""
    p = Path(path)
    if not p.is_file():
        return {"ok": False, "error": f"file_not_found: {p}"}

    avc_denials: list[dict[str, str]] = []
    backtrace: list[dict[str, str]] = []
    signals: list[str] = []
    fatals: list[str] = []

    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        m_avc = _AVC_RE.search(line)
        if m_avc and len(avc_denials) < limit:
            avc_denials.append({
                "ops": m_avc.group(1).strip(),
                "scontext": m_avc.group(2),
                "tcontext": m_avc.group(3),
                "tclass": m_avc.group(4),
            })
        m_bt = _BT_RE.search(line)
        if m_bt and len(backtrace) < limit:
            backtrace.append({"pc": m_bt.group(1), "object": m_bt.group(2)})
        if "Fatal signal " in line and len(signals) < 16:
            signals.append(line.strip())
        if "FATAL EXCEPTION:" in line and len(fatals) < 16:
            fatals.append(line.strip())

    return {
        "ok": True,
        "fatal_exceptions": fatals,
        "native_signals": signals,
        "backtrace": backtrace,
        "avc_denials_count": len(avc_denials),
        "avc_denials": avc_denials,
    }


def inspect_adb_device(serial: str | None = None) -> dict[str, Any]:
    """Read-only ADB probe for custom ROM bringup (gracefully degrades if `adb` absent)."""
    adb = shutil.which("adb")
    if not adb:
        return {"ok": False, "error": "adb_not_found", "hint": "install android-tools / platform-tools"}
    base = [adb, "-s", serial] if serial else [adb]
    try:
        st = subprocess.run([*base, "get-state"], capture_output=True, text=True, timeout=4)
        if st.returncode != 0:
            return {"ok": False, "error": "no_adb_device", "detail": (st.stderr or st.stdout).strip()}
        props = subprocess.run(
            [*base, "shell", "getenforce; uname -r; getprop ro.debuggable; getprop ro.build.type; getprop ro.build.fingerprint"],
            capture_output=True, text=True, timeout=5,
        )
        lines = [ln.strip() for ln in props.stdout.splitlines()]
        return {
            "ok": True,
            "state": st.stdout.strip(),
            "selinux": lines[0] if len(lines) > 0 else "",
            "kernel": lines[1] if len(lines) > 1 else "",
            "ro_debuggable": lines[2] if len(lines) > 2 else "",
            "build_type": lines[3] if len(lines) > 3 else "",
            "fingerprint": lines[4] if len(lines) > 4 else "",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
