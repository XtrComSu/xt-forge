"""Runtime metadata inspection for Qt `moc` (`re qt`) and .NET CLR (`re clr`)."""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from .binview import BinaryView


def inspect_qt_moc(path: str | Path, *, limit: int = 64) -> dict[str, Any]:
    """Scan binary via `BinaryView` for Qt `qt_meta_stringdata_` & `QMetaObject` markers."""
    classes: list[dict[str, str]] = []
    with BinaryView(path) as bv:
        for off, text in bv.iter_strings(min_len=6):
            if "qt_meta_stringdata_" in text or text.startswith("QMetaObject"):
                classes.append({"file_offset": hex(off), "symbol": text[:160]})
                if len(classes) >= limit:
                    break
    return {"ok": True, "qt_detected": len(classes) > 0, "count": len(classes), "entries": classes}


def inspect_clr_metadata(path: str | Path) -> dict[str, Any]:
    """Locate and parse .NET CLR `BSJB` metadata root & streams via `BinaryView`."""
    with BinaryView(path) as bv:
        for base_off, chunk in bv.iter_chunks(overlap=32):
            idx = chunk.find(b"BSJB")
            if idx == -1:
                continue
            off = base_off + idx
            hdr = bv.read_at(off, 32)
            if len(hdr) < 20:
                continue
            major, minor, _res, ver_len = struct.unpack_from("<HHII", hdr, 4)
            if ver_len == 0 or ver_len > 256:
                continue
            ver_str = bv.read_at(off + 16, ver_len).split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            flags_pos = off + 16 + ((ver_len + 3) & ~3)
            tail = bv.read_at(flags_pos, 4)
            if len(tail) < 4:
                continue
            _flags, n_streams = struct.unpack_from("<HH", tail, 0)
            streams: list[dict[str, Any]] = []
            spos = flags_pos + 4
            for _ in range(min(n_streams, 16)):
                sh = bv.read_at(spos, 40)
                if len(sh) < 12:
                    break
                s_off, s_sz = struct.unpack_from("<II", sh, 0)
                s_name = sh[8:].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                streams.append({"name": s_name, "offset": s_off, "size": s_sz})
                aligned = (len(s_name) + 1 + 3) & ~3
                spos += 8 + aligned
            return {
                "ok": True,
                "clr_detected": True,
                "metadata_offset": hex(off),
                "version": f"{major}.{minor}",
                "runtime": ver_str,
                "streams": streams,
            }
    return {"ok": True, "clr_detected": False, "streams": []}
