"""Built-in OS & VM Type Information Library (`re til` / `re struct`)."""
from __future__ import annotations

from typing import Any

TIL_STRUCTS: dict[str, dict[str, Any]] = {
    "lua_TValue": {
        "size": 16,
        "arch": "64-bit",
        "fields": [
            {"name": "value", "offset": 0, "size": 8, "type": "union { GCObject* gc; void* p; double n; int b; }"},
            {"name": "tt", "offset": 8, "size": 4, "type": "int32_t (type tag; check client enum drift!)"},
            {"name": "extra", "offset": 12, "size": 4, "type": "int32_t"},
        ],
    },
    "std_shared_ptr": {
        "size": 16,
        "arch": "64-bit",
        "fields": [
            {"name": "__ptr_", "offset": 0, "size": 8, "type": "T*"},
            {"name": "__cntrl_", "offset": 8, "size": 8, "type": "__shared_weak_count*"},
        ],
    },
    "msvc_CompleteObjectLocator64": {
        "size": 36,
        "arch": "x86_64",
        "fields": [
            {"name": "signature", "offset": 0, "size": 4, "type": "uint32_t (1 for 64-bit)"},
            {"name": "offset", "offset": 4, "size": 4, "type": "uint32_t"},
            {"name": "cdOffset", "offset": 8, "size": 4, "type": "uint32_t"},
            {"name": "pTypeDescriptor", "offset": 12, "size": 4, "type": "RVA"},
            {"name": "pClassDescriptor", "offset": 16, "size": 4, "type": "RVA"},
            {"name": "pSelf", "offset": 20, "size": 4, "type": "RVA"},
        ],
    },
}

TIL_ENUMS: dict[str, dict[int, str]] = {
    "lua_Type_upstream": {
        -1: "LUA_TNONE", 0: "LUA_TNIL", 1: "LUA_TBOOLEAN", 2: "LUA_TLIGHTUSERDATA",
        3: "LUA_TNUMBER", 4: "LUA_TVECTOR", 5: "LUA_TSTRING", 6: "LUA_TFUNCTION",
        7: "LUA_TTHREAD", 8: "LUA_TUSERDATA", 9: "LUA_TTABLE",
    },
    "Win32_PAGE_PROTECTION": {
        0x01: "PAGE_NOACCESS", 0x02: "PAGE_READONLY", 0x04: "PAGE_READWRITE",
        0x10: "PAGE_EXECUTE", 0x20: "PAGE_EXECUTE_READ", 0x40: "PAGE_EXECUTE_READWRITE",
    },
    "Linux_PROT": {0x0: "PROT_NONE", 0x1: "PROT_READ", 0x2: "PROT_WRITE", 0x4: "PROT_EXEC"},
}


def lookup_til(name: str) -> dict[str, Any]:
    """Return a built-in struct or enum definition from the TIL library."""
    if name in TIL_STRUCTS:
        return {"ok": True, "kind": "struct", "name": name, **TIL_STRUCTS[name]}
    if name in TIL_ENUMS:
        return {"ok": True, "kind": "enum", "name": name, "values": TIL_ENUMS[name]}
    return {
        "ok": False,
        "error": f"unknown TIL entry: {name}",
        "available_structs": sorted(TIL_STRUCTS),
        "available_enums": sorted(TIL_ENUMS),
    }
