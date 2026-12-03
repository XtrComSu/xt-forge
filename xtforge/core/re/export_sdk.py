"""SDK exporter (`re export-sdk`) for C++ headers, Cheat Engine `.ct`, and ReClass.NET `.rcnet`."""
from __future__ import annotations

import html
from typing import Any


def export_cpp_header(struct_name: str, fields: list[dict[str, Any]], total_size: int) -> str:
    """Emit a C++ header with `static_assert(offsetof(...))` checks."""
    lines = [
        "#pragma once",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        f"struct {struct_name} {{",
    ]
    for f in fields:
        lines.append(f"    // offset {hex(int(f['offset']))}, size {f['size']} ({f.get('type', 'uint8_t')})")
        lines.append(f"    uint8_t {f['name']}[{int(f['size'])}];")
    lines.append("};")
    for f in fields:
        lines.append(f"static_assert(offsetof({struct_name}, {f['name']}) == {hex(int(f['offset']))});")
    lines.append(f"static_assert(sizeof({struct_name}) >= {total_size});")
    return "\n".join(lines) + "\n"


def export_cheat_engine_ct(entries: list[dict[str, str]]) -> str:
    """Emit a Cheat Engine `.ct` XML table."""
    out = ['<?xml version="1.0" encoding="utf-8"?>', "<CheatTable>", "  <CheatEntries>"]
    for idx, e in enumerate(entries, start=1):
        desc = html.escape(e.get("name", f"entry_{idx}"))
        addr = html.escape(e.get("address", "0"))
        vtype = html.escape(e.get("type", "8 Bytes"))
        out.extend([
            "    <CheatEntry>",
            f"      <ID>{idx}</ID>",
            f"      <Description>\"{desc}\"</Description>",
            f"      <VariableType>{vtype}</VariableType>",
            f"      <Address>{addr}</Address>",
            "    </CheatEntry>",
        ])
    out.extend(["  </CheatEntries>", "</CheatTable>"])
    return "\n".join(out) + "\n"


def export_reclass_rcnet(struct_name: str, fields: list[dict[str, Any]]) -> str:
    """Emit a ReClass.NET `.rcnet` XML class definition."""
    out = ['<?xml version="1.0" encoding="utf-8"?>', "<ReClassProject>", "  <Classes>",
           f'    <Class Name="{html.escape(struct_name)}">']
    for f in fields:
        out.append(
            f'      <Node Name="{html.escape(str(f["name"]))}" Offset="{int(f["offset"])}" Size="{int(f["size"])}" />'
        )
    out.extend(["    </Class>", "  </Classes>", "</ReClassProject>"])
    return "\n".join(out) + "\n"
