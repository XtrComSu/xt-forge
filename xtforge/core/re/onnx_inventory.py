"""`re onnx inventory` — inventory ONNX models without the `onnx` Python package.

issues.md §2 item 11: "Inventory ONNX models without Python libs ... wrote a varint
protobuf parser." ONNX's wire format is plain protobuf; the handful of fields this
needs (producer, IR version, graph I/O shapes and dtypes) can be read with a small
generic tag/varint walker against the public, stable `onnx.proto` field numbers,
without generating or vendoring the full schema.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

# onnx.proto field numbers (stable, public schema — not reproduced in full, just
# the fields this inventory reads).
_MODEL_PRODUCER_NAME = 3
_MODEL_PRODUCER_VERSION = 4
_MODEL_IR_VERSION = 1
_MODEL_GRAPH = 7
_GRAPH_NODE = 1
_GRAPH_NAME = 2
_GRAPH_INITIALIZER = 5
_GRAPH_INPUT = 11
_GRAPH_OUTPUT = 12
_VALUEINFO_NAME = 1
_VALUEINFO_TYPE = 2
_TYPEPROTO_TENSOR = 1
_TENSOR_ELEM_TYPE = 1
_TENSOR_SHAPE = 2
_SHAPE_DIM = 1
_DIM_VALUE = 1
_DIM_PARAM = 2

_ELEM_TYPE_NAMES = {
    1: "float32", 2: "uint8", 3: "int8", 4: "uint16", 5: "int16", 6: "int32",
    7: "int64", 8: "string", 9: "bool", 10: "float16", 11: "float64",
    12: "uint32", 13: "uint64", 14: "complex64", 15: "complex128", 16: "bfloat16",
}

# Wire types.
_WT_VARINT, _WT_FIXED64, _WT_LENDELIM, _WT_FIXED32 = 0, 1, 2, 5


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = buf[pos]
        result |= (b & 0x7F) << shift
        pos += 1
        if not (b & 0x80):
            return result, pos
        shift += 7


def _walk_fields(buf: bytes) -> dict[int, list[Any]]:
    """One pass over a protobuf message, grouping raw values by field number.
    Length-delimited fields come back as bytes (the caller decides message vs.
    string vs. packed-repeated); varints come back as int."""
    fields: dict[int, list[Any]] = {}
    pos, n = 0, len(buf)
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        field_no, wire_type = tag >> 3, tag & 0x7
        if wire_type == _WT_VARINT:
            value, pos = _read_varint(buf, pos)
        elif wire_type == _WT_LENDELIM:
            length, pos = _read_varint(buf, pos)
            value = buf[pos:pos + length]
            pos += length
        elif wire_type == _WT_FIXED64:
            value = buf[pos:pos + 8]
            pos += 8
        elif wire_type == _WT_FIXED32:
            value = buf[pos:pos + 4]
            pos += 4
        else:
            raise ValueError(f"unsupported wire type {wire_type} at offset {pos}")
        fields.setdefault(field_no, []).append(value)
    return fields


def _str(fields: dict[int, list[Any]], field_no: int) -> str:
    vals = fields.get(field_no)
    if not vals or not isinstance(vals[-1], bytes):
        return ""
    return vals[-1].decode("utf-8", errors="replace")


def _parse_value_info(buf: bytes) -> dict[str, Any]:
    f = _walk_fields(buf)
    name = _str(f, _VALUEINFO_NAME)
    elem_type, dims = None, []
    type_vals = f.get(_VALUEINFO_TYPE)
    if type_vals and isinstance(type_vals[-1], bytes):
        tf = _walk_fields(type_vals[-1])
        tensor_vals = tf.get(_TYPEPROTO_TENSOR)
        if tensor_vals and isinstance(tensor_vals[-1], bytes):
            tt = _walk_fields(tensor_vals[-1])
            et = tt.get(_TENSOR_ELEM_TYPE)
            if et:
                elem_type = _ELEM_TYPE_NAMES.get(et[-1], f"unknown({et[-1]})")
            shape_vals = tt.get(_TENSOR_SHAPE)
            if shape_vals and isinstance(shape_vals[-1], bytes):
                sf = _walk_fields(shape_vals[-1])
                for dim_buf in sf.get(_SHAPE_DIM, []):
                    if not isinstance(dim_buf, bytes):
                        continue
                    df = _walk_fields(dim_buf)
                    if _DIM_VALUE in df:
                        dims.append(df[_DIM_VALUE][-1])
                    elif _DIM_PARAM in df:
                        dims.append(_str(df, _DIM_PARAM))
                    else:
                        dims.append(None)
    return {"name": name, "dtype": elem_type, "shape": dims}


def inspect_onnx(path: str | Path) -> dict[str, Any]:
    """Read one .onnx file's producer/version and graph input/output shapes."""
    p = Path(path)
    try:
        data = p.read_bytes()
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    try:
        model = _walk_fields(data)
        graph_vals = model.get(_MODEL_GRAPH)
        graph: dict[int, list[Any]] = {}
        if graph_vals and isinstance(graph_vals[-1], bytes):
            graph = _walk_fields(graph_vals[-1])
        inputs = [_parse_value_info(b) for b in graph.get(_GRAPH_INPUT, []) if isinstance(b, bytes)]
        outputs = [_parse_value_info(b) for b in graph.get(_GRAPH_OUTPUT, []) if isinstance(b, bytes)]
        return {
            "ok": True, "path": str(p), "bytes": len(data),
            "producer_name": _str(model, _MODEL_PRODUCER_NAME),
            "producer_version": _str(model, _MODEL_PRODUCER_VERSION),
            "ir_version": (model.get(_MODEL_IR_VERSION) or [None])[-1],
            "graph_name": _str(graph, _GRAPH_NAME) if graph else "",
            "node_count": len(graph.get(_GRAPH_NODE, [])),
            "initializer_count": len(graph.get(_GRAPH_INITIALIZER, [])),
            "inputs": inputs, "outputs": outputs,
        }
    except (IndexError, ValueError) as exc:
        return {"ok": False, "error": f"not a valid protobuf/onnx file: {exc}"}


def inventory(root: str | Path) -> dict[str, Any]:
    """Walk `root` for *.onnx files, reporting shape/dtype and flagging byte-
    identical duplicates (same sha256) — the two things a model-release audit
    actually needs without installing the 100+ MB `onnx` package."""
    root_dir = Path(root)
    if not root_dir.is_dir():
        return {"ok": False, "error": f"not_a_directory: {root_dir}"}

    models: list[dict[str, Any]] = []
    by_hash: dict[str, list[str]] = {}
    for onnx_path in sorted(root_dir.rglob("*.onnx")):
        data = onnx_path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        by_hash.setdefault(digest, []).append(str(onnx_path.relative_to(root_dir)))
        info = inspect_onnx(onnx_path)
        info["relative_path"] = str(onnx_path.relative_to(root_dir))
        info["sha256"] = digest
        models.append(info)

    duplicates = [paths for paths in by_hash.values() if len(paths) > 1]
    return {
        "ok": True, "root": str(root_dir), "model_count": len(models),
        "models": models, "duplicate_groups": duplicates,
    }
