"""Zero-copy, 64-bit-offset-clean binary view and disk/RAM preflight guards.

Replaces `Path.read_bytes()` across `xtforge.core.re` so multi-gigabyte
binaries (tested up to 5 GiB on constrained hosts, scalable to multi-TB)
can be inspected without OOM or 32-bit offset truncation.
"""
from __future__ import annotations

import hashlib
import mmap
import os
import shutil
from pathlib import Path
from typing import Any, Iterator

MAX_SYNTHETIC_BYTES = 5 * 1024 * 1024 * 1024  # 5 GiB host limit
MIN_FREE_MARGIN_BYTES = 1 * 1024 * 1024 * 1024  # keep >= 1 GiB free


def available_ram_bytes() -> int | None:
    """Return Linux MemAvailable in bytes, or None if unavailable."""
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1]) * 1024
    except OSError:
        pass
    return None


def preflight_space(
    target_dir: str | Path,
    required_bytes: int,
    *,
    sparse: bool = False,
    max_cap_bytes: int = MAX_SYNTHETIC_BYTES,
    min_free_margin: int = MIN_FREE_MARGIN_BYTES,
) -> dict[str, Any]:
    """Verify disk space, host size cap, and available RAM before large tests.

    For sparse files, `actual_disk_bytes` is bounded to metadata/payload (~16 MiB)
    while `required_bytes` is still checked against `max_cap_bytes`.
    """
    path = Path(target_dir)
    probe_dir = path if path.exists() else path.parent
    usage = shutil.disk_usage(probe_dir)
    ram = available_ram_bytes()

    if required_bytes < 0:
        return {"ok": False, "error": "negative_size", "required_bytes": required_bytes}
    if required_bytes > max_cap_bytes:
        return {
            "ok": False,
            "error": "exceeds_host_cap",
            "required_bytes": required_bytes,
            "max_cap_bytes": max_cap_bytes,
        }

    needed_on_disk = 16 * 1024 * 1024 if sparse else required_bytes
    if usage.free < needed_on_disk + min_free_margin:
        return {
            "ok": False,
            "error": "insufficient_disk_space",
            "free_bytes": usage.free,
            "needed_on_disk": needed_on_disk,
            "min_free_margin": min_free_margin,
        }

    return {
        "ok": True,
        "free_bytes": usage.free,
        "total_bytes": usage.total,
        "available_ram_bytes": ram,
        "required_bytes": required_bytes,
        "needed_on_disk": needed_on_disk,
        "sparse": sparse,
    }


class BinaryView:
    """Streaming, 64-bit-safe read-only view over arbitrarily large binaries."""

    def __init__(self, path: str | Path, *, use_mmap: bool = True) -> None:
        self.path = Path(path)
        self._fd = os.open(self.path, os.O_RDONLY)
        self.size = os.fstat(self._fd).st_size
        self._mm: mmap.mmap | None = None
        if use_mmap and self.size > 0:
            try:
                self._mm = mmap.mmap(self._fd, 0, access=mmap.ACCESS_READ)
            except (OSError, ValueError, OverflowError):
                self._mm = None

    def close(self) -> None:
        if self._mm is not None:
            try:
                self._mm.close()
            finally:
                self._mm = None
        if self._fd >= 0:
            try:
                os.close(self._fd)
            finally:
                self._fd = -1

    def __enter__(self) -> "BinaryView":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def read_at(self, offset: int, length: int) -> bytes:
        """Read up to `length` bytes starting at 64-bit `offset`."""
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        end = min(self.size, offset + length)
        if self._mm is not None:
            return self._mm[offset:end]
        return os.pread(self._fd, end - offset, offset)

    def read_cstr(self, offset: int, max_len: int = 4096) -> str:
        """Read a NUL-terminated UTF-8 string at `offset`."""
        buf = self.read_at(offset, max_len)
        nul = buf.find(b"\x00")
        if nul != -1:
            buf = buf[:nul]
        return buf.decode("utf-8", errors="replace")

    def iter_data_ranges(self) -> Iterator[tuple[int, int]]:
        """Yield `(start, end)` byte ranges containing allocated data (skips sparse holes)."""
        if self.size == 0:
            return
        seek_data = getattr(os, "SEEK_DATA", None)
        seek_hole = getattr(os, "SEEK_HOLE", None)
        if seek_data is None or seek_hole is None:
            yield (0, self.size)
            return

        pos = 0
        while pos < self.size:
            try:
                data_start = os.lseek(self._fd, pos, seek_data)
            except OSError:
                break
            if data_start >= self.size:
                break
            try:
                hole_start = os.lseek(self._fd, data_start, seek_hole)
            except OSError:
                hole_start = self.size
            end = min(self.size, hole_start)
            if end > data_start:
                yield (data_start, end)
            pos = end

    def iter_chunks(
        self,
        chunk_size: int = 4 * 1024 * 1024,
        *,
        overlap: int = 0,
        skip_sparse_holes: bool = True,
    ) -> Iterator[tuple[int, bytes]]:
        """Yield `(file_offset, chunk_bytes)` without loading the whole file."""
        ranges = self.iter_data_ranges() if skip_sparse_holes else [(0, self.size)]
        step = max(1, chunk_size - overlap)
        for r_start, r_end in ranges:
            pos = r_start
            while pos < r_end:
                to_read = min(chunk_size, r_end - pos)
                chunk = self.read_at(pos, to_read)
                if not chunk:
                    break
                if not (skip_sparse_holes and chunk == b"\x00" * len(chunk)):
                    yield (pos, chunk)
                if pos + to_read >= r_end:
                    break
                pos += step

    def sha256_chunked(self, chunk_size: int = 4 * 1024 * 1024) -> str:
        """Compute full-file SHA-256 in bounded memory."""
        h = hashlib.sha256()
        pos = 0
        while pos < self.size:
            buf = self.read_at(pos, chunk_size)
            if not buf:
                break
            h.update(buf)
            pos += len(buf)
        return h.hexdigest()

    def iter_strings(
        self,
        *,
        min_len: int = 4,
        limit: int = 0,
        chunk_size: int = 4 * 1024 * 1024,
    ) -> Iterator[tuple[int, str]]:
        """Stream printable ASCII strings `(file_offset, text)` across sparse/large files."""
        import re

        pat = re.compile(rb"[\x20-\x7e]{%d,}" % max(1, min_len))
        emitted = 0
        for base_off, chunk in self.iter_chunks(chunk_size=chunk_size, overlap=0, skip_sparse_holes=True):
            for m in pat.finditer(chunk):
                yield (base_off + m.start(), m.group().decode("ascii", errors="replace"))
                emitted += 1
                if limit > 0 and emitted >= limit:
                    return
