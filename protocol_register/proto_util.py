# -*- coding: utf-8 -*-
"""Minimal protobuf / grpc-web helpers for accounts.x.ai AuthManagement."""

from __future__ import annotations

import struct
import urllib.parse
from typing import Any, Optional


def pb_varint(n: int) -> bytes:
    out = bytearray()
    n = int(n)
    while True:
        if n < 0x80:
            out.append(n)
            break
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    return bytes(out)


def pb_key(field: int, wire: int) -> bytes:
    return pb_varint((int(field) << 3) | int(wire))


def pb_string(field: int, value: str) -> bytes:
    data = str(value or "").encode("utf-8")
    return pb_key(field, 2) + pb_varint(len(data)) + data


def pb_bytes(field: int, value: bytes) -> bytes:
    data = value or b""
    return pb_key(field, 2) + pb_varint(len(data)) + data


def pb_varint_field(field: int, value: int) -> bytes:
    return pb_key(field, 0) + pb_varint(int(value))


def pb_message(field: int, msg: bytes) -> bytes:
    return pb_bytes(field, msg)


def grpc_web_frame(msg: bytes) -> bytes:
    data = msg or b""
    return b"\x00" + struct.pack(">I", len(data)) + data


def parse_grpc_web_response(resp: Any) -> dict[str, Any]:
    """Parse grpc-web / connect unary response from curl_cffi response."""
    status = resp.headers.get("grpc-status")
    message = resp.headers.get("grpc-message", "") or ""
    if message:
        message = urllib.parse.unquote(message)
    body = resp.content or b""
    frames: list[tuple[int, bytes]] = []
    i = 0
    while i + 5 <= len(body):
        flags = body[i]
        length = struct.unpack(">I", body[i + 1 : i + 5])[0]
        data = body[i + 5 : i + 5 + length]
        i += 5 + length
        frames.append((flags, data))
    payload = b""
    for flags, data in frames:
        if flags & 0x80:
            text = data.decode("utf-8", errors="replace")
            for line in text.split("\r\n"):
                if line.lower().startswith("grpc-status:"):
                    status = line.split(":", 1)[1].strip()
                elif line.lower().startswith("grpc-message:"):
                    message = urllib.parse.unquote(line.split(":", 1)[1].strip())
        else:
            payload = data
    status_s = "" if status is None else str(status).strip()
    ok = status_s in ("", "0")
    return {
        "ok": ok,
        "http_status": getattr(resp, "status_code", None),
        "grpc_status": status_s if status_s != "" else ("0" if ok else ""),
        "grpc_message": message,
        "data": payload,
        "frames": frames,
        "raw_len": len(body),
    }


def pb_decode_strings(data: bytes) -> list[tuple[int, str]]:
    """Best-effort decode length-delimited string fields."""
    out: list[tuple[int, str]] = []
    i = 0
    body = data or b""
    while i < len(body):
        try:
            key, n = _read_varint(body, i)
            i = n
            field = key >> 3
            wire = key & 7
            if wire == 0:
                _, i = _read_varint(body, i)
            elif wire == 2:
                length, i = _read_varint(body, i)
                chunk = body[i : i + length]
                i += length
                try:
                    out.append((field, chunk.decode("utf-8")))
                except Exception:
                    out.append((field, chunk.hex()))
            elif wire == 5:
                i += 4
            elif wire == 1:
                i += 8
            else:
                break
        except Exception:
            break
    return out


def _read_varint(buf: bytes, i: int) -> tuple[int, int]:
    shift = 0
    result = 0
    while i < len(buf):
        b = buf[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, i
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")
    raise ValueError("truncated varint")
