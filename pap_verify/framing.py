"""Length-prefixed record framing (PAP v0.1)."""

import struct


def _b(x):
    if isinstance(x, str):
        return x.encode("utf-8")
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    raise TypeError("part must be str or bytes")


def frame_record(tag, parts):
    tag_b = tag.encode("utf-8")
    out = struct.pack(">I", len(tag_b)) + tag_b
    out += struct.pack(">I", len(parts))
    for p in parts:
        pb = _b(p)
        out += struct.pack(">I", len(pb)) + pb
    return out


def frame_records(records):
    # records: list of (tag, parts)
    out = b""
    for tag, parts in records:
        out += frame_record(tag, parts)
    return out
