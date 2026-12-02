"""JCS canonicalization and domain-separated hashing for PAP v0.1."""

import hashlib
import json
import re
import struct

MAX_SAFE_INT = 2**53 - 1
MIN_SAFE_INT = -(2**53 - 1)


class CanonicalError(Exception):
    pass


def _utf16_units(s):
    units = []
    for ch in s:
        cp = ord(ch)
        if cp <= 0xFFFF:
            units.append(cp)
        else:
            cp -= 0x10000
            units.append(0xD800 + (cp >> 10))
            units.append(0xDC00 + (cp & 0x3FF))
    return units


def _parse_int_token(tok):
    if tok == "-0":
        raise CanonicalError("negative zero is invalid")
    if not re.fullmatch(r"-?(0|[1-9][0-9]*)", tok):
        raise CanonicalError("invalid integer token: %r" % tok)
    val = int(tok)
    if val < MIN_SAFE_INT or val > MAX_SAFE_INT:
        raise CanonicalError("integer out of I-JSON range")
    return val


def _check_lone_surrogates(obj):
    if isinstance(obj, str):
        for ch in obj:
            cp = ord(ch)
            if 0xD800 <= cp <= 0xDFFF:
                raise CanonicalError("lone surrogate in string")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _check_lone_surrogates(k)
            _check_lone_surrogates(v)
    elif isinstance(obj, list):
        for x in obj:
            _check_lone_surrogates(x)


def parse_json_strict(text):
    """Parse JSON with duplicate-key rejection and I-JSON number rules."""
    if not isinstance(text, str):
        raise CanonicalError("text must be str")
    if text.startswith("\ufeff"):
        raise CanonicalError("BOM is not allowed")
    try:
        obj = json.loads(
            text,
            parse_int=_parse_int_token,
            parse_float=lambda x: (_ for _ in ()).throw(CanonicalError("floating point is invalid")),
            object_pairs_hook=_dup_hook,
        )
    except (json.JSONDecodeError, CanonicalError, ValueError) as e:
        raise CanonicalError(str(e))
    _check_lone_surrogates(obj)
    return obj


def _dup_hook(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise CanonicalError("duplicate object member name")
    return dict(pairs)


def jcs(obj):
    """Return canonical JSON string for an already-parsed object."""
    _check_lone_surrogates(obj)
    return _canon(obj)


def _canon(obj):
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, int) and not isinstance(obj, bool):
        if obj < MIN_SAFE_INT or obj > MAX_SAFE_INT:
            raise CanonicalError("integer out of range")
        return str(obj)
    if isinstance(obj, str):
        return _jcs_string(obj)
    if isinstance(obj, list):
        return "[" + ",".join(_canon(x) for x in obj) + "]"
    if isinstance(obj, dict):
        keys = sorted(obj.keys(), key=_utf16_units)
        parts = []
        for k in keys:
            if not isinstance(k, str):
                raise CanonicalError("object key must be string")
            parts.append(_jcs_string(k) + ":" + _canon(obj[k]))
        return "{" + ",".join(parts) + "}"
    raise CanonicalError("unsupported value type %r" % type(obj))


def _jcs_string(s):
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == '\\':
            out.append('\\\\')
        elif ch == '\b':
            out.append('\\b')
        elif ch == '\t':
            out.append('\\t')
        elif ch == '\n':
            out.append('\\n')
        elif ch == '\f':
            out.append('\\f')
        elif ch == '\r':
            out.append('\\r')
        elif cp < 0x20:
            out.append('\\u%04x' % cp)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def H(domain, octets):
    if isinstance(octets, str):
        octets = octets.encode("utf-8")
    return "sha256:" + hashlib.sha256(domain.encode("ascii") + b"\x00" + octets).hexdigest()


def sha256_hex(octets):
    if isinstance(octets, str):
        octets = octets.encode("utf-8")
    return hashlib.sha256(octets).hexdigest()


def digest_with_domain(domain, octets):
    return H(domain, octets)
