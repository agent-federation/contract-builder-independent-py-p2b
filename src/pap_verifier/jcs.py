import json

def _escape(s):
    out = []
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == '\\':
            out.append('\\\\')
        elif cp < 0x20:
            if ch == '\b':
                out.append('\\b')
            elif ch == '\f':
                out.append('\\f')
            elif ch == '\n':
                out.append('\\n')
            elif ch == '\r':
                out.append('\\r')
            elif ch == '\t':
                out.append('\\t')
            else:
                out.append('\\u%04x' % cp)
        else:
            out.append(ch)
    return '"' + ''.join(out) + '"'

def canonical(obj):
    if obj is None:
        return 'null'
    if obj is True:
        return 'true'
    if obj is False:
        return 'false'
    if isinstance(obj, int) and not isinstance(obj, bool):
        if obj < -(2**53-1) or obj > (2**53-1):
            raise ValueError('integer out of range')
        return str(obj)
    if isinstance(obj, float):
        raise ValueError('float not allowed in JCS core')
    if isinstance(obj, str):
        return _escape(obj)
    if isinstance(obj, list):
        return '[' + ','.join(canonical(x) for x in obj) + ']'
    if isinstance(obj, dict):
        def utf16_key(s):
            units = []
            for ch in s:
                cp = ord(ch)
                if cp > 0xFFFF:
                    cp -= 0x10000
                    units.append(0xD800 + (cp >> 10))
                    units.append(0xDC00 + (cp & 0x3FF))
                else:
                    units.append(cp)
            return units
        keys = sorted(obj.keys(), key=utf16_key)
        # sort by UTF-16 code units approximated by code point for our data
        return '{' + ','.join(_escape(k) + ':' + canonical(obj[k]) for k in keys) + '}'
    raise ValueError('unsupported type for JCS: %r' % type(obj))

def jcs_bytes(obj):
    return canonical(obj).encode('utf-8')
