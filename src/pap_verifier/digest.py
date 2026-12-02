import hashlib
import struct

def H(domain, octets):
    if isinstance(octets, str):
        octets = octets.encode('utf-8')
    h = hashlib.sha256()
    h.update(domain.encode('ascii') + b'\x00')
    h.update(octets)
    return 'sha256:' + h.hexdigest()

def frame_record(tag, parts):
    out = bytearray()
    tb = tag.encode('utf-8')
    out += struct.pack('>I', len(tb)) + tb
    out += struct.pack('>I', len(parts))
    for p in parts:
        if isinstance(p, str):
            b = p.encode('utf-8')
        elif isinstance(p, (bytes, bytearray)):
            b = bytes(p)
        else:
            raise TypeError('part must be str/bytes')
        out += struct.pack('>I', len(b)) + b
    return bytes(out)

def frame_concat(records):
    # records: list of (tag, parts)
    out = bytearray()
    for tag, parts in records:
        out += frame_record(tag, parts)
    return bytes(out)
