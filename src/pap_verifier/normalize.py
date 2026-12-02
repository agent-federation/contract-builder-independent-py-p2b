def normalize_input_bytes(raw, mode):
    if mode == 'none':
        return raw
    # lf
    if b'\x00' in raw:
        return raw
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        return raw
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    return text.encode('utf-8')
