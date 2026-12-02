import re
from datetime import datetime, timezone, timedelta

RFC3339_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$')

def parse_rfc3339(s):
    if not isinstance(s, str) or not RFC3339_RE.fullmatch(s):
        return None
    # leap second check
    # seconds at positions 17:19
    try:
        ss = int(s[17:19])
    except Exception:
        return None
    if ss > 59:
        return None
    txt = s
    if txt.endswith('Z'):
        txt = txt[:-1] + '+00:00'
    try:
        dt = datetime.fromisoformat(txt)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)

def format_utc(dt):
    dt = dt.astimezone(timezone.utc)
    base = dt.strftime('%Y-%m-%dT%H:%M:%S')
    micro = dt.microsecond
    if micro:
        frac = str(micro).rjust(6, '0').rstrip('0')
        base += '.' + frac
    return base + 'Z'

def now_utc():
    return datetime.now(timezone.utc)
