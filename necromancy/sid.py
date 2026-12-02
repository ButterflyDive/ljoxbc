# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
import base64
import struct


def decode_sid(data) -> str:
    """Decode a Windows SID from bytes, base64 string, or space-separated decimal."""
    if isinstance(data, str):
        data = data.strip()
        if ' ' in data:
            raw = bytes(int(x) for x in data.split())
        else:
            raw = base64.b64decode(data + '==')
    elif isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    else:
        raise ValueError(f"Unsupported SID input type: {type(data)}")

    if len(raw) < 8:
        raise ValueError("SID data too short")

    revision = raw[0]
    sub_count = raw[1]
    authority = int.from_bytes(raw[2:8], 'big')
    subs = struct.unpack_from(f'<{sub_count}I', raw, 8)
    return 'S-{}-{}-'.format(revision, authority) + '-'.join(str(s) for s in subs)


def rid_from_sid(sid: str) -> int:
    return int(sid.rsplit('-', 1)[-1])


WELL_KNOWN_RIDS = {
    500: 'Administrator',
    501: 'Guest',
    502: 'krbtgt',
    512: 'Domain Admins',
    513: 'Domain Users',
    514: 'Domain Guests',
    515: 'Domain Computers',
    516: 'Domain Controllers',
    518: 'Schema Admins',
    519: 'Enterprise Admins',
    520: 'Group Policy Creator Owners',
    521: 'Read-only Domain Controllers',
    553: 'RAS and IAS Servers',
}


def describe_sid(sid: str) -> str:
    rid = rid_from_sid(sid)
    name = WELL_KNOWN_RIDS.get(rid)
    return f'{sid}  ({name})' if name else sid
