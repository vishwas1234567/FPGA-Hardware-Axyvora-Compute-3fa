"""Minimal CBOR (RFC 8949) for WebAuthn: decode, plus encode for tests and the
device simulator. Integers, byte/text strings, arrays, maps, true/false/null.
Definite and indefinite lengths are decoded; floats and tags are rejected
because WebAuthn never uses them in the fields this server reads."""


class CBORError(ValueError):
    pass


MAX_DEPTH = 16
MAX_ITEMS = 4096


def _uint(data: bytes, i: int, info: int):
    if info < 24:
        return info, i
    n = {24: 1, 25: 2, 26: 4, 27: 8}.get(info)
    if n is None:
        raise CBORError("bad additional info")
    if i + n > len(data):
        raise CBORError("truncated")
    return int.from_bytes(data[i:i + n], "big"), i + n


def _item(data: bytes, i: int, depth: int):
    if depth > MAX_DEPTH:
        raise CBORError("nested too deeply")
    if i >= len(data):
        raise CBORError("truncated")
    ib = data[i]
    major, info = ib >> 5, ib & 0x1F
    i += 1
    if major in (2, 3, 4, 5) and info == 31:               # indefinite length
        return _indefinite(data, i, major, depth)
    if major == 7:
        if info == 20:
            return False, i
        if info == 21:
            return True, i
        if info in (22, 23):
            return None, i
        raise CBORError("floats / simple values not supported")
    val, i = _uint(data, i, info)
    if major == 0:
        return val, i
    if major == 1:
        return -1 - val, i
    if major in (2, 3):
        if i + val > len(data):
            raise CBORError("truncated string")
        raw = data[i:i + val]
        i += val
        if major == 3:
            try:
                return raw.decode("utf-8"), i
            except UnicodeDecodeError:
                raise CBORError("bad utf-8")
        return bytes(raw), i
    if major == 4:
        if val > MAX_ITEMS:
            raise CBORError("array too long")
        out = []
        for _ in range(val):
            v, i = _item(data, i, depth + 1)
            out.append(v)
        return out, i
    if major == 5:
        if val > MAX_ITEMS:
            raise CBORError("map too long")
        out = {}
        for _ in range(val):
            k, i = _item(data, i, depth + 1)
            if isinstance(k, (list, dict)):
                raise CBORError("unhashable map key")
            v, i = _item(data, i, depth + 1)
            if k in out:
                raise CBORError("duplicate map key")
            out[k] = v
        return out, i
    raise CBORError("tags not supported")


def _indefinite(data, i, major, depth):
    if major in (2, 3):
        parts = []
        while True:
            if i >= len(data):
                raise CBORError("truncated")
            if data[i] == 0xFF:
                i += 1
                break
            if data[i] >> 5 != major:
                raise CBORError("bad chunk")
            v, i = _item(data, i, depth + 1)
            parts.append(v)
        return (b"".join(parts) if major == 2 else "".join(parts)), i
    out = [] if major == 4 else {}
    while True:
        if i >= len(data):
            raise CBORError("truncated")
        if data[i] == 0xFF:
            return out, i + 1
        if len(out) > MAX_ITEMS:
            raise CBORError("too long")
        k, i = _item(data, i, depth + 1)
        if major == 4:
            out.append(k)
        else:
            v, i = _item(data, i, depth + 1)
            out[k] = v


def decode(data: bytes):
    """Decode exactly one item; trailing bytes are an error."""
    v, i = _item(bytes(data), 0, 0)
    if i != len(data):
        raise CBORError("trailing bytes")
    return v


def decode_prefix(data: bytes):
    """Decode one item from the start; returns (item, bytes_used)."""
    return _item(bytes(data), 0, 0)


def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | info]) + n.to_bytes(size, "big")
    raise CBORError("too large")


def encode(v) -> bytes:
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)):
        return _head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode()
        return _head(3, len(b)) + b
    if isinstance(v, (list, tuple)):
        return _head(4, len(v)) + b"".join(encode(x) for x in v)
    if isinstance(v, dict):
        # canonical CTAP2 order: shorter encoded key first, then bytewise
        items = sorted(((encode(k), encode(x)) for k, x in v.items()), key=lambda kv: (len(kv[0]), kv[0]))
        return _head(5, len(v)) + b"".join(k + x for k, x in items)
    raise CBORError(f"cannot encode {type(v).__name__}")
