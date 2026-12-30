"""CborForgeKit — a zero-dependency CBOR (RFC 8949) codec.

Supports all major types, definite/indefinite lengths, tags, bignums,
half/single/double floats, simple values, canonical encoding, and the
CBOR diagnostic notation (both rendering and parsing a practical subset).
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import struct
import sys
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Iterable, Iterator

__version__ = "1.0.0"
__all__ = [
    "Tag", "SimpleValue", "Undefined", "UNDEFINED", "CborError",
    "encode", "decode", "decode_all", "iter_decode",
    "to_diagnostic", "from_diagnostic", "is_canonical", "validate",
    "half_to_float", "float_to_half", "main",
]


class CborError(ValueError):
    """Raised for malformed CBOR or unencodable values."""


@dataclass(frozen=True)
class Tag:
    number: int
    value: Any

    def __post_init__(self):
        if not isinstance(self.number, int) or isinstance(self.number, bool) or self.number < 0:
            raise CborError("tag number must be a non-negative int")


@dataclass(frozen=True)
class SimpleValue:
    value: int

    def __post_init__(self):
        if not isinstance(self.value, int) or not 0 <= self.value <= 255:
            raise CborError("simple value must be in 0..255")
        if self.value in (20, 21, 22, 23):
            raise CborError("use False/True/None/UNDEFINED for simple 20..23")


class _Undefined:
    _inst = None

    def __new__(cls):
        if cls._inst is None:
            cls._inst = super().__new__(cls)
        return cls._inst

    def __repr__(self):
        return "undefined"

    def __bool__(self):
        return False


Undefined = _Undefined
UNDEFINED = _Undefined()

# ---------------------------------------------------------------- encoding

def _head(major: int, arg: int) -> bytes:
    if arg < 0:
        raise CborError("negative argument")
    mt = major << 5
    if arg < 24:
        return bytes([mt | arg])
    if arg < 256:
        return bytes([mt | 24, arg])
    if arg < 65536:
        return bytes([mt | 25]) + arg.to_bytes(2, "big")
    if arg < 4294967296:
        return bytes([mt | 26]) + arg.to_bytes(4, "big")
    if arg < 18446744073709551616:
        return bytes([mt | 27]) + arg.to_bytes(8, "big")
    raise CborError("argument too large for 64-bit head")


def float_to_half(value: float) -> int:
    """Convert a Python float to IEEE 754 binary16 bits (round-to-nearest-even)."""
    bits = struct.unpack(">Q", struct.pack(">d", value))[0]
    sign = (bits >> 63) & 1
    exp = (bits >> 52) & 0x7FF
    frac = bits & ((1 << 52) - 1)
    if exp == 0x7FF:  # inf / nan
        return (sign << 15) | 0x7C00 | (0x200 if frac else 0)
    e = exp - 1023
    if e >= 16:
        return (sign << 15) | 0x7C00
    if e >= -14:
        half_exp = e + 15
        mant = frac >> 42
        rem = frac & ((1 << 42) - 1)
        halfway = 1 << 41
        if rem > halfway or (rem == halfway and mant & 1):
            mant += 1
            if mant == 1024:
                mant = 0
                half_exp += 1
                if half_exp >= 31:
                    return (sign << 15) | 0x7C00
        return (sign << 15) | (half_exp << 10) | mant
    # subnormal half (or zero)
    if e < -24:
        return sign << 15
    mant_full = frac | (1 << 52)
    shift = (-14 - e) + 42
    mant = mant_full >> shift
    rem = mant_full & ((1 << shift) - 1)
    halfway = 1 << (shift - 1)
    if rem > halfway or (rem == halfway and mant & 1):
        mant += 1
    return (sign << 15) | mant


def half_to_float(bits: int) -> float:
    sign = -1.0 if bits & 0x8000 else 1.0
    exp = (bits >> 10) & 0x1F
    frac = bits & 0x3FF
    if exp == 0:
        return sign * (frac / 1024.0) * 2 ** -14
    if exp == 31:
        return math.copysign(math.inf, sign) if frac == 0 else math.nan
    return sign * (1 + frac / 1024.0) * 2 ** (exp - 15)


def _encode_float(value: float) -> bytes:
    if math.isnan(value):
        return b"\xf9\x7e\x00"
    half = float_to_half(value)
    if half_to_float(half) == value or (math.isinf(value) and math.isinf(half_to_float(half))):
        return b"\xf9" + half.to_bytes(2, "big")
    try:
        single = struct.pack(">f", value)
    except OverflowError:
        single = None
    if single is not None and struct.unpack(">f", single)[0] == value:
        return b"\xfa" + single
    return b"\xfb" + struct.pack(">d", value)


def encode(obj: Any, *, canonical: bool = False, indefinite: bool = False) -> bytes:
    """Encode *obj* as CBOR.

    canonical: sort map keys by their encoded form (RFC 8949 §4.2.1).
    indefinite: use indefinite-length arrays/maps/strings where possible.
    Ints outside the 64-bit range become bignum tags 2/3 automatically.
    """
    out = bytearray()
    _encode_into(obj, out, canonical, indefinite)
    return bytes(out)


def _encode_into(obj, out: bytearray, canonical: bool, indefinite: bool) -> None:
    if obj is None:
        out += b"\xf6"
    elif obj is UNDEFINED:
        out += b"\xf7"
    elif obj is True:
        out += b"\xf5"
    elif obj is False:
        out += b"\xf4"
    elif isinstance(obj, Tag):
        out += _head(6, obj.number)
        _encode_into(obj.value, out, canonical, indefinite)
    elif isinstance(obj, SimpleValue):
        if obj.value < 24:
            out.append(0xE0 | obj.value)
        elif obj.value < 32:
            raise CborError("simple values 24..31 are reserved")
        else:
            out += bytes([0xF8, obj.value])
    elif isinstance(obj, int):
        if obj >= 0:
            if obj < 18446744073709551616:
                out += _head(0, obj)
            else:
                raw = obj.to_bytes((obj.bit_length() + 7) // 8, "big")
                out += _head(6, 2)
                _encode_into(raw, out, canonical, False)
        else:
            n = -1 - obj
            if n < 18446744073709551616:
                out += _head(1, n)
            else:
                raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
                out += _head(6, 3)
                _encode_into(raw, out, canonical, False)
    elif isinstance(obj, float):
        out += _encode_float(obj)
    elif isinstance(obj, Decimal):
        sign, digits, exp = obj.as_tuple()
        mantissa = 0
        for d in digits:
            mantissa = mantissa * 10 + d
        if sign:
            mantissa = -mantissa
        out += _head(6, 4)
        _encode_into([exp, mantissa], out, canonical, False)
    elif isinstance(obj, (bytes, bytearray, memoryview)):
        data = bytes(obj)
        if indefinite and len(data) > 0:
            out.append(0x5F)
            _encode_into(data, out, canonical, False)
            out.append(0xFF)
        else:
            out += _head(2, len(data))
            out += data
    elif isinstance(obj, str):
        data = obj.encode("utf-8")
        if indefinite and len(data) > 0:
            out.append(0x7F)
            _encode_into(obj, out, canonical, False)
            out.append(0xFF)
        else:
            out += _head(3, len(data))
            out += data
    elif isinstance(obj, (list, tuple)):
        if indefinite:
            out.append(0x9F)
            for item in obj:
                _encode_into(item, out, canonical, indefinite)
            out.append(0xFF)
        else:
            out += _head(4, len(obj))
            for item in obj:
                _encode_into(item, out, canonical, indefinite)
    elif isinstance(obj, dict):
        items = list(obj.items())
        if canonical:
            encoded = [(encode(k, canonical=True), k, v) for k, v in items]
            encoded.sort(key=lambda t: (len(t[0]), t[0]))
            items = [(k, v) for _, k, v in encoded]
        if indefinite:
            out.append(0xBF)
        else:
            out += _head(5, len(items))
        for k, v in items:
            _encode_into(k, out, canonical, False)
            _encode_into(v, out, canonical, indefinite)
        if indefinite:
            out.append(0xFF)
    elif isinstance(obj, (set, frozenset)):
        raise CborError("sets are not CBOR values; convert to list first")
    else:
        raise CborError(f"cannot encode {type(obj).__name__}")


# ---------------------------------------------------------------- decoding

class _Reader:
    __slots__ = ("data", "pos", "max_depth")

    def __init__(self, data: bytes, max_depth: int = 512):
        self.data = data
        self.pos = 0
        self.max_depth = max_depth

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise CborError("unexpected end of input")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def byte(self) -> int:
        return self.take(1)[0]

    def argument(self, ai: int):
        """Return (value, is_indefinite)."""
        if ai < 24:
            return ai, False
        if ai == 24:
            return self.byte(), False
        if ai == 25:
            return int.from_bytes(self.take(2), "big"), False
        if ai == 26:
            return int.from_bytes(self.take(4), "big"), False
        if ai == 27:
            return int.from_bytes(self.take(8), "big"), False
        if ai == 31:
            return None, True
        raise CborError(f"reserved additional information {ai}")


def _decode(reader: _Reader, depth: int = 0):
    if depth > reader.max_depth:
        raise CborError("nesting too deep")
    initial = reader.byte()
    major, ai = initial >> 5, initial & 0x1F
    if major == 7:
        return _decode_simple(reader, ai)
    arg, indefinite = reader.argument(ai)
    if major == 0:
        if indefinite:
            raise CborError("indefinite length not allowed for integers")
        return arg
    if major == 1:
        if indefinite:
            raise CborError("indefinite length not allowed for integers")
        return -1 - arg
    if major in (2, 3):
        return _decode_string(reader, major, arg, indefinite)
    if major == 4:
        items = []
        if indefinite:
            while True:
                if reader.pos < len(reader.data) and reader.data[reader.pos] == 0xFF:
                    reader.pos += 1
                    break
                items.append(_decode(reader, depth + 1))
        else:
            for _ in range(arg):
                items.append(_decode(reader, depth + 1))
        return items
    if major == 5:
        result = {}
        pairs = []
        if indefinite:
            while True:
                if reader.pos < len(reader.data) and reader.data[reader.pos] == 0xFF:
                    reader.pos += 1
                    break
                k = _decode(reader, depth + 1)
                v = _decode(reader, depth + 1)
                pairs.append((k, v))
        else:
            for _ in range(arg):
                k = _decode(reader, depth + 1)
                v = _decode(reader, depth + 1)
                pairs.append((k, v))
        for k, v in pairs:
            try:
                result[k] = v
            except TypeError:
                raise CborError(f"unhashable map key: {k!r}") from None
        return result
    # major == 6, tag
    if indefinite:
        raise CborError("indefinite length not allowed for tags")
    value = _decode(reader, depth + 1)
    if arg == 2 and isinstance(value, bytes):
        return int.from_bytes(value, "big") if value else 0
    if arg == 3 and isinstance(value, bytes):
        return -1 - (int.from_bytes(value, "big") if value else 0)
    if arg == 4 and isinstance(value, list) and len(value) == 2:
        exp, mantissa = value
        return Decimal(mantissa).scaleb(exp)
    return Tag(arg, value)


def _decode_string(reader: _Reader, major: int, arg, indefinite: bool):
    if not indefinite:
        raw = reader.take(arg)
        if major == 2:
            return raw
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CborError(f"invalid UTF-8 in text string: {exc}") from None
    chunks = []
    while True:
        if reader.pos >= len(reader.data):
            raise CborError("unexpected end in indefinite string")
        if reader.data[reader.pos] == 0xFF:
            reader.pos += 1
            break
        initial = reader.byte()
        if initial >> 5 != major:
            raise CborError("indefinite string chunk has wrong major type")
        chunk_arg, chunk_indef = reader.argument(initial & 0x1F)
        if chunk_indef:
            raise CborError("nested indefinite string chunk")
        chunks.append(reader.take(chunk_arg))
    raw = b"".join(chunks)
    if major == 2:
        return raw
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CborError(f"invalid UTF-8 in text string: {exc}") from None


def _decode_simple(reader: _Reader, ai: int):
    if ai < 20:
        return SimpleValue(ai)
    if ai == 20:
        return False
    if ai == 21:
        return True
    if ai == 22:
        return None
    if ai == 23:
        return UNDEFINED
    if ai == 24:
        v = reader.byte()
        if v < 32:
            raise CborError("simple value below 32 must use short form")
        return SimpleValue(v)
    if ai == 25:
        return half_to_float(int.from_bytes(reader.take(2), "big"))
    if ai == 26:
        return struct.unpack(">f", reader.take(4))[0]
    if ai == 27:
        return struct.unpack(">d", reader.take(8))[0]
    if ai == 31:
        raise CborError("unexpected break")
    raise CborError(f"reserved additional information {ai}")


def decode(data: bytes, *, max_depth: int = 512):
    """Decode exactly one CBOR data item; trailing bytes are an error."""
    reader = _Reader(bytes(data), max_depth)
    value = _decode(reader)
    if reader.pos != len(reader.data):
        raise CborError(f"{len(reader.data) - reader.pos} trailing byte(s)")
    return value


def iter_decode(data: bytes, *, max_depth: int = 512) -> Iterator:
    """Yield successive CBOR items from a byte string (a CBOR sequence)."""
    reader = _Reader(bytes(data), max_depth)
    while reader.pos < len(reader.data):
        yield _decode(reader)


def decode_all(data: bytes, *, max_depth: int = 512) -> list:
    return list(iter_decode(data, max_depth=max_depth))


def validate(data: bytes) -> bool:
    try:
        decode(data)
        return True
    except CborError:
        return False


def is_canonical(data: bytes) -> bool:
    """True if *data* is one item in RFC 8949 core deterministic encoding."""
    try:
        return encode(decode(data), canonical=True) == bytes(data)
    except CborError:
        return False


# ---------------------------------------------------------- diagnostic form

def to_diagnostic(value: Any) -> str:
    """Render a decoded value (or raw CBOR bytes) in diagnostic notation."""
    if isinstance(value, (bytes, bytearray)) and not _looks_like_value(value):
        pass  # bytes are a value themselves; render as h'..'
    return _diag(value)


def _looks_like_value(v) -> bool:
    return True


def _diag(v: Any) -> str:
    if v is None:
        return "null"
    if v is UNDEFINED:
        return "undefined"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, Tag):
        return f"{v.number}({_diag(v.value)})"
    if isinstance(v, SimpleValue):
        return f"simple({v.value})"
    if isinstance(v, float):
        if math.isnan(v):
            return "NaN"
        if math.isinf(v):
            return "Infinity" if v > 0 else "-Infinity"
        return repr(v)
    if isinstance(v, Decimal):
        return f"4([{v.as_tuple().exponent}, {int(v.scaleb(-v.as_tuple().exponent))}])"
    if isinstance(v, (bytes, bytearray)):
        return "h'" + bytes(v).hex() + "'"
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_diag(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(f"{_diag(k)}: {_diag(val)}" for k, val in v.items()) + "}"
    if isinstance(v, int):
        return str(v)
    raise CborError(f"cannot render {type(v).__name__}")


class _DiagParser:
    def __init__(self, text: str):
        self.text = text
        self.pos = 0

    def error(self, msg):
        raise CborError(f"diagnostic parse error at {self.pos}: {msg}")

    def skip(self):
        while self.pos < len(self.text) and self.text[self.pos] in " \t\r\n":
            self.pos += 1

    def peek(self) -> str:
        self.skip()
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def expect(self, ch: str):
        if self.peek() != ch:
            self.error(f"expected {ch!r}")
        self.pos += 1

    def parse(self):
        value = self.value()
        self.skip()
        if self.pos != len(self.text):
            self.error("trailing characters")
        return value

    def value(self):
        ch = self.peek()
        if self.text.startswith(("[_", "{_", "(_"), self.pos):
            pass  # handled below
        elif ch == "[":
            return self.array()
        elif ch == "{":
            return self.map()
        elif ch == '"':
            return self.string()
        elif self.text.startswith("h'", self.pos):
            return self.hex_bytes()
        if self.text.startswith("(_", self.pos):
            # indefinite string wrapper: (_ h'..', h'..') / (_ "a", "b")
            self.pos += 2
            parts = [self.value()]
            while self.peek() == ",":
                self.pos += 1
                parts.append(self.value())
            self.expect(")")
            if all(isinstance(p, bytes) for p in parts):
                return b"".join(parts)
            if all(isinstance(p, str) for p in parts):
                return "".join(parts)
            self.error("indefinite string chunks must share a type")
        if self.text.startswith("[_", self.pos):
            self.pos += 2
            items = []
            if self.peek() != "]":
                items.append(self.value())
                while self.peek() == ",":
                    self.pos += 1
                    items.append(self.value())
            self.expect("]")
            return items
        if self.text.startswith("{_", self.pos):
            self.pos += 2
            result = {}
            if self.peek() != "}":
                while True:
                    k = self.value()
                    self.expect(":")
                    result[k] = self.value()
                    if self.peek() == ",":
                        self.pos += 1
                        continue
                    break
            self.expect("}")
            return result
        return self.atom()

    def array(self):
        self.expect("[")
        items = []
        if self.peek() != "]":
            items.append(self.value())
            while self.peek() == ",":
                self.pos += 1
                items.append(self.value())
        self.expect("]")
        return items

    def map(self):
        self.expect("{")
        result = {}
        if self.peek() != "}":
            while True:
                k = self.value()
                self.expect(":")
                result[k] = self.value()
                if self.peek() == ",":
                    self.pos += 1
                    continue
                break
        self.expect("}")
        return result

    def string(self):
        start = self.pos
        self.pos += 1
        while self.pos < len(self.text):
            c = self.text[self.pos]
            if c == "\\":
                self.pos += 2
                continue
            if c == '"':
                self.pos += 1
                try:
                    return json.loads(self.text[start:self.pos])
                except json.JSONDecodeError as exc:
                    self.error(str(exc))
            self.pos += 1
        self.error("unterminated string")

    def hex_bytes(self):
        self.pos += 2
        end = self.text.find("'", self.pos)
        if end < 0:
            self.error("unterminated h'..'")
        hexpart = self.text[self.pos:end].replace(" ", "")
        self.pos = end + 1
        try:
            return bytes.fromhex(hexpart)
        except ValueError:
            self.error("bad hex in h'..'")

    def atom(self):
        self.skip()
        rest = self.text[self.pos:]
        for word, val in (("true", True), ("false", False), ("null", None),
                          ("undefined", UNDEFINED), ("Infinity", math.inf),
                          ("-Infinity", -math.inf), ("NaN", math.nan)):
            if rest.startswith(word):
                self.pos += len(word)
                return val
        if rest.startswith("simple("):
            self.pos += 7
            num = self.number()
            self.expect(")")
            return SimpleValue(int(num))
        # number, possibly a tag: 123(value)
        start = self.pos
        if self.pos < len(self.text) and self.text[self.pos] in "+-":
            self.pos += 1
        seen_digit = False
        while self.pos < len(self.text) and (self.text[self.pos].isdigit()):
            self.pos += 1
            seen_digit = True
        if not seen_digit:
            self.error("expected a value")
        if self.pos < len(self.text) and self.text[self.pos] == "(":
            tag_no = int(self.text[start:self.pos])
            if tag_no < 0:
                self.error("tag number must be non-negative")
            self.pos += 1
            inner = self.value()
            self.expect(")")
            if tag_no == 2 and isinstance(inner, bytes):
                return int.from_bytes(inner, "big") if inner else 0
            if tag_no == 3 and isinstance(inner, bytes):
                return -1 - (int.from_bytes(inner, "big") if inner else 0)
            return Tag(tag_no, inner)
        # float tail
        is_float = False
        if self.pos < len(self.text) and self.text[self.pos] == ".":
            is_float = True
            self.pos += 1
            while self.pos < len(self.text) and self.text[self.pos].isdigit():
                self.pos += 1
        if self.pos < len(self.text) and self.text[self.pos] in "eE":
            is_float = True
            self.pos += 1
            if self.pos < len(self.text) and self.text[self.pos] in "+-":
                self.pos += 1
            while self.pos < len(self.text) and self.text[self.pos].isdigit():
                self.pos += 1
        text = self.text[start:self.pos]
        return float(text) if is_float else int(text)

    def number(self):
        self.skip()
        start = self.pos
        while self.pos < len(self.text) and self.text[self.pos].isdigit():
            self.pos += 1
        if start == self.pos:
            self.error("expected number")
        return int(self.text[start:self.pos])


def from_diagnostic(text: str):
    """Parse CBOR diagnostic notation into a Python value."""
    return _DiagParser(text).parse()


# -------------------------------------------------------------------- CLI

def _jsonable(v: Any):
    if isinstance(v, bytes):
        return {"$bytes": v.hex()}
    if isinstance(v, Tag):
        return {"$tag": v.number, "value": _jsonable(v.value)}
    if isinstance(v, SimpleValue):
        return {"$simple": v.value}
    if v is UNDEFINED:
        return {"$undefined": True}
    if isinstance(v, Decimal):
        return {"$decimal": str(v)}
    if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
        return {"$float": repr(v)}
    if isinstance(v, list):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        out = {}
        for k, val in v.items():
            key = k if isinstance(k, str) else json.dumps(_jsonable(k), ensure_ascii=False)
            out[key] = _jsonable(val)
        return out
    return v


def _from_jsonable(v: Any):
    if isinstance(v, dict):
        if set(v) == {"$bytes"}:
            return bytes.fromhex(v["$bytes"])
        if set(v) == {"$tag", "value"}:
            return Tag(int(v["$tag"]), _from_jsonable(v["value"]))
        if set(v) == {"$simple"}:
            return SimpleValue(int(v["$simple"]))
        if set(v) == {"$undefined"}:
            return UNDEFINED
        if set(v) == {"$decimal"}:
            return Decimal(str(v["$decimal"]))
        return {k: _from_jsonable(val) for k, val in v.items()}
    if isinstance(v, list):
        return [_from_jsonable(x) for x in v]
    return v


def _read_input(arg: str, fmt: str) -> bytes:
    if arg == "-":
        raw = sys.stdin.buffer.read()
    else:
        raw = arg.encode()
    if fmt == "hex":
        return bytes.fromhex(raw.decode().strip().replace(" ", ""))
    if fmt == "base64":
        return base64.b64decode(raw.strip())
    return raw


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="cborforgekit", description="CBOR (RFC 8949) encode/decode tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("encode", help="JSON (or diagnostic with --diag) -> CBOR hex")
    p.add_argument("input", help="JSON text, or - for stdin")
    p.add_argument("--diag", action="store_true", help="input is diagnostic notation")
    p.add_argument("--canonical", action="store_true")
    p.add_argument("--indefinite", action="store_true")
    p.add_argument("--format", choices=["hex", "base64"], default="hex")

    p = sub.add_parser("decode", help="CBOR hex -> JSON")
    p.add_argument("input")
    p.add_argument("--format", choices=["hex", "base64"], default="hex")

    p = sub.add_parser("diag", help="CBOR hex -> diagnostic notation")
    p.add_argument("input")
    p.add_argument("--format", choices=["hex", "base64"], default="hex")

    p = sub.add_parser("validate", help="check CBOR hex validity/canonicality")
    p.add_argument("input")
    p.add_argument("--format", choices=["hex", "base64"], default="hex")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "encode":
            text = sys.stdin.read() if args.input == "-" else args.input
            value = from_diagnostic(text) if args.diag else _from_jsonable(json.loads(text))
            data = encode(value, canonical=args.canonical, indefinite=args.indefinite)
            print(data.hex() if args.format == "hex" else base64.b64encode(data).decode())
        elif args.cmd == "decode":
            value = decode(_read_input(args.input, args.format))
            print(json.dumps(_jsonable(value), ensure_ascii=False))
        elif args.cmd == "diag":
            print(to_diagnostic(decode(_read_input(args.input, args.format))))
        elif args.cmd == "validate":
            data = _read_input(args.input, args.format)
            ok = validate(data)
            print(json.dumps({"valid": ok, "canonical": is_canonical(data) if ok else False}))
            return 0 if ok else 1
    except (CborError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
