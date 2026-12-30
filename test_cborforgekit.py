import io
import math
import unittest
from contextlib import redirect_stdout
from decimal import Decimal

from cborforgekit import (
    UNDEFINED, CborError, SimpleValue, Tag, decode, decode_all, encode,
    float_to_half, from_diagnostic, half_to_float, is_canonical, main,
    to_diagnostic, validate,
)


def hx(s):
    return bytes.fromhex(s)


class TestRfcVectors(unittest.TestCase):
    # RFC 8949 Appendix A examples (hex -> value)
    VECTORS = [
        ("00", 0), ("01", 1), ("0a", 10), ("17", 23), ("1818", 24),
        ("1903e8", 1000), ("1a000f4240", 1000000),
        ("1b000000e8d4a51000", 1000000000000),
        ("1bffffffffffffffff", 18446744073709551615),
        ("c249010000000000000000", 18446744073709551616),
        ("20", -1), ("29", -10), ("3863", -100), ("3903e7", -1000),
        ("3bffffffffffffffff", -18446744073709551616),
        ("c349010000000000000000", -18446744073709551617),
        ("40", b""), ("4401020304", b"\x01\x02\x03\x04"),
        ("60", ""), ("6161", "a"), ("6449455446", "IETF"),
        ("62225c", '"\\'), ("62c3bc", "ü"), ("63e6b0b4", "水"),
        ("64f0908591", "\U00010151"),
        ("80", []), ("83010203", [1, 2, 3]),
        ("8301820203820405", [1, [2, 3], [4, 5]]),
        ("84030c182a1a000f4240", [3, 12, 42, 1000000]),
        ("a0", {}), ("a201020304", {1: 2, 3: 4}),
        ("a26161016162820203", {"a": 1, "b": [2, 3]}),
        ("826161a161626163", ["a", {"b": "c"}]),
        ("a56161614161626142616361436164614461656145",
         {"a": "A", "b": "B", "c": "C", "d": "D", "e": "E"}),
        ("f4", False), ("f5", True), ("f6", None),
        ("f93c00", 1.0), ("f93e00", 1.5), ("f97e00", math.nan),
        ("f97c00", math.inf), ("f9fc00", -math.inf),
        ("fa47c35000", 100000.0),
        ("fb7e37e43c8800759c", 1.0e300),
        ("fbc010666666666666", -4.1),
        ("c074323031332d30332d32315432303a30343a30305a",
         Tag(0, "2013-03-21T20:04:00Z")),
        ("c11a514b67b0", Tag(1, 1363896240)),
        ("c1fb41d452d9ec200000", Tag(1, 1363896240.5)),
        ("d74401020304", Tag(23, b"\x01\x02\x03\x04")),
        ("d8206449455446", Tag(32, "IETF")),
        ("f0", SimpleValue(16)), ("f820", SimpleValue(32)),
    ]

    def test_decode_vectors(self):
        for hexs, expected in self.VECTORS:
            got = decode(hx(hexs))
            if isinstance(expected, float) and math.isnan(expected):
                self.assertTrue(math.isnan(got), hexs)
            else:
                self.assertEqual(got, expected, hexs)

    def test_encode_vectors(self):
        for hexs, value in self.VECTORS:
            if isinstance(value, float) and math.isnan(value):
                self.assertEqual(encode(value).hex(), "f97e00")
            else:
                self.assertEqual(encode(value).hex(), hexs, repr(value))

    def test_undefined(self):
        self.assertIs(decode(hx("f7")), UNDEFINED)
        self.assertEqual(encode(UNDEFINED), hx("f7"))

    def test_indefinite(self):
        self.assertEqual(decode(hx("5f42010243030405ff")), b"\x01\x02\x03\x04\x05")
        self.assertEqual(decode(hx("7f657374726561646d696e67ff")), "streaming")
        self.assertEqual(decode(hx("9fff")), [])
        self.assertEqual(decode(hx("9f018202039f0405ffff")), [1, [2, 3], [4, 5]])
        self.assertEqual(decode(hx("bf61610161629f0203ffff")), {"a": 1, "b": [2, 3]})
        self.assertEqual(encode([1, 2], indefinite=True).hex(), "9f0102ff")
        self.assertEqual(encode({"a": 1}, indefinite=True).hex(), "bf616101ff")
        self.assertEqual(decode(encode("hello", indefinite=True)), "hello")
        self.assertEqual(decode(encode(b"\x01\x02", indefinite=True)), b"\x01\x02")


class TestRoundTrip(unittest.TestCase):
    def test_nested(self):
        obj = {"name": "水", "tags": [1, -2, 3.5, None, True], "raw": b"\x00\xff",
               "nested": {"x": [{"y": Tag(100, "z")}]}}
        self.assertEqual(decode(encode(obj)), obj)

    def test_int_boundaries(self):
        for n in (23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32,
                  2**64 - 1, 2**64, 2**100, -24, -25, -256, -257,
                  -(2**64), -(2**64) - 1, -(2**100)):
            self.assertEqual(decode(encode(n)), n, n)

    def test_float_shortest(self):
        self.assertEqual(encode(1.0).hex(), "f93c00")
        self.assertEqual(encode(100000.0).hex(), "fa47c35000")
        self.assertEqual(encode(1.1).hex(), "fb3ff199999999999a")
        self.assertEqual(encode(-0.0).hex(), "f98000")
        self.assertEqual(decode(encode(3.4028234663852886e38)), 3.4028234663852886e38)

    def test_half(self):
        self.assertEqual(half_to_float(0x3C00), 1.0)
        self.assertEqual(half_to_float(0x3555), 0.333251953125)
        self.assertEqual(float_to_half(1.0), 0x3C00)
        self.assertEqual(float_to_half(65504.0), 0x7BFF)
        self.assertTrue(math.isinf(half_to_float(0x7C00)))
        # subnormal half: smallest positive
        self.assertEqual(half_to_float(0x0001), 5.960464477539063e-08)
        self.assertEqual(float_to_half(5.960464477539063e-08), 0x0001)

    def test_decimal_tag4(self):
        self.assertEqual(decode(encode(Decimal("273.15"))), Decimal("273.15"))
        self.assertEqual(encode(Decimal("1.5")).hex(), "c482200f")

    def test_canonical_key_order(self):
        # keys 10, 100, "a", -1: encoded lengths 1,2,2,1 -> 0a,20,1864,6161? canonical sorts (len,bytes)
        data = encode({100: 1, 10: 2, "a": 3, -1: 4}, canonical=True)
        self.assertEqual(data.hex(), "a40a022004186401616103")
        self.assertTrue(is_canonical(data))
        self.assertFalse(is_canonical(encode({100: 1, 10: 2})))
        self.assertFalse(is_canonical(hx("1800")))  # non-shortest int
        self.assertFalse(is_canonical(hx("9f01ff")))  # indefinite

    def test_sequence(self):
        data = encode(1) + encode("a") + encode([2])
        self.assertEqual(decode_all(data), [1, "a", [2]])
        self.assertEqual(decode_all(b""), [])


class TestErrors(unittest.TestCase):
    def test_trailing(self):
        with self.assertRaises(CborError):
            decode(hx("0102"))

    def test_truncated(self):
        for bad in ("18", "1901", "62c3", "8301", "a101", "5f4201", "9f01", "c1"):
            with self.assertRaises(CborError, msg=bad):
                decode(hx(bad))

    def test_reserved(self):
        for bad in ("1c", "1d", "1e", "3c", "5e", "fc", "fd", "fe"):
            with self.assertRaises(CborError, msg=bad):
                decode(hx(bad))

    def test_break_outside(self):
        with self.assertRaises(CborError):
            decode(hx("ff"))

    def test_bad_utf8(self):
        with self.assertRaises(CborError):
            decode(hx("62fffe"))

    def test_unhashable_key(self):
        with self.assertRaises(CborError):
            decode(hx("a1810102"))

    def test_depth_limit(self):
        deep = b"\x81" * 600 + b"\x00"
        with self.assertRaises(CborError):
            decode(deep)

    def test_encode_unsupported(self):
        with self.assertRaises(CborError):
            encode({1, 2})
        with self.assertRaises(CborError):
            encode(object())

    def test_validate(self):
        self.assertTrue(validate(hx("a1616101")))
        self.assertFalse(validate(hx("a16161")))
        self.assertFalse(validate(b""))


class TestDiagnostic(unittest.TestCase):
    def test_render(self):
        self.assertEqual(to_diagnostic({1: 2, 3: 4}), "{1: 2, 3: 4}")
        self.assertEqual(to_diagnostic(b"\x01\x02"), "h'0102'")
        self.assertEqual(to_diagnostic(Tag(1, 1363896240)), "1(1363896240)")
        self.assertEqual(to_diagnostic([1, "a", None, True, UNDEFINED]),
                         '[1, "a", null, true, undefined]')
        self.assertEqual(to_diagnostic(SimpleValue(16)), "simple(16)")
        self.assertEqual(to_diagnostic(math.inf), "Infinity")
        self.assertEqual(to_diagnostic(-math.inf), "-Infinity")
        self.assertEqual(to_diagnostic(math.nan), "NaN")

    def test_parse(self):
        self.assertEqual(from_diagnostic('{"a": 1, "b": [2, 3]}'), {"a": 1, "b": [2, 3]})
        self.assertEqual(from_diagnostic("h'0102'"), b"\x01\x02")
        self.assertEqual(from_diagnostic("1(1363896240)"), Tag(1, 1363896240))
        self.assertEqual(from_diagnostic("[_ 1, 2]"), [1, 2])
        self.assertEqual(from_diagnostic("{_ 1: 2}"), {1: 2})
        self.assertEqual(from_diagnostic("(_ h'01', h'0203')"), b"\x01\x02\x03")
        self.assertEqual(from_diagnostic('(_ "strea", "ming")'), "streaming")
        self.assertEqual(from_diagnostic("-4.1"), -4.1)
        self.assertEqual(from_diagnostic("simple(16)"), SimpleValue(16))
        self.assertIs(from_diagnostic("undefined"), UNDEFINED)

    def test_diag_round_trip(self):
        obj = {"a": [1, 2.5, b"\xff", Tag(32, "x")], 3: None}
        self.assertEqual(from_diagnostic(to_diagnostic(obj)), obj)

    def test_diag_errors(self):
        for bad in ("[1,", "{1}", "h'zz'", "1(", "tru", ""):
            with self.assertRaises(CborError, msg=bad):
                from_diagnostic(bad)


class TestCli(unittest.TestCase):
    def run_cli(self, args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(args)
        return code, buf.getvalue().strip()

    def test_encode_decode(self):
        code, out = self.run_cli(["encode", '{"a": 1}'])
        self.assertEqual((code, out), (0, "a1616101"))
        code, out = self.run_cli(["decode", "a1616101"])
        self.assertEqual(out, '{"a": 1}')

    def test_diag_cli(self):
        code, out = self.run_cli(["diag", "a201020304"])
        self.assertEqual(out, "{1: 2, 3: 4}")
        code, out = self.run_cli(["encode", "--diag", "{1: 2, 3: 4}"])
        self.assertEqual(out, "a201020304")

    def test_validate_cli(self):
        code, out = self.run_cli(["validate", "1800"])
        self.assertEqual(code, 0)
        self.assertIn('"canonical": false', out)
        code, out = self.run_cli(["validate", "ff"])
        self.assertEqual(code, 1)

    def test_bytes_json(self):
        code, out = self.run_cli(["encode", '{"$bytes": "0102"}'])
        self.assertEqual(out, "420102")
        code, out = self.run_cli(["decode", "420102"])
        self.assertEqual(out, '{"$bytes": "0102"}')


if __name__ == "__main__":
    unittest.main()
