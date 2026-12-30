# CborForgeKit

A zero-dependency Python 3 CBOR (RFC 8949) codec in a single file, written from scratch.

## Features

- All major types: unsigned/negative integers, byte strings, text strings,
  arrays, maps, tags, simple values and floats
- Definite- and indefinite-length arrays/maps/byte strings/text strings
- Integers beyond 64 bits use bignum tags 2/3 automatically; `Decimal` uses tag 4
- Half/single/double floats: encoding picks the shortest exact form;
  half-precision conversion is hand-implemented
- `Tag`, `SimpleValue`, and `UNDEFINED` types
- Canonical (deterministic) encoding with map keys sorted by encoded bytes;
  `is_canonical()` to check
- CBOR diagnostic notation: `to_diagnostic()` renders, `from_diagnostic()`
  parses (including `h'..'`, `[_ ..]`, `{_ ..}`, `(_ ..)`, `simple(n)`,
  `Infinity`/`NaN`)
- CBOR sequences via `decode_all()` / `iter_decode()`; a depth limit guards
  against malicious nesting; strict errors for truncation, reserved values,
  trailing bytes, and invalid UTF-8
- CLI: JSON ↔ CBOR hex/base64, diagnostic notation, validation

## Quick start

```python
from cborforgekit import encode, decode, Tag, to_diagnostic

data = encode({"a": 1, "b": [2, 3]})     # a26161016162820203
assert decode(data) == {"a": 1, "b": [2, 3]}
print(to_diagnostic(decode(data)))       # {"a": 1, "b": [2, 3]}
encode({100: 1, 10: 2}, canonical=True)  # keys in canonical order
encode([1, 2], indefinite=True)          # 9f0102ff
encode(Tag(1, 1363896240))               # c11a514b67b0
```

## CLI

```bash
python3 -m cborforgekit encode '{"a": 1}'            # a1616101
python3 -m cborforgekit decode a1616101              # {"a": 1}
python3 -m cborforgekit diag a201020304              # {1: 2, 3: 4}
python3 -m cborforgekit encode --diag '{1: 2, 3: 4}'
python3 -m cborforgekit validate 1800                # {"valid": true, "canonical": false}
```

In JSON, byte strings are `{"$bytes": "0102"}`, tags are
`{"$tag": 1, "value": 123}`, simple values are `{"$simple": 16}`, and
undefined is `{"$undefined": true}`.

## Tests

```bash
python3 -m unittest -v   # 28 tests, including RFC 8949 Appendix A vectors
```

## License

MIT
