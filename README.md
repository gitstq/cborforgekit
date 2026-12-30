# CborForgeKit

零依赖 Python 3 实现的 CBOR（RFC 8949）编解码工具，单文件、原创实现。

## 功能

- 全部 major types：无符号/负整数、字节串、文本串、数组、映射、tag、简单值与浮点
- 定长与不定长（indefinite-length）数组/映射/字节串/文本串的编解码
- 超出 64 位的整数自动用 bignum tag 2/3；`Decimal` 用 tag 4
- half / single / double 浮点：编码时自动选最短的精确表示，half 转换手写实现
- `Tag`、`SimpleValue`、`UNDEFINED` 类型
- 规范（canonical / 确定性）编码：map 键按编码后字节排序；`is_canonical()` 校验
- CBOR 诊断记法：`to_diagnostic()` 渲染、`from_diagnostic()` 解析（含 `h'..'`、`[_ ..]`、`{_ ..}`、`(_ ..)`、`simple(n)`、`Infinity`/`NaN`）
- CBOR 序列：`decode_all()` / `iter_decode()`；深度上限防恶意嵌套；严格报错（截断、保留值、尾随字节、非法 UTF-8）
- CLI：JSON ↔ CBOR hex/base64、诊断记法、校验

## 快速开始

```python
from cborforgekit import encode, decode, Tag, to_diagnostic

data = encode({"a": 1, "b": [2, 3]})     # a26161016162820203
assert decode(data) == {"a": 1, "b": [2, 3]}
print(to_diagnostic(decode(data)))       # {"a": 1, "b": [2, 3]}
encode({100: 1, 10: 2}, canonical=True)  # 键按规范排序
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

JSON 中字节串写 `{"$bytes": "0102"}`，tag 写 `{"$tag": 1, "value": 123}`，
简单值写 `{"$simple": 16}`，undefined 写 `{"$undefined": true}`。

## 测试

```bash
python3 -m unittest -v   # 28 个测试，含 RFC 8949 附录 A 向量
```

## 许可证

MIT
