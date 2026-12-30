# CborForgeKit

零依賴 Python 3 實作的 CBOR（RFC 8949）編解碼工具，單檔案、原創實作。

## 功能

- 全部 major types：無號/負整數、位元組串、文字串、陣列、映射、tag、簡單值與浮點
- 定長與不定長（indefinite-length）陣列/映射/位元組串/文字串的編解碼
- 超出 64 位元的整數自動用 bignum tag 2/3；`Decimal` 用 tag 4
- half / single / double 浮點：編碼時自動選最短的精確表示，half 轉換手寫實作
- `Tag`、`SimpleValue`、`UNDEFINED` 型別
- 規範（canonical / 確定性）編碼：map 鍵按編碼後位元組排序；`is_canonical()` 驗證
- CBOR 診斷記法：`to_diagnostic()` 渲染、`from_diagnostic()` 解析（含 `h'..'`、`[_ ..]`、`{_ ..}`、`(_ ..)`、`simple(n)`、`Infinity`/`NaN`）
- CBOR 序列：`decode_all()` / `iter_decode()`；深度上限防惡意巢狀；嚴格報錯（截斷、保留值、尾隨位元組、非法 UTF-8）
- CLI：JSON ↔ CBOR hex/base64、診斷記法、驗證

## 快速開始

```python
from cborforgekit import encode, decode, Tag, to_diagnostic

data = encode({"a": 1, "b": [2, 3]})     # a26161016162820203
assert decode(data) == {"a": 1, "b": [2, 3]}
print(to_diagnostic(decode(data)))       # {"a": 1, "b": [2, 3]}
encode({100: 1, 10: 2}, canonical=True)  # 鍵按規範排序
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

JSON 中位元組串寫 `{"$bytes": "0102"}`，tag 寫 `{"$tag": 1, "value": 123}`，
簡單值寫 `{"$simple": 16}`，undefined 寫 `{"$undefined": true}`。

## 測試

```bash
python3 -m unittest -v   # 28 個測試，含 RFC 8949 附錄 A 向量
```

## 授權

MIT
