//! CTAP CBOR 编解码。
//!
//! CTAP2 要求 canonical CBOR（RFC 7049 §3.9）：键按"编码后长度升序、再按字典序"排列。
//! 解码时提供宽松模式（A 侧透传）与严格模式（B 侧校验）。

pub use ciborium::value::{Integer, Value};
use std::io::Cursor;

pub fn value_null() -> Value {
    Value::Null
}

pub fn text(s: impl Into<String>) -> Value {
    Value::Text(s.into())
}

pub fn bytes(b: impl Into<Vec<u8>>) -> Value {
    Value::Bytes(b.into())
}

pub fn integer(v: impl Into<Integer>) -> Value {
    Value::Integer(v.into())
}

pub fn array(items: Vec<Value>) -> Value {
    Value::Array(items)
}

pub fn map(pairs: Vec<(Value, Value)>) -> Value {
    Value::Map(pairs)
}

/// 用整数键构造 map。
pub fn imap(pairs: Vec<(i64, Value)>) -> Value {
    Value::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (Integer::from(k).into(), v))
            .collect(),
    )
}

pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).expect("写入 Vec 不会失败");
    out
}

/// 编码为 CTAP canonical CBOR（键排序后再输出）。
pub fn encode_canonical(v: &Value) -> Vec<u8> {
    encode(&canonicalize(v.clone()))
}

pub fn decode(bytes: &[u8]) -> Result<Value, u8> {
    let mut cur = Cursor::new(bytes);
    let value: Value =
        ciborium::de::from_reader(&mut cur).map_err(|_| crate::ctap::status::CTAP2_ERR_INVALID_CBOR)?;
    if cur.position() as usize != bytes.len() {
        return Err(crate::ctap::status::CTAP2_ERR_INVALID_CBOR);
    }
    Ok(value)
}

/// 严格模式：在 `decode` 基础上要求输入恰为 canonical 编码。
pub fn decode_canonical(bytes: &[u8]) -> Result<Value, u8> {
    let v = decode(bytes)?;
    let canon = encode(&canonicalize(v.clone()));
    if canon != bytes {
        return Err(crate::ctap::status::CTAP2_ERR_INVALID_CBOR);
    }
    Ok(v)
}

/// 递归排序 map 键（长度优先，其次字典序）。
pub fn canonicalize(v: Value) -> Value {
    match v {
        Value::Map(entries) => {
            let mut entries: Vec<(Value, Value)> = entries
                .into_iter()
                .map(|(k, val)| (canonicalize(k), canonicalize(val)))
                .collect();
            entries.sort_by(|a, b| {
                let ka = encode(&a.0);
                let kb = encode(&b.0);
                ka.len().cmp(&kb.len()).then_with(|| ka.cmp(&kb))
            });
            Value::Map(entries)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize).collect()),
        other => other,
    }
}

pub fn map_get<'a>(v: &'a Value, key: i64) -> Option<&'a Value> {
    if let Value::Map(entries) = v {
        let want = Integer::from(key);
        for (k, val) in entries {
            if let Value::Integer(i) = k {
                if *i == want {
                    return Some(val);
                }
            }
        }
    }
    None
}

pub fn as_text(v: &Value) -> Option<&str> {
    match v {
        Value::Text(s) => Some(s.as_str()),
        _ => None,
    }
}

pub fn as_bytes(v: &Value) -> Option<&[u8]> {
    match v {
        Value::Bytes(b) => Some(b.as_slice()),
        _ => None,
    }
}

pub fn as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

pub fn as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Integer(i) => i64::try_from(*i).ok(),
        _ => None,
    }
}

pub fn as_u32(v: &Value) -> Option<u32> {
    as_i64(v).and_then(|n| u32::try_from(n).ok())
}

pub fn as_array(v: &Value) -> Option<&Vec<Value>> {
    match v {
        Value::Array(a) => Some(a),
        _ => None,
    }
}

/// 取 `map[key]` 的文本值。
pub fn get_text(v: &Value, key: i64) -> Option<&str> {
    map_get(v, key).and_then(as_text)
}

/// 取 `map[key]` 的字节值。
pub fn get_bytes(v: &Value, key: i64) -> Option<&[u8]> {
    map_get(v, key).and_then(as_bytes)
}

/// 取 `map[key]` 的 bool 值。
pub fn get_bool(v: &Value, key: i64) -> Option<bool> {
    map_get(v, key).and_then(as_bool)
}

/// 取文本键（CTAP 的 rp/user/credential 等结构使用文本键）。
pub fn get_text_key<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    text_entry(v, key).and_then(as_text)
}

pub fn get_bytes_key<'a>(v: &'a Value, key: &str) -> Option<&'a [u8]> {
    text_entry(v, key).and_then(as_bytes)
}

pub fn get_i64_key(v: &Value, key: &str) -> Option<i64> {
    text_entry(v, key).and_then(as_i64)
}

pub fn get_bool_key(v: &Value, key: &str) -> Option<bool> {
    text_entry(v, key).and_then(as_bool)
}

fn text_entry<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    if let Value::Map(entries) = v {
        for (k, val) in entries {
            if as_text(k) == Some(key) {
                return Some(val);
            }
        }
    }
    None
}

/// 取嵌套 `map[key][subkey]` 的文本值。
pub fn get_nested_text(v: &Value, key: i64, sub: i64) -> Option<&str> {
    map_get(v, key).and_then(|m| get_text(m, sub))
}
