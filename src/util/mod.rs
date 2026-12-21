//! 无外部依赖的小型通用工具。

use std::fmt;

/// 与 JavaScript `decodeURIComponent` 抛出的 `URIError` 对应的类型化错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UriEncodingError;

impl fmt::Display for UriEncodingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("URI malformed")
    }
}

impl std::error::Error for UriEncodingError {}

/// 严格等价于 JavaScript `decodeURIComponent`。
///
/// 与宽松的 percent-decoder 不同，本实现遇到以下输入时返回错误：
/// - `%` 后不足两个十六进制字符；
/// - 百分号转义后的字节序列不是合法 UTF-8（例如 `%E0%A4%A`）。
pub fn decode_uri_component(input: &str) -> Result<String, UriEncodingError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(UriEncodingError);
            }
            let high = hex_value(bytes[i + 1]).ok_or(UriEncodingError)?;
            let low = hex_value(bytes[i + 2]).ok_or(UriEncodingError)?;
            out.push((high << 4) | low);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    String::from_utf8(out).map_err(|_| UriEncodingError)
}

/// 宽松百分号解码：合法 `%HH` 解码，非法 escape 按原字节保留，最后做 UTF-8 lossy。
///
/// 用于安全匹配/日志脱敏；与严格的 [`decode_uri_component`] 不同，
/// 单个畸形 `%ZZ` 不会阻止其余编码内容被检查。
pub fn decode_uri_component_lenient(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            output.push((high << 4) | low);
            index += 3;
            continue;
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_uri_component, decode_uri_component_lenient};

    #[test]
    fn decodes_utf8_and_reserved_characters() {
        assert_eq!(
            decode_uri_component("https%3A%2F%2Fhttpbin.org%2Fget%3Fa%3D1").unwrap(),
            "https://httpbin.org/get?a=1"
        );
        assert_eq!(decode_uri_component("%E4%B8%AD%E6%96%87").unwrap(), "中文");
        assert_eq!(decode_uri_component("plain text").unwrap(), "plain text");
    }

    #[test]
    fn lenient_decoder_preserves_invalid_escapes_and_decodes_rest() {
        assert_eq!(decode_uri_component_lenient("%ZZ.m%33u8"), "%ZZ.m3u8");
        assert_eq!(
            decode_uri_component_lenient("https%3A%2F%2Fgooglevideo%2Ecom"),
            "https://googlevideo.com"
        );
        assert_eq!(decode_uri_component_lenient("%E4%B8%AD%E6%96%87"), "中文");
    }

    #[test]
    fn rejects_malformed_escapes_and_invalid_utf8() {
        assert!(decode_uri_component("%E0%A4%A").is_err());
        assert!(decode_uri_component("%ZZ").is_err());
        assert!(decode_uri_component("%").is_err());
        assert!(decode_uri_component("%C0%AF").is_err());
    }
}
