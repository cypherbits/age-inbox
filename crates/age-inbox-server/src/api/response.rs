use axum::http::{header, HeaderValue};

/// Builds a safe RFC 6266 `Content-Disposition` attachment header. ASCII-only
/// names use `filename`; other names get an ASCII fallback and a UTF-8
/// percent-encoded `filename*` value.
pub fn content_disposition(filename: &str) -> HeaderValue {
    let mut fallback = String::with_capacity(filename.len());
    for character in filename.chars() {
        if character.is_ascii_graphic() && !matches!(character, '"' | '\\') || character == ' ' {
            fallback.push(character);
        } else {
            fallback.push('_');
        }
    }
    if fallback.trim().is_empty() {
        fallback = "file".to_string();
    }
    let value = if fallback == filename && filename.is_ascii() {
        format!("attachment; filename=\"{fallback}\"")
    } else {
        let encoded = percent_encode(filename.as_bytes());
        format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
    };
    HeaderValue::from_str(&value)
        .unwrap_or_else(|_| HeaderValue::from_static("attachment; filename=\"file\""))
}

fn percent_encode(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 3);
    for byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(*byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

pub fn basename_from_metadata(filename: &str) -> Option<String> {
    std::path::Path::new(filename)
        .file_name()
        .and_then(|name| name.to_str())
        .map(ToString::to_string)
}

pub fn is_multipart_content_type(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value.split(';').next().is_some_and(|media_type| {
                media_type
                    .trim()
                    .eq_ignore_ascii_case("multipart/form-data")
            })
        })
}

#[cfg(test)]
mod tests {
    use super::{content_disposition, percent_encode};

    #[test]
    fn content_disposition_is_safe_for_special_and_unicode_names() {
        assert_eq!(
            content_disposition("report.pdf"),
            "attachment; filename=\"report.pdf\""
        );
        let quoted = content_disposition("a\"b\r\nX-Evil: 1.txt");
        let quoted = quoted.to_str().unwrap();
        assert!(!quoted.contains('\r') && !quoted.contains('\n'));
        assert!(quoted.contains("filename*=UTF-8''"));
        let unicode = content_disposition("informe-ñ.txt");
        let unicode = unicode.to_str().unwrap();
        assert!(unicode.contains("filename=\"informe-_.txt\""));
        assert!(unicode.contains("filename*=UTF-8''informe-%C3%B1.txt"));
        assert_eq!(percent_encode(b"a b/"), "a%20b%2F");
    }
}
