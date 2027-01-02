use axum::http::{header, HeaderMap};

/// Result of evaluating a `Range` header against a representation length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeDecision {
    /// Serve the full representation with `200 OK`.
    Full,
    /// Serve the inclusive byte interval with `206 Partial Content`.
    Partial { start: u64, end: u64 },
    /// The range is valid for this unit but cannot be satisfied (`416`).
    Unsatisfiable,
}

/// A syntactically usable single `bytes` range, before checking it against a
/// representation length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeRequest {
    Full,
    Bytes(RangeSpec),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeSpec {
    Int { start: u128, end: Option<u128> },
    Suffix { length: u128 },
}

/// Parses request headers without requiring the representation length.
/// Unknown units, multiple ranges, malformed syntax and any `If-Range` are
/// ignored with a full representation.
pub fn parse_range_request(headers: &HeaderMap) -> RangeRequest {
    if headers.contains_key(header::IF_RANGE) {
        return RangeRequest::Full;
    }
    let mut values = headers.get_all(header::RANGE).iter();
    let Some(value) = values.next() else {
        return RangeRequest::Full;
    };
    if values.next().is_some() {
        return RangeRequest::Full;
    }
    let Ok(value) = value.to_str() else {
        return RangeRequest::Full;
    };
    parse_range_value(value)
}

fn parse_range_value(header_value: &str) -> RangeRequest {
    let value = header_value.trim();
    let Some((unit, spec)) = value.split_once('=') else {
        return RangeRequest::Full;
    };
    if !unit.eq_ignore_ascii_case("bytes") {
        return RangeRequest::Full;
    }
    let spec = spec.trim();
    if spec.is_empty() || spec.contains(',') {
        return RangeRequest::Full;
    }
    let Some((start_str, end_str)) = spec.split_once('-') else {
        return RangeRequest::Full;
    };
    if end_str.contains('-') {
        return RangeRequest::Full;
    }
    if start_str.is_empty() {
        let Some(length) = parse_decimal(end_str) else {
            return RangeRequest::Full;
        };
        return RangeRequest::Bytes(RangeSpec::Suffix { length });
    }
    let Some(start) = parse_decimal(start_str) else {
        return RangeRequest::Full;
    };
    let end = if end_str.is_empty() {
        None
    } else {
        let Some(end) = parse_decimal(end_str) else {
            return RangeRequest::Full;
        };
        Some(end)
    };
    RangeRequest::Bytes(RangeSpec::Int { start, end })
}

/// Resolves a parsed range against the representation length.
pub fn resolve_range(request: RangeRequest, size: u64) -> RangeDecision {
    let RangeRequest::Bytes(spec) = request else {
        return RangeDecision::Full;
    };
    if size == 0 {
        return RangeDecision::Full;
    }
    match spec {
        RangeSpec::Suffix { length } => {
            if length == 0 {
                return RangeDecision::Unsatisfiable;
            }
            let start = if length >= size as u128 {
                0
            } else {
                (size as u128 - length) as u64
            };
            RangeDecision::Partial {
                start,
                end: size - 1,
            }
        }
        RangeSpec::Int { start, end } => {
            if end.is_some_and(|end| end < start) || start >= size as u128 {
                return RangeDecision::Unsatisfiable;
            }
            let end = end
                .map(|end| end.min(size as u128 - 1) as u64)
                .unwrap_or(size - 1);
            RangeDecision::Partial {
                start: start as u64,
                end,
            }
        }
    }
}

fn parse_decimal(value: &str) -> Option<u128> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u128>().ok()
}

/// Evaluates the request headers against a known representation length.
/// `If-Range` is ignored by serving the whole representation because this
/// server does not emit a matching strong validator for decrypted content.
pub fn evaluate_range(headers: &HeaderMap, total_size: u64) -> RangeDecision {
    resolve_range(parse_range_request(headers), total_size)
}

#[cfg(test)]
mod tests {
    use super::{parse_range_value, resolve_range, RangeDecision};

    fn decide(header: &str, size: u64) -> RangeDecision {
        resolve_range(parse_range_value(header), size)
    }

    #[test]
    fn parses_standard_range_forms() {
        assert_eq!(
            decide("bytes=0-9", 100),
            RangeDecision::Partial { start: 0, end: 9 }
        );
        assert_eq!(
            decide("bytes=90-", 100),
            RangeDecision::Partial { start: 90, end: 99 }
        );
        assert_eq!(
            decide("bytes=90-9999", 100),
            RangeDecision::Partial { start: 90, end: 99 }
        );
        assert_eq!(
            decide("bytes=-10", 100),
            RangeDecision::Partial { start: 90, end: 99 }
        );
        assert_eq!(
            decide("bytes=-1000", 100),
            RangeDecision::Partial { start: 0, end: 99 }
        );
        assert_eq!(
            decide("bytes=5-5", 100),
            RangeDecision::Partial { start: 5, end: 5 }
        );
    }

    #[test]
    fn treats_unsatisfiable_valid_ranges_as_416() {
        for value in ["bytes=100-", "bytes=100-200", "bytes=-0", "bytes=10-9"] {
            assert_eq!(decide(value, 100), RangeDecision::Unsatisfiable, "{value}");
        }
    }

    #[test]
    fn ignores_unknown_units_multi_ranges_and_invalid_syntax() {
        for value in [
            "items=0-9",
            "bytes=0-1,5-6",
            "bytes=abc-def",
            "bytes=1-2-3",
            "bytes=",
            "garbage",
            "bytes=-",
        ] {
            assert_eq!(decide(value, 100), RangeDecision::Full, "{value}");
        }
        assert_eq!(decide("bytes=0-9", 0), RangeDecision::Full);
        assert_eq!(decide("bytes=-5", 0), RangeDecision::Full);
    }
}
