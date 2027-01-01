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

/// Parses a single `bytes=` range. Unknown units, multi-range requests and
/// syntactically invalid values are ignored by returning `Full`.
pub fn parse_single_range(header_value: &str, size: u64) -> RangeDecision {
    let value = header_value.trim();
    let Some((unit, spec)) = value.split_once('=') else {
        return RangeDecision::Full;
    };
    if !unit.eq_ignore_ascii_case("bytes") {
        return RangeDecision::Full;
    }
    let spec = spec.trim();
    if spec.is_empty() || spec.contains(',') {
        return RangeDecision::Full;
    }
    let Some((start_str, end_str)) = spec.split_once('-') else {
        return RangeDecision::Full;
    };
    if end_str.contains('-') {
        return RangeDecision::Full;
    }
    if size == 0 {
        return RangeDecision::Full;
    }

    if start_str.is_empty() {
        let Some(suffix) = parse_decimal(end_str) else {
            return RangeDecision::Full;
        };
        if suffix == 0 {
            return RangeDecision::Unsatisfiable;
        }
        let start = if suffix >= size as u128 {
            0
        } else {
            (size as u128 - suffix) as u64
        };
        return RangeDecision::Partial {
            start,
            end: size - 1,
        };
    }

    let Some(start) = parse_decimal(start_str) else {
        return RangeDecision::Full;
    };
    let end = if end_str.is_empty() {
        u128::from(size - 1)
    } else {
        let Some(end) = parse_decimal(end_str) else {
            return RangeDecision::Full;
        };
        end
    };
    if end < start || start >= u128::from(size) {
        return RangeDecision::Unsatisfiable;
    }
    let end = end.min(u128::from(size - 1)) as u64;
    RangeDecision::Partial {
        start: start as u64,
        end,
    }
}

fn parse_decimal(value: &str) -> Option<u128> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u128>().ok()
}

/// Evaluates the request headers. `If-Range` is ignored by serving the whole
/// representation because this server does not emit a matching strong
/// validator for decrypted content.
pub fn evaluate_range(headers: &HeaderMap, total_size: u64) -> RangeDecision {
    if headers.contains_key(header::IF_RANGE) {
        return RangeDecision::Full;
    }
    let mut values = headers.get_all(header::RANGE).iter();
    let Some(value) = values.next() else {
        return RangeDecision::Full;
    };
    if values.next().is_some() {
        return RangeDecision::Full;
    }
    let Ok(value) = value.to_str() else {
        return RangeDecision::Full;
    };
    parse_single_range(value, total_size)
}

#[cfg(test)]
mod tests {
    use super::{parse_single_range, RangeDecision};

    #[test]
    fn parses_standard_range_forms() {
        assert_eq!(
            parse_single_range("bytes=0-9", 100),
            RangeDecision::Partial { start: 0, end: 9 }
        );
        assert_eq!(
            parse_single_range("bytes=90-", 100),
            RangeDecision::Partial { start: 90, end: 99 }
        );
        assert_eq!(
            parse_single_range("bytes=90-9999", 100),
            RangeDecision::Partial { start: 90, end: 99 }
        );
        assert_eq!(
            parse_single_range("bytes=-10", 100),
            RangeDecision::Partial { start: 90, end: 99 }
        );
        assert_eq!(
            parse_single_range("bytes=-1000", 100),
            RangeDecision::Partial { start: 0, end: 99 }
        );
        assert_eq!(
            parse_single_range("bytes=5-5", 100),
            RangeDecision::Partial { start: 5, end: 5 }
        );
    }

    #[test]
    fn treats_unsatisfiable_valid_ranges_as_416() {
        for value in ["bytes=100-", "bytes=100-200", "bytes=-0", "bytes=10-9"] {
            assert_eq!(
                parse_single_range(value, 100),
                RangeDecision::Unsatisfiable,
                "{value}"
            );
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
            assert_eq!(
                parse_single_range(value, 100),
                RangeDecision::Full,
                "{value}"
            );
        }
        assert_eq!(parse_single_range("bytes=0-9", 0), RangeDecision::Full);
        assert_eq!(parse_single_range("bytes=-5", 0), RangeDecision::Full);
    }
}
