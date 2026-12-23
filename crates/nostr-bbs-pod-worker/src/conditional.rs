//! Conditional request handling (ETags, If-Match, If-None-Match)
//! and Range request parsing per RFC 9110 §14.

use worker::*;

/// Check conditional request headers against a resource's ETag.
///
/// Returns `Some(status)` if a conditional response should be returned
/// instead of the normal body:
/// - `304 Not Modified` for `If-None-Match` hit (GET / HEAD)
/// - `412 Precondition Failed` for `If-Match` miss (PUT / DELETE / PATCH)
///
/// Returns `None` when the request should proceed normally.
pub fn check_preconditions(headers: &Headers, resource_etag: &str) -> Option<u16> {
    // If-None-Match: return 304 if ETag matches (for GET/HEAD caching)
    if let Ok(Some(inm)) = headers.get("If-None-Match") {
        let etags: Vec<&str> = inm.split(',').map(|s| s.trim().trim_matches('"')).collect();
        if etags.iter().any(|e| *e == resource_etag || *e == "*") {
            return Some(304);
        }
    }

    // If-Match: return 412 if ETag does NOT match (for safe overwrites)
    if let Ok(Some(im)) = headers.get("If-Match") {
        let etags: Vec<&str> = im.split(',').map(|s| s.trim().trim_matches('"')).collect();
        if !etags.iter().any(|e| *e == resource_etag || *e == "*") {
            return Some(412);
        }
    }

    None
}

/// The answer a single `Range` header value calls for (RFC 9110 §14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeOutcome {
    /// Serve bytes `start..=end` as 206.
    Satisfiable(u64, u64),
    /// 416 with `Content-Range: bytes */<size>`.
    Unsatisfiable,
    /// Malformed, multi-range or another unit: ignore it and serve 200 full.
    Ignore,
}

/// Decide one `Range` header value against a representation of `size` bytes.
///
/// Supports a single `bytes=` range: `S-E` (E clamped to the last byte),
/// `S-` (to the end) and `-N` (the last N bytes, the whole object when N is
/// larger). `S >= size`, `-0`, or any range on an empty object is
/// unsatisfiable. A multi-range request is served whole (documented choice:
/// no `multipart/byteranges`), as is anything malformed, including `S > E`.
pub fn parse_range_value(value: &str, size: u64) -> RangeOutcome {
    let value = value.trim();
    let Some((unit, spec)) = value.split_once('=') else {
        return RangeOutcome::Ignore;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") || spec.contains(',') {
        return RangeOutcome::Ignore;
    }
    let Some((first, last)) = spec.trim().split_once('-') else {
        return RangeOutcome::Ignore;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (first, last) = (first.trim(), last.trim());
    if first.is_empty() {
        // Suffix form.
        if !digits(last) {
            return RangeOutcome::Ignore;
        }
        let Ok(n) = last.parse::<u64>() else {
            return RangeOutcome::Ignore;
        };
        if n == 0 || size == 0 {
            return RangeOutcome::Unsatisfiable;
        }
        return RangeOutcome::Satisfiable(size.saturating_sub(n), size - 1);
    }
    if !digits(first) || !(last.is_empty() || digits(last)) {
        return RangeOutcome::Ignore;
    }
    let Ok(start) = first.parse::<u64>() else {
        return RangeOutcome::Ignore;
    };
    let end = if last.is_empty() {
        u64::MAX
    } else {
        match last.parse::<u64>() {
            Ok(e) => e,
            Err(_) => return RangeOutcome::Ignore,
        }
    };
    if start > end {
        return RangeOutcome::Ignore;
    }
    if start >= size {
        return RangeOutcome::Unsatisfiable;
    }
    RangeOutcome::Satisfiable(start, end.min(size - 1))
}

/// Whether an `If-Range` header lets the `Range` apply: absent, or naming the
/// current strong entity tag. A date or a different tag means the client's
/// partial copy is stale, so the range is ignored and the whole object served.
pub fn if_range_allows(if_range: Option<&str>, etag: &str) -> bool {
    match if_range {
        None => true,
        Some(v) => {
            let v = v.trim();
            v.starts_with('"') && v.ends_with('"') && v.len() >= 2 && v[1..v.len() - 1] == *etag
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{if_range_allows, parse_range_value, RangeOutcome::*};

    #[test]
    fn normal_open_and_suffix_ranges() {
        assert_eq!(parse_range_value("bytes=0-499", 1000), Satisfiable(0, 499));
        assert_eq!(parse_range_value("bytes=0-1", 1000), Satisfiable(0, 1));
        assert_eq!(parse_range_value("bytes=500-", 1000), Satisfiable(500, 999));
        assert_eq!(parse_range_value("bytes=-200", 1000), Satisfiable(800, 999));
        assert_eq!(parse_range_value("Bytes = 0-0", 1000), Satisfiable(0, 0));
    }

    #[test]
    fn end_past_the_object_is_clamped() {
        assert_eq!(
            parse_range_value("bytes=900-5000", 1000),
            Satisfiable(900, 999)
        );
        assert_eq!(parse_range_value("bytes=-5000", 1000), Satisfiable(0, 999));
    }

    #[test]
    fn unsatisfiable_ranges() {
        assert_eq!(parse_range_value("bytes=1000-", 1000), Unsatisfiable);
        assert_eq!(parse_range_value("bytes=1000-2000", 1000), Unsatisfiable);
        assert_eq!(parse_range_value("bytes=-0", 1000), Unsatisfiable);
        assert_eq!(parse_range_value("bytes=0-", 0), Unsatisfiable);
        assert_eq!(parse_range_value("bytes=-5", 0), Unsatisfiable);
    }

    #[test]
    fn multi_range_malformed_and_other_units_are_ignored() {
        for v in [
            "bytes=0-1,5-6",
            "bytes=0-1, 5-6",
            "items=0-1",
            "bytes=",
            "bytes=-",
            "bytes=5-2",
            "bytes=a-b",
            "bytes=+1-2",
            "bytes=1-2-3",
            "bytes 0-1",
            "bytes=99999999999999999999999-",
            "",
        ] {
            assert_eq!(parse_range_value(v, 1000), Ignore, "{v:?}");
        }
    }

    #[test]
    fn if_range_needs_the_current_strong_tag() {
        assert!(if_range_allows(None, "abc"));
        assert!(if_range_allows(Some("\"abc\""), "abc"));
        assert!(!if_range_allows(Some("\"abd\""), "abc"));
        assert!(!if_range_allows(Some("W/\"abc\""), "abc"));
        assert!(!if_range_allows(
            Some("Wed, 21 Oct 2015 07:28:00 GMT"),
            "abc"
        ));
    }
}
