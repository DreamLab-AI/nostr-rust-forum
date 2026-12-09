//! The decisions the browser transport makes, kept apart from `fetch` so they
//! are tested natively: whether an answer really came from the URL that was
//! signed, and how much of a streamed body to keep.

use super::reply::Failure;

/// Whether an answer may be read as the answer to `requested`.
///
/// Signed requests are sent with `redirect: "manual"`, so a redirect is never
/// followed: the browser hands back an `opaqueredirect` answer instead. That
/// answer, any answer the browser marks `redirected`, and any answer whose
/// final URL is not byte-for-byte the signed URL are refused.
///
/// # Errors
///
/// [`Failure::Redirected`] in each of those cases.
pub fn check_final_url(
    requested: &str,
    final_url: &str,
    redirected: bool,
    opaque_redirect: bool,
) -> Result<(), Failure> {
    if opaque_redirect || redirected || final_url != requested {
        Err(Failure::Redirected)
    } else {
        Ok(())
    }
}

/// Whether a declared `Content-Length` already exceeds `max`, so the body
/// need not be read at all.
pub fn declared_too_large(content_length: Option<&str>, max: usize) -> bool {
    content_length
        .and_then(|v| v.trim().parse::<u64>().ok())
        .is_some_and(|len| len > u64::try_from(max).unwrap_or(u64::MAX))
}

/// Counts the bytes of a streamed body against a limit.
///
/// The browser reader feeds each chunk's length to [`take`](Self::take),
/// which says how much of the chunk to keep and whether to stop reading and
/// abort the request. Memory therefore never holds more than the limit,
/// whatever `Content-Length` claimed and however the body was encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyCap {
    max: usize,
    kept: usize,
}

/// What to do with one chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Take {
    /// Keep the whole chunk and read on.
    All,
    /// Keep the first `n` bytes, then stop and abort: the body is longer
    /// than the limit.
    Stop(usize),
}

impl BodyCap {
    /// A counter for at most `max` bytes.
    pub fn new(max: usize) -> Self {
        Self { max, kept: 0 }
    }

    /// Accounts for a chunk of `len` bytes.
    pub fn take(&mut self, len: usize) -> Take {
        let room = self.max - self.kept;
        if len <= room {
            self.kept += len;
            Take::All
        } else {
            self.kept = self.max;
            Take::Stop(room)
        }
    }

    /// Bytes kept so far.
    pub fn kept(&self) -> usize {
        self.kept
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://stratum.example/pods/ab/x.txt";

    #[test]
    fn only_an_unredirected_answer_from_the_signed_url_is_read() {
        assert_eq!(check_final_url(URL, URL, false, false), Ok(()));
        for (final_url, redirected, opaque) in [
            (URL, false, true),
            ("", false, true),
            (URL, true, false),
            ("https://stratum.example/pods/ab/y.txt", false, false),
            ("https://elsewhere.example/pods/ab/x.txt", false, false),
            ("https://stratum.example/pods/ab/x.txt/", false, false),
        ] {
            assert_eq!(
                check_final_url(URL, final_url, redirected, opaque),
                Err(Failure::Redirected),
                "{final_url} {redirected} {opaque}"
            );
        }
    }

    #[test]
    fn a_declared_length_over_the_limit_is_not_read() {
        assert!(declared_too_large(Some("1025"), 1024));
        // Unparseable (here, past u64): left to the streaming cap.
        assert!(!declared_too_large(Some(" 99999999999999999999 "), 1024));
        assert!(!declared_too_large(Some("1024"), 1024));
        assert!(!declared_too_large(None, 1024));
        assert!(!declared_too_large(Some("lots"), 1024));
    }

    #[test]
    fn the_cap_keeps_at_most_the_limit_and_stops_at_the_chunk_that_crosses_it() {
        let mut cap = BodyCap::new(10);
        assert_eq!(cap.take(4), Take::All);
        assert_eq!(cap.take(6), Take::All);
        assert_eq!(cap.kept(), 10);
        assert_eq!(cap.take(1), Take::Stop(0));

        let mut cap = BodyCap::new(10);
        assert_eq!(cap.take(7), Take::All);
        assert_eq!(cap.take(7), Take::Stop(3));
        assert_eq!(cap.kept(), 10);

        // A compression bomb: one enormous chunk keeps only the limit.
        let mut cap = BodyCap::new(1024);
        assert_eq!(cap.take(usize::MAX), Take::Stop(1024));
    }
}
