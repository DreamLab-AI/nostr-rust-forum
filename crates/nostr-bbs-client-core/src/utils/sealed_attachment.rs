//! Encrypted attachments for end-to-end encrypted zones (ADR-2052).
//!
//! The file is an ordinary [age v1](https://age-encryption.org/v1) file, made
//! by the `age` crate for one X25519 identity that is generated for it and
//! used for nothing else. The identity travels in the fragment of the link in
//! the message ([`SealedLink`]); the message's text is encrypted to the zone
//! key, so whoever can read the message can open the file and nobody else can,
//! the pod included. Nothing here is a format or a cipher of our own.
//!
//! [`Sealer`] and [`open`] work in pieces, so neither side ever holds a 40 MiB
//! file in wasm memory: about one read of [`CHUNK_BYTES`] and one write of it.
//! The browser holds the encrypted (or decrypted) file as a `Blob`.
//!
//! Checks that the pod can no longer make are made here and by the caller:
//! the type before sealing (`utils::attachment`), and on opening the digest,
//! every age tag and the type ([`SealedLink::opened_type`]) before any of the
//! file is handed out.

use std::cell::RefCell;
use std::io::{self, Write};
use std::pin::Pin;
use std::rc::Rc;
use std::str::FromStr;
use std::task::{Context, Poll};

use age::secrecy::ExposeSecret;
use futures_util::io::{AsyncRead, AsyncReadExt};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use sha2::{Digest, Sha256};

use nostr_bbs_core::attachment::{
    kind_for_name, magic_matches, picture_type_of, sealed_size_limit, Kind, Retention, SealedName,
    PICTURE_MAX_BYTES,
};

use crate::utils::attachment::zone_object_name;

/// How much of a file is read, and how much is written out, at a time: 2 MiB.
pub const CHUNK_BYTES: usize = 2 * 1024 * 1024;

/// Longest file name carried in a link, in characters.
const NAME_MAX_CHARS: usize = 80;

/// Everything but `[A-Za-z0-9._-]` is escaped, so the link survives any text
/// splitting (spaces, brackets, a trailing comma) unchanged.
const ESCAPED: &AsciiSet = &NON_ALPHANUMERIC.remove(b'.').remove(b'_').remove(b'-');

/// The start of every sealed link's fragment.
const FRAGMENT_START: &str = "#age=AGE-SECRET-KEY-1";

/// A link to an encrypted attachment, as it stands in a message.
///
/// Holding one is holding the file's key: only its [`object_url`](Self::object_url)
/// may leave the device in clear.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedLink {
    /// The stored object, without the fragment. This is what is requested,
    /// signed and deleted.
    pub object_url: String,
    /// How long the pod keeps it, and when it was uploaded.
    pub object: SealedName,
    /// The file's age identity (`AGE-SECRET-KEY-1…`).
    identity: String,
    /// SHA-256 of the stored bytes, lower-case hex.
    sha256: String,
    /// The file's own name, cleaned for display and saving.
    pub name: String,
}

// The identity is a secret: it must not reach a log through `{:?}`.
impl std::fmt::Debug for SealedLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedLink")
            .field("object_url", &self.object_url)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A file name fit to show and save under: no path, control or
/// direction-changing characters, at most [`NAME_MAX_CHARS`] with the
/// extension kept.
fn clean_name(name: &str) -> String {
    let kept: String = name
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(*c, '/' | '\\')
                && !matches!(*c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF)
        })
        .collect();
    let kept = kept.trim();
    let n = kept.chars().count();
    if n <= NAME_MAX_CHARS {
        return kept.to_string();
    }
    match kept.rsplit_once('.') {
        Some((stem, ext)) if ext.chars().count() < 10 => {
            let room = NAME_MAX_CHARS - 1 - ext.chars().count();
            format!("{}.{ext}", stem.chars().take(room).collect::<String>())
        }
        _ => kept.chars().take(NAME_MAX_CHARS).collect(),
    }
}

impl SealedLink {
    /// Read a link found in a message. `None` unless it is an encrypted
    /// object on this deployment's pod (`pod_base`) with a whole fragment.
    pub fn parse(url: &str, pod_base: &str) -> Option<Self> {
        let (object_url, fragment) = url.split_once('#')?;
        let object = SealedName::parse(zone_object_name(object_url, pod_base)?)?;
        let (mut identity, mut sha256, mut name) = (None, None, None);
        for part in fragment.split('&') {
            match part.split_once('=')? {
                ("age", v) => identity = Some(v),
                ("sha256", v) => sha256 = Some(v),
                ("name", v) => name = Some(v),
                // Room for a later field without breaking this reader.
                _ => {}
            }
        }
        let (identity, sha256) = (identity?, sha256?);
        age::x25519::Identity::from_str(identity).ok()?;
        let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if sha256.len() != 64 || !sha256.bytes().all(hex) {
            return None;
        }
        let name = clean_name(&percent_decode_str(name?).decode_utf8().ok()?);
        (!name.is_empty()).then(|| Self {
            object_url: object_url.to_string(),
            object,
            identity: identity.to_string(),
            sha256: sha256.to_string(),
            name,
        })
    }

    /// The link to put in the message.
    pub fn to_url(&self) -> String {
        format!(
            "{}#age={}&sha256={}&name={}",
            self.object_url,
            self.identity,
            self.sha256,
            utf8_percent_encode(&self.name, ESCAPED)
        )
    }

    /// The kind the file's name claims (`None`: a picture, or something that
    /// [`opened_type`](Self::opened_type) will refuse).
    pub fn kind(&self) -> Option<Kind> {
        kind_for_name(&self.name)
    }

    /// The most the stored object may weigh before it is fetched and opened. A
    /// picture is opened on sight, so it is held to the composer's own limit.
    pub fn max_stored_bytes(&self) -> u64 {
        match self.kind() {
            Some(_) => self.object.retention.max_sealed_bytes(),
            None => sealed_size_limit(PICTURE_MAX_BYTES),
        }
    }

    /// The media type to hand the opened file out as, judged by its first
    /// bytes against its name: the check the pod makes for files it can read.
    /// `None`: show nothing, save nothing.
    pub fn opened_type(&self, head: &[u8]) -> Option<&'static str> {
        match self.kind() {
            // A video must have been stored as one that expires.
            Some(kind) if Retention::of(Some(kind)) != self.object.retention => None,
            Some(kind) => magic_matches(kind, head).then(|| kind.canonical_type()),
            None => picture_type_of(head),
        }
    }
}

/// Whether `text` holds a link that carries an attachment's key.
pub fn carries_key(text: &str) -> bool {
    text.contains(FRAGMENT_START)
}

/// `text` with every link that carries a key replaced by the file's name in
/// brackets, for places that show text and not attachments: quotes, titles,
/// search results, notifications. Text without one is returned as it is.
pub fn name_sealed_links(text: &str) -> String {
    if !carries_key(text) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for piece in text.split_inclusive(char::is_whitespace) {
        let word = piece.trim_end();
        if carries_key(word) {
            let name = word
                .split('&')
                .find_map(|p| p.strip_prefix("name="))
                .and_then(|n| percent_decode_str(n).decode_utf8().ok())
                .map(|n| clean_name(&n))
                .filter(|n| !n.is_empty());
            out.push_str(&format!("[{}]", name.as_deref().unwrap_or("attachment")));
            out.push_str(&piece[word.len()..]);
        } else {
            out.push_str(piece);
        }
    }
    out
}

/// Bytes age has written and nobody has taken yet.
#[derive(Clone, Default)]
struct Pending(Rc<RefCell<Vec<u8>>>);

impl Write for Pending {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Encrypts one file, piece by piece.
pub struct Sealer {
    writer: age::stream::StreamWriter<Pending>,
    pending: Pending,
    digest: Sha256,
    identity: age::x25519::Identity,
}

/// What a finished [`Sealer`] leaves for the link.
pub struct Sealed {
    identity: String,
    /// SHA-256 of everything it returned, lower-case hex.
    pub sha256: String,
}

impl Sealed {
    /// The link to the stored object at `object_url`. `None` if that is not an
    /// encrypted object's URL on `pod_base`.
    pub fn link(&self, object_url: &str, file_name: &str, pod_base: &str) -> Option<SealedLink> {
        let name = Some(clean_name(file_name))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "attachment".into());
        Some(SealedLink {
            object: SealedName::parse(zone_object_name(object_url, pod_base)?)?,
            object_url: object_url.to_string(),
            identity: self.identity.clone(),
            sha256: self.sha256.clone(),
            name,
        })
    }
}

impl Sealer {
    /// Start a file under a new identity.
    ///
    /// # Errors
    ///
    /// When age cannot start the file (no randomness).
    pub fn new() -> Result<Self, String> {
        let identity = age::x25519::Identity::generate();
        let to = identity.to_public();
        let pending = Pending::default();
        let writer = age::Encryptor::with_recipients(std::iter::once(&to as &dyn age::Recipient))
            .map_err(|e| e.to_string())?
            .wrap_output(pending.clone())
            .map_err(|e| e.to_string())?;
        Ok(Self {
            writer,
            pending,
            digest: Sha256::new(),
            identity,
        })
    }

    fn take(&mut self) -> Vec<u8> {
        let out = std::mem::take(&mut *self.pending.0.borrow_mut());
        self.digest.update(&out);
        out
    }

    /// Encrypt the next piece; returns the bytes to store so far.
    ///
    /// # Errors
    ///
    /// When age cannot encrypt it.
    pub fn push(&mut self, plain: &[u8]) -> Result<Vec<u8>, String> {
        self.writer.write_all(plain).map_err(|e| e.to_string())?;
        Ok(self.take())
    }

    /// End the file; returns its last bytes and what the link needs.
    ///
    /// # Errors
    ///
    /// When age cannot encrypt the last chunk.
    pub fn finish(self) -> Result<(Vec<u8>, Sealed), String> {
        let Self {
            writer,
            pending,
            mut digest,
            identity,
        } = self;
        writer.finish().map_err(|e| e.to_string())?;
        let last = std::mem::take(&mut *pending.0.borrow_mut());
        digest.update(&last);
        let sealed = Sealed {
            identity: identity.to_string().expose_secret().to_string(),
            sha256: hex::encode(digest.finalize()),
        };
        Ok((last, sealed))
    }
}

/// Hashes what passes through it.
struct Hashing<R> {
    inner: R,
    digest: Rc<RefCell<Sha256>>,
}

impl<R: AsyncRead + Unpin> AsyncRead for Hashing<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let n = match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(n)) => n,
            other => return other,
        };
        self.digest.borrow_mut().update(&buf[..n]);
        Poll::Ready(Ok(n))
    }
}

/// Decrypt the stored bytes read from `stored` with `link`'s key, giving
/// `sink` the file in pieces of at most [`CHUNK_BYTES`].
///
/// The pieces are not to be used until this returns `Ok`: only then are the
/// last age chunk and the link's digest known to be right.
///
/// # Errors
///
/// A short reason for the console: not an age file, another key, bytes that
/// were changed or cut short, or a failing `sink`.
pub async fn open<R: AsyncRead + Unpin>(
    stored: R,
    link: &SealedLink,
    mut sink: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let identity =
        age::x25519::Identity::from_str(&link.identity).map_err(|_| "bad key".to_string())?;
    let digest = Rc::new(RefCell::new(Sha256::new()));
    let hashing = Hashing {
        inner: stored,
        digest: digest.clone(),
    };
    let mut plain = age::Decryptor::new_async(hashing)
        .await
        .map_err(|e| format!("not an age file: {e}"))?
        .decrypt_async(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|e| format!("cannot open: {e}"))?;
    let mut piece = vec![0u8; CHUNK_BYTES];
    let mut filled = 0;
    loop {
        let n = plain
            .read(&mut piece[filled..])
            .await
            .map_err(|e| format!("damaged: {e}"))?;
        filled += n;
        if n == 0 || filled == piece.len() {
            sink(&piece[..filled])?;
            filled = 0;
        }
        if n == 0 {
            break;
        }
    }
    // age stops only at the end of its input, so every stored byte has been
    // hashed by now.
    let got = hex::encode(std::mem::take(&mut *digest.borrow_mut()).finalize());
    if got != link.sha256 {
        return Err("not the bytes the author sent".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Browser
// ---------------------------------------------------------------------------

/// Reads a `Blob` a slice at a time.
struct BlobReader {
    blob: web_sys::Blob,
    at: u64,
    buf: Vec<u8>,
    used: usize,
    #[allow(clippy::type_complexity)]
    reading: Option<Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>>>>>,
}

impl BlobReader {
    fn new(blob: web_sys::Blob) -> Self {
        Self {
            blob,
            at: 0,
            buf: Vec::new(),
            used: 0,
            reading: None,
        }
    }
}

impl AsyncRead for BlobReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            if self.used < self.buf.len() {
                let n = out.len().min(self.buf.len() - self.used);
                out[..n].copy_from_slice(&self.buf[self.used..self.used + n]);
                self.used += n;
                return Poll::Ready(Ok(n));
            }
            if self.reading.is_none() {
                let size = self.blob.size() as u64;
                if self.at >= size {
                    return Poll::Ready(Ok(0));
                }
                let (blob, start) = (self.blob.clone(), self.at);
                let end = (start + CHUNK_BYTES as u64).min(size);
                self.at = end;
                self.buf = Vec::new();
                self.used = 0;
                self.reading = Some(Box::pin(async move {
                    let mut buf = Vec::new();
                    crate::utils::pod_client::read_range(&blob, start, end, &mut buf).await?;
                    if buf.len() as u64 != end - start {
                        return Err("short read".to_string());
                    }
                    Ok(buf)
                }));
            }
            let Some(reading) = self.reading.as_mut() else {
                return Poll::Ready(Ok(0));
            };
            match reading.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Ready(Ok(buf)) => {
                    self.reading = None;
                    self.buf = buf;
                }
            }
        }
    }
}

/// Copies bytes out of wasm memory into a `Blob`, for a list of blob parts.
fn blob_part(bytes: &[u8]) -> Result<web_sys::Blob, String> {
    let array = js_sys::Array::of1(&js_sys::Uint8Array::from(bytes));
    web_sys::Blob::new_with_u8_array_sequence(&array).map_err(|e| format!("{e:?}"))
}

/// Joins blob parts under one media type.
fn join_parts(parts: &js_sys::Array, media_type: &str) -> Result<web_sys::Blob, String> {
    let bag = web_sys::BlobPropertyBag::new();
    bag.set_type(media_type);
    web_sys::Blob::new_with_blob_sequence_and_options(parts, &bag).map_err(|e| format!("{e:?}"))
}

/// Encrypt `file` under a new key. `Ok(None)` when `cancelled` turned true.
///
/// # Errors
///
/// A message fit to show the user.
pub async fn seal_blob(
    file: &web_sys::Blob,
    cancelled: &std::cell::Cell<bool>,
) -> Result<Option<(web_sys::Blob, Sealed)>, String> {
    let failed = |e: String| {
        web_sys::console::error_1(&format!("[attachment] {e}").into());
        "Could not encrypt that file, so it was not sent.".to_string()
    };
    let mut sealer = Sealer::new().map_err(failed)?;
    let parts = js_sys::Array::new();
    let size = file.size() as u64;
    let (mut at, mut buf) = (0u64, Vec::new());
    while at < size {
        if cancelled.get() {
            return Ok(None);
        }
        let end = (at + CHUNK_BYTES as u64).min(size);
        crate::utils::pod_client::read_range(file, at, end, &mut buf).await?;
        if buf.len() as u64 != end - at {
            return Err(crate::utils::attachment::AttachmentRefusal::Unreadable.message());
        }
        at = end;
        let out = sealer.push(&buf).map_err(failed)?;
        parts.push(blob_part(&out).map_err(failed)?.as_ref());
    }
    let (last, sealed) = sealer.finish().map_err(failed)?;
    parts.push(blob_part(&last).map_err(failed)?.as_ref());
    let blob = join_parts(&parts, nostr_bbs_core::attachment::SEALED_TYPE).map_err(failed)?;
    Ok(Some((blob, sealed)))
}

/// Open a stored object fetched for `link`: the decrypted file, typed by what
/// it is, or a reason for the console.
pub async fn open_blob(stored: web_sys::Blob, link: &SealedLink) -> Result<web_sys::Blob, String> {
    let parts = js_sys::Array::new();
    let mut head = Vec::new();
    open(BlobReader::new(stored), link, |piece| {
        if parts.length() == 0 {
            // The first piece is the whole file or 2 MiB of it.
            head = piece[..piece
                .len()
                .min(nostr_bbs_core::attachment::MAGIC_HEAD_BYTES)]
                .to_vec();
        }
        parts.push(blob_part(piece)?.as_ref());
        Ok(())
    })
    .await?;
    let media_type = link
        .opened_type(&head)
        .ok_or("its contents are not what its name says")?;
    join_parts(&parts, media_type)
}

#[cfg(test)]
#[path = "sealed_attachment_tests.rs"]
mod tests;
