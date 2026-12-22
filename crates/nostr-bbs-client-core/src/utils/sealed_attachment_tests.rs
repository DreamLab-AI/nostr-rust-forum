//! Encrypted attachments: only the message opens the file, and nothing the
//! pod is given says what is in it.

use futures::executor::block_on;
use futures::io::Cursor;

use super::*;
use nostr_bbs_core::attachment::{has_age_form, link_spellings, AGE_MAGIC};

const POD: &str = "https://pods.example.com";
const PK: &str = "75876d9075c15bda6d724511ab9edcaabd53ebfa69ace15f918527e89e077968";

fn object(token: &str) -> String {
    format!("{POD}/pods/{PK}/media/zones/zone2/1700000000000-00af-{token}.age")
}

/// Seal `plain` in pieces of `piece` bytes.
fn seal(plain: &[u8], piece: usize) -> (Vec<u8>, Sealed) {
    let mut sealer = Sealer::new().unwrap();
    let mut out = Vec::new();
    for p in plain.chunks(piece) {
        out.extend(sealer.push(p).unwrap());
    }
    let (last, sealed) = sealer.finish().unwrap();
    out.extend(last);
    (out, sealed)
}

fn opened(stored: &[u8], link: &SealedLink) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    block_on(open(Cursor::new(stored), link, |p| {
        out.extend_from_slice(p);
        Ok(())
    }))?;
    Ok(out)
}

fn epub(text: &[u8]) -> Vec<u8> {
    let mut v = vec![0x50, 0x4B, 0x03, 0x04, 0x0A, 0, 0, 0, 0, 0];
    v.extend_from_slice(&[0; 16]);
    v.extend_from_slice(&[8, 0, 0, 0]);
    v.extend_from_slice(b"mimetypeapplication/epub+zip");
    v.extend_from_slice(text);
    v
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn any_size_comes_back_whole_from_the_link_in_the_message() {
    const C: usize = 64 * 1024;
    for len in [0, 1, C - 1, C, C + 1, 3 * C, CHUNK_BYTES, CHUNK_BYTES + 5] {
        let plain: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let (stored, sealed) = seal(&plain, 100_000);
        assert!(stored.starts_with(AGE_MAGIC));
        assert!(has_age_form(&stored), "{len}");
        let link = sealed.link(&object("keep"), "a.epub", POD).unwrap();
        // As a reader gets it: from the text of the message.
        let link = SealedLink::parse(&link.to_url(), POD).unwrap();
        assert!(opened(&stored, &link).unwrap() == plain, "{len}");
    }
}

#[test]
fn what_the_pod_stores_does_not_hold_the_file_or_its_key() {
    let secret = b"It was a bright cold day in April";
    let mut plain = epub(secret);
    plain.extend(secret.repeat(5000));
    let (stored, sealed) = seal(&plain, 10_000);
    let link = sealed
        .link(&object("keep"), "Nineteen Eighty-Four.epub", POD)
        .unwrap();
    for needle in [&secret[..], b"application/epub+zip", b"mimetype"] {
        assert!(holds(&plain, needle));
        assert!(!holds(&stored, needle));
    }
    for needle in ["Nineteen", &link.identity] {
        assert!(!holds(&stored, needle.as_bytes()), "{needle}");
    }
    // Nor does anything else the pod is told: the URL and its name.
    assert!(!link.object_url.contains('#'));
    assert!(!link.object_url.contains("AGE-SECRET"));
    assert!(!link.object_url.contains("Nineteen"));
    // The stored size is within what the pod accepts for the largest file.
    let overhead = stored.len() as u64 - plain.len() as u64;
    assert!(overhead <= (plain.len() as u64).div_ceil(65536) * 16 + 1024);
}

/// The pod takes exactly what a client makes of the largest file.
#[test]
fn the_largest_file_still_fits_the_pods_cap_once_encrypted() {
    let piece = vec![7u8; CHUNK_BYTES];
    for retention in [Retention::Kept, Retention::Temporary] {
        let max = match retention {
            Retention::Kept => nostr_bbs_core::attachment::EPUB_MAX_BYTES,
            Retention::Temporary => nostr_bbs_core::attachment::VIDEO_MAX_BYTES,
        };
        let mut sealer = Sealer::new().unwrap();
        let mut stored = 0;
        for _ in 0..max / CHUNK_BYTES as u64 {
            stored += sealer.push(&piece).unwrap().len() as u64;
        }
        stored += sealer.finish().unwrap().0.len() as u64;
        assert!(stored > max && stored <= retention.max_sealed_bytes());
    }
}

/// A member of the zone who does not have the message has the zone's key, the
/// stored bytes and other files' links. None of them opens this file.
#[test]
fn without_the_message_there_is_no_key() {
    use nostr_bbs_core::keys::generate_keypair;
    let (stored, sealed) = seal(&epub(b"secret"), 1000);
    let mine = sealed.link(&object("keep"), "a.epub", POD).unwrap();
    let (_, other) = seal(&epub(b"secret"), 1000);
    let other = other.link(&object("keep"), "a.epub", POD).unwrap();
    // Every file has its own key, even for the same contents.
    assert_ne!(mine.identity, other.identity);
    // Their digest is right, so only the key can be what fails.
    let with = |identity: String| SealedLink {
        identity,
        ..mine.clone()
    };
    assert!(opened(&stored, &with(other.identity))
        .unwrap_err()
        .starts_with("cannot open"));
    let zone = generate_keypair().unwrap();
    let zone_as_age = bech32::encode_upper::<bech32::Bech32>(
        bech32::Hrp::parse("age-secret-key-").unwrap(),
        zone.secret.as_bytes(),
    )
    .unwrap();
    assert!(opened(&stored, &with(zone_as_age))
        .unwrap_err()
        .starts_with("cannot open"));
    assert!(opened(&stored, &mine).is_ok());
}

/// The whole path a message takes: the link is inside the ciphertext the relay
/// gets, a member with the zone key gets the file, and one without does not
/// even learn that there is one.
#[test]
fn the_key_is_only_ever_inside_the_encrypted_message() {
    use crate::zone_crypto::{apply_write_plan, generate_zone_key, read_outcome};
    use crate::zone_crypto::{ReadOutcome, WritePlan};
    use nostr_bbs_core::keys::{Keypair, SecretKey};
    use nostr_bbs_core::signer::{PrfSigner, Signer};

    let secret = SecretKey::from_bytes([9; 32]).unwrap();
    let public = secret.public_key();
    let author = PrfSigner::new(Keypair { secret, public });
    let key = generate_zone_key("zone2", 1, "", 0).unwrap();
    let plain = epub(b"chapter one");
    let (stored, sealed) = seal(&plain, 1000);
    let link = sealed.link(&object("keep"), "book.epub", POD).unwrap();
    let unsigned = nostr_bbs_core::UnsignedEvent {
        pubkey: author.public_key().to_string(),
        created_at: 1,
        kind: 42,
        tags: vec![vec!["e".into(), "chan".into(), "".into(), "root".into()]],
        content: format!("For you\n{}", link.to_url()),
    };
    // Pasted where messages are not encrypted, it is not sent at all.
    let e = block_on(apply_write_plan(
        &WritePlan::Plain,
        &author,
        unsigned.clone(),
    ))
    .unwrap_err();
    assert!(e.contains("not encrypted"), "{e}");
    let out = block_on(apply_write_plan(
        &WritePlan::Encrypt(key.clone()),
        &author,
        unsigned,
    ))
    .unwrap();
    let ev = block_on(author.sign_event(out)).unwrap();
    let on_the_wire = serde_json::to_string(&ev).unwrap();
    for gone in ["AGE-SECRET", "book.epub", &link.object_url, &link.sha256] {
        assert!(!on_the_wire.contains(gone), "{gone}");
    }

    let ReadOutcome::Decrypted(text) = read_outcome(&ev, |_, _| Some(key.clone())) else {
        panic!("a member reads it");
    };
    let got = SealedLink::parse(text.lines().last().unwrap(), POD).unwrap();
    assert_eq!(opened(&stored, &got).unwrap(), plain);
    assert_eq!(read_outcome(&ev, |_, _| None), ReadOutcome::MissingKey);
}

#[test]
fn changed_cut_or_swapped_bytes_are_refused() {
    let plain = vec![3u8; 200_000];
    let (stored, sealed) = seal(&plain, 50_000);
    let link = sealed.link(&object("keep"), "a.epub", POD).unwrap();
    let mut changed = stored.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(opened(&changed, &link).unwrap_err().starts_with("damaged"));
    // Cut at an age chunk boundary, where every remaining chunk is genuine.
    let header = stored.len() - plain.len() - 4 * 16;
    let cut = &stored[..header + 65_552];
    assert!(opened(cut, &link).is_err());
    let mut longer = stored.clone();
    longer.push(0);
    assert!(opened(&longer, &link).is_err());
    // A genuine age file for the same key that the author did not send: only
    // the digest in the signed message can tell.
    let to = age::x25519::Identity::from_str(&link.identity)
        .unwrap()
        .to_public();
    let forged = age::encrypt(&to, b"something else").unwrap();
    assert_eq!(
        opened(&forged, &link).unwrap_err(),
        "not the bytes the author sent"
    );
}

#[test]
fn an_opened_file_must_be_what_its_name_says() {
    let (_, sealed) = seal(b"", 1);
    let link = |token: &str, name: &str| sealed.link(&object(token), name, POD).unwrap();
    let mp4 = b"\0\0\0\x18ftypisom....";
    let png = b"\x89PNG\r\n\x1a\n....";
    assert_eq!(
        link("keep", "a.epub").opened_type(&epub(b"")),
        Some("application/epub+zip")
    );
    assert_eq!(link("temp", "a.mp4").opened_type(mp4), Some("video/mp4"));
    assert_eq!(link("keep", "a.png").opened_type(png), Some("image/png"));
    // A picture is typed by its bytes, so a name cannot make it anything else.
    assert_eq!(link("keep", "a.html").opened_type(png), Some("image/png"));
    for (token, name, head) in [
        ("keep", "a.epub", &png[..]),
        ("temp", "a.mp4", png),
        ("keep", "a.png", b"<svg xmlns='x' onload='y'>"),
        ("keep", "a.html", b"<html><script>"),
        // A video that would outlive the 14 days.
        ("keep", "a.mp4", mp4),
    ] {
        assert_eq!(link(token, name).opened_type(head), None, "{token} {name}");
    }
}

#[test]
fn links_survive_the_text_around_them_and_bad_ones_are_not_links() {
    let (_, sealed) = seal(b"x", 1);
    let name = "Ça (final), v2 & more #1.epub";
    let url = sealed.link(&object("keep"), name, POD).unwrap().to_url();
    assert!(!url.contains(|c: char| c.is_whitespace() || "(),<>[]".contains(c)));
    let link = SealedLink::parse(&url, POD).unwrap();
    assert_eq!(link.name, name);
    assert_eq!(link.object_url, object("keep"));
    assert_eq!(link.to_url(), url);
    assert!(!format!("{link:?}").contains("AGE-SECRET"), "{link:?}");

    let bad = [
        object("keep"),
        url.replace(POD, "https://evil.example"),
        url.replace("-keep.age", "-keep.epub"),
        url.replace("AGE-SECRET-KEY-1", "AGE-SECRET-KEY-2"),
        url.replace("&sha256=", "&sha256=zz"),
        url.split("&name").next().unwrap().to_string(),
        url.split("&sha256").next().unwrap().to_string(),
    ];
    for b in bad {
        assert_eq!(SealedLink::parse(&b, POD), None, "{b}");
    }
}

#[test]
fn file_names_are_cleaned_for_showing_and_saving() {
    let (_, sealed) = seal(b"x", 1);
    let name = |n: &str| {
        let l = sealed.link(&object("keep"), n, POD).unwrap();
        SealedLink::parse(&l.to_url(), POD).unwrap().name
    };
    assert_eq!(name("../../etc/pass\0wd.epub"), "....etcpasswd.epub");
    assert_eq!(name("book\u{202E}bupe.exe"), "bookbupe.exe");
    assert_eq!(name(" \n "), "attachment");
    let long = name(&format!("{}.epub", "é".repeat(300)));
    assert_eq!(long.chars().count(), 80);
    assert!(long.ends_with(".epub"));
}

#[test]
fn text_views_show_the_name_and_never_the_key() {
    let (_, sealed) = seal(b"x", 1);
    let url = sealed
        .link(&object("keep"), "My book.epub", POD)
        .unwrap()
        .to_url();
    assert!(carries_key(&url));
    assert_eq!(
        name_sealed_links(&format!("Try this\n{url} please")),
        "Try this\n[My book.epub] please"
    );
    for shown in [
        crate::topics::thread::first_line(&url),
        crate::topics::board::topic_title(&url),
    ] {
        assert_eq!(shown, "[My book.epub]");
    }
    // One this client cannot read is hidden as well.
    let odd = url.split("&name").next().unwrap();
    assert_eq!(
        name_sealed_links(&format!("see ({odd}) ok")),
        "see [attachment] ok"
    );
    assert_eq!(name_sealed_links("plain  text\n"), "plain  text\n");
}

/// The pod's check of the form takes what the `age` crate writes, whose headers
/// vary at random, and nothing that was not encrypted.
#[test]
fn the_pods_form_check_knows_age_files_from_others() {
    let mut stored = Vec::new();
    for _ in 0..200 {
        stored = seal(b"some text", 9).0;
        assert!(has_age_form(&stored));
    }
    let header = stored.windows(4).position(|w| w == b"--- ").unwrap() + 48;
    for cut in [0, 10, AGE_MAGIC.len(), header - 10, header, header + 31] {
        assert!(!has_age_form(&stored[..cut]), "{cut}");
    }
    for clear in [&b"plain text"[..], b"\n<html>", &[b'\n'; 400], &[0; 400]] {
        let dressed = [AGE_MAGIC, clear].concat();
        assert!(!has_age_form(&dressed));
    }
}

#[test]
fn a_file_over_its_limit_is_not_opened() {
    // Named as a picture, which is opened on sight, but longer than any.
    let plain = vec![0u8; PICTURE_MAX_BYTES as usize + 200_000];
    let (stored, sealed) = seal(&plain, CHUNK_BYTES);
    let as_picture = sealed.link(&object("keep"), "a.jpg", POD).unwrap();
    assert_eq!(
        opened(&stored, &as_picture),
        Err("over its size limit".to_string())
    );
    let as_book = sealed.link(&object("keep"), "a.epub", POD).unwrap();
    assert!(opened(&stored, &as_book).is_ok());
}

#[test]
fn every_spelling_of_a_link_opens_and_is_guarded() {
    for link in link_spellings(&test_link("a book.epub")) {
        assert!(SealedLink::parse(&link, POD).is_some(), "{link}");
        guarded(&link);
    }
}

/// Every place that must not show the key of `link` does not.
fn guarded(link: &str) {
    assert!(carries_key(link), "{link}");
    let around = format!("see {link} and [this]({link})");
    for shown in [
        name_sealed_links(link),
        name_sealed_links(&around),
        crate::topics::thread::first_line(link),
        crate::topics::board::topic_title(link),
        crate::utils::sanitize::sanitize_markdown(&around),
        crate::utils::sanitize::sanitize_markdown_inline(&around),
    ] {
        assert!(!carries_key(&shown), "{shown}");
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod properties {
    use super::*;
    use proptest::prelude::*;

    /// One field of a fragment: a real one in some spelling, or anything.
    fn field(key: String) -> impl Strategy<Value = String> {
        let other = key.to_ascii_lowercase();
        let mixed: String = key
            .char_indices()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_lowercase()
                } else {
                    c
                }
            })
            .collect();
        prop_oneof![
            4 => prop::sample::select(vec![key, other, mixed]).prop_map(|k| format!("age={k}")),
            3 => Just(format!("sha256={}", "0a".repeat(32))),
            3 => "[a-z%0-9 .]{0,12}".prop_map(|n| format!("name={n}")),
            1 => "[A-Za-z0-9]{0,6}=[ -~]{0,20}",
            1 => "[ -~]{0,20}",
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4000))]

        /// Whatever the reader accepts, the guard catches.
        #[test]
        fn nothing_the_reader_accepts_gets_past_the_guard(
            fields in prop::collection::vec(field(KEY.with(Clone::clone)), 0..6),
        ) {
            let link = format!("{}#{}", object("keep"), fields.join("&"));
            if SealedLink::parse(&link, POD).is_some() {
                guarded(&link);
            }
        }
    }

    thread_local! {
        static KEY: String = {
            let link = test_link("a.epub");
            link.split("age=AGE").nth(1)
                .and_then(|k| k.split('&').next())
                .map(|k| format!("AGE{k}"))
                .unwrap()
        };
    }
}
