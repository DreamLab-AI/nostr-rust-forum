//! Text-only page metadata from an HTML document: title, description and
//! site name, from Open Graph, then Twitter card tags, then the document's own
//! `<title>` and `description`. Nothing else leaves the fetcher: no images,
//! no HTML, no URLs.

use std::sync::OnceLock;

use regex::Regex;

/// Longest title, description and site name returned, in characters.
const MAX_TITLE: usize = 300;
const MAX_DESCRIPTION: usize = 600;
const MAX_SITE: usize = 100;

/// What a page says about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meta {
    pub title: Option<String>,
    pub description: Option<String>,
    pub site_name: Option<String>,
}

fn meta_tag() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<meta\b[^>]*>").expect("static regex"))
}

fn attr() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?is)([a-z_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#)
            .expect("static regex")
    })
}

fn title_tag() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<title\b[^>]*>(.*?)</title\s*>").expect("static regex"))
}

/// Read the metadata from `html`.
pub fn extract(html: &str) -> Meta {
    let mut tags: Vec<(String, String)> = Vec::new();
    for tag in meta_tag().find_iter(html) {
        let (mut key, mut content) = (None, None);
        for c in attr().captures_iter(tag.as_str()) {
            let name = c[1].to_ascii_lowercase();
            let value = c
                .get(2)
                .or(c.get(3))
                .or(c.get(4))
                .map_or("", |m| m.as_str());
            match name.as_str() {
                "property" | "name" => key = Some(value.to_ascii_lowercase()),
                "content" => content = Some(value.to_string()),
                _ => {}
            }
        }
        if let (Some(k), Some(v)) = (key, content) {
            tags.push((k, v));
        }
    }
    let first = |keys: &[&str], max: usize| {
        keys.iter()
            .find_map(|k| {
                tags.iter()
                    .find(|(name, _)| name == k)
                    .map(|(_, v)| v.clone())
            })
            .and_then(|v| clean(&v, max))
    };
    let title = first(&["og:title", "twitter:title"], MAX_TITLE).or_else(|| {
        title_tag()
            .captures(html)
            .and_then(|c| clean(&c[1], MAX_TITLE))
    });
    Meta {
        title,
        description: first(
            &["og:description", "twitter:description", "description"],
            MAX_DESCRIPTION,
        ),
        site_name: first(&["og:site_name", "application-name"], MAX_SITE),
    }
}

/// Decode entities, drop markup and control characters, collapse whitespace
/// and cap the length; `None` when nothing is left.
pub fn clean(raw: &str, max: usize) -> Option<String> {
    static TAGS: OnceLock<Regex> = OnceLock::new();
    let no_tags = TAGS
        .get_or_init(|| Regex::new(r"(?s)<[^>]*>").expect("static regex"))
        .replace_all(raw, " ");
    let decoded = decode_entities(&no_tags);
    let mut out = String::new();
    let mut space = false;
    for ch in decoded.chars() {
        if ch.is_whitespace() || ch.is_control() || is_invisible(ch) {
            space = !out.is_empty();
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(ch);
    }
    if out.chars().count() > max {
        out = out
            .chars()
            .take(max - 1)
            .collect::<String>()
            .trim_end()
            .to_string()
            + "…";
    }
    (!out.is_empty()).then_some(out)
}

/// Format and direction controls that can disguise text.
fn is_invisible(ch: char) -> bool {
    matches!(ch, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

fn decode_entities(s: &str) -> String {
    static ENT: OnceLock<Regex> = OnceLock::new();
    ENT.get_or_init(|| {
        Regex::new(r"&(#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z]{2,8});").expect("static regex")
    })
    .replace_all(s, |c: &regex::Captures<'_>| {
        let e = &c[1];
        let ch = if let Some(hex) = e.strip_prefix("#x").or_else(|| e.strip_prefix("#X")) {
            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
        } else if let Some(dec) = e.strip_prefix('#') {
            dec.parse().ok().and_then(char::from_u32)
        } else {
            match e {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                "ndash" => Some('–'),
                "mdash" => Some('—'),
                "hellip" => Some('…'),
                "rsquo" => Some('’'),
                "lsquo" => Some('‘'),
                "rdquo" => Some('”'),
                "ldquo" => Some('“'),
                _ => None,
            }
        };
        ch.map_or_else(|| c[0].to_string(), String::from)
    })
    .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_graph_wins_then_fallbacks() {
        let html = r#"<html><head><title>Doc &amp; title</title>
            <meta property="og:title" content="OG &quot;title&quot;">
            <meta content='Twitter desc' name='twitter:description'>
            <meta name="description" content="plain desc">
            <meta property=og:site_name content=Example>
            </head></html>"#;
        let m = extract(html);
        assert_eq!(m.title.as_deref(), Some("OG \"title\""));
        assert_eq!(m.description.as_deref(), Some("Twitter desc"));
        assert_eq!(m.site_name.as_deref(), Some("Example"));
        let plain = extract("<title>\n  Just   a <b>title</b>&#x21;\n</title>");
        assert_eq!(plain.title.as_deref(), Some("Just a title !"));
        assert_eq!(plain.description, None);
        assert_eq!(extract("<p>nothing</p>"), Meta::default());
    }

    #[test]
    fn text_is_cleaned_and_capped() {
        assert_eq!(
            clean("a\u{202e}b\u{200b}c\u{0007}d", 50).as_deref(),
            Some("a b c d")
        );
        assert_eq!(clean("  <script>x</script> ", 50).as_deref(), Some("x"));
        assert_eq!(clean("   ", 50), None);
        let long = clean(&"word ".repeat(200), 20).unwrap();
        assert!(long.chars().count() <= 20 && long.ends_with('…'));
        assert_eq!(
            clean("&lt;b&gt; &bogus; &#128512;", 50).as_deref(),
            Some("<b> &bogus; 😀")
        );
    }
}
