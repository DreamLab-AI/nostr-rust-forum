//! The draft file an agent writes, and the event it becomes.
//!
//! ```toml
//! channel = "<section id>"
//! reply_to = "<topic's opening post id>"
//! mentions = ["<public key of the person answered>"]
//! content = """
//! Thanks for the report. Which browser is it?
//! """
//! ```

use serde::Deserialize;

use nostr_bbs_core::thread::channel_message_tags;

use crate::policy::{Draft, KIND_CHANNEL_MESSAGE, KIND_REACTION};
use crate::Error;

/// A draft file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftFile {
    /// Event kind; 42 if absent.
    #[serde(default = "default_kind")]
    pub kind: u64,
    /// The section to post in.
    #[serde(default)]
    pub channel: Option<String>,
    /// The post to reply to. On this forum that is the topic's opening post.
    #[serde(default)]
    pub reply_to: Option<String>,
    /// People to notify.
    #[serde(default)]
    pub mentions: Vec<String>,
    /// Exact tags, instead of the three fields above.
    #[serde(default)]
    pub tags: Option<Vec<Vec<String>>>,
    /// The text. White space at either end is dropped, and Windows line ends
    /// become line feeds.
    pub content: String,
}

fn default_kind() -> u64 {
    KIND_CHANNEL_MESSAGE
}

impl DraftFile {
    /// Read a draft file's text.
    ///
    /// # Errors
    ///
    /// If it is not TOML, has an unknown field, or mixes `tags` with the
    /// fields that make tags.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let file: Self = toml::from_str(text).map_err(|e| Error::Invalid(format!("draft: {e}")))?;
        let placed = file.channel.is_some() || file.reply_to.is_some() || !file.mentions.is_empty();
        if file.tags.is_some() && placed {
            return Err(Error::Invalid(
                "draft: give either tags, or channel, reply_to and mentions".into(),
            ));
        }
        Ok(file)
    }

    /// The event to ask for, dated `now`.
    ///
    /// ```
    /// # use nostr_bbs_agent_signer::draft::DraftFile;
    /// let (section, topic) = ("11".repeat(32), "22".repeat(32));
    /// let file = DraftFile::parse(&format!(
    ///     "channel = '{section}'\nreply_to = '{topic}'\ncontent = 'hello'"
    /// ))?;
    /// let draft = file.to_draft(1_800_000_000);
    /// assert_eq!(draft.kind, 42);
    /// assert_eq!(draft.tags[0], ["e", section.as_str(), "", "root"]);
    /// assert_eq!(draft.tags[1], ["e", topic.as_str(), "", "reply"]);
    /// # Ok::<(), nostr_bbs_agent_signer::Error>(())
    /// ```
    pub fn to_draft(&self, now: u64) -> Draft {
        let tags = self.tags.clone().unwrap_or_else(|| {
            let mut tags = match &self.channel {
                Some(channel) if self.kind != KIND_REACTION => channel_message_tags(channel, None),
                _ => Vec::new(),
            };
            if let Some(target) = &self.reply_to {
                let mut tag = vec!["e".to_owned(), target.clone()];
                if self.kind != KIND_REACTION {
                    tag.extend([String::new(), "reply".to_owned()]);
                }
                tags.push(tag);
            }
            tags.extend(self.mentions.iter().map(|p| vec!["p".into(), p.clone()]));
            tags
        });
        Draft {
            kind: self.kind,
            created_at: now,
            tags,
            content: self.content.replace("\r\n", "\n").trim().to_owned(),
        }
    }
}
