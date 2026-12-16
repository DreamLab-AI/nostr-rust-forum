//! Section-local, reversible topic groups. Member IDs remain independent
//! read and subscription keys. Titles are opened only by authorised clients.
use super::board::{topic_title, TopicSummary};
use std::collections::{HashMap, HashSet};

/// A moderator's choice of primary (first) and absorbed topics.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
pub struct Group {
    /// One set of equivalent IDs for each original topic.
    pub roots: Vec<Vec<String>>,
    /// Optional replacement heading. Ciphertext when an epoch is present.
    pub title: String,
    /// Zone key epoch for a protected title.
    pub epoch: Option<u32>,
    /// Authenticated admin who wrote the heading.
    pub author: String,
    /// Older history must not generate new subscription alerts on merge.
    pub since: u64,
}
impl Group {
    /// Primary root, as selected by the moderator.
    pub fn primary(&self) -> &str {
        &self.roots[0][0]
    }
    /// Does this group include the given original or sealed ID?
    pub fn contains(&self, id: &str) -> bool {
        self.roots.iter().flatten().any(|k| k == id)
    }
    /// The primary currently visible to the reader, if loaded.
    pub fn visible<'a>(&'a self, topics: &HashMap<String, TopicSummary>) -> Option<&'a str> {
        self.roots[0]
            .iter()
            .find(|r| topics.contains_key(*r))
            .map(String::as_str)
    }
}

/// Snapshot returned by the relay for one authorised section.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
pub struct Groups {
    /// Section ID.
    pub channel: String,
    /// Optimistic concurrency check for moderator actions.
    pub revision: u64,
    /// Disjoint groups.
    pub groups: Vec<Group>,
}
impl Groups {
    /// Reject malformed and cross-section answers before updating a view.
    pub fn parse(channel: &str, value: serde_json::Value) -> Option<Self> {
        let s: Self = serde_json::from_value(value).ok()?;
        let mut seen = HashSet::new();
        if s.channel != channel
            || s.groups.len() > 32
            || s.groups.iter().any(|g| {
                !(2..=8).contains(&g.roots.len())
                    || g.roots.iter().any(|ids| {
                        !(1..=3).contains(&ids.len())
                            || ids.iter().any(|id| {
                                id.len() != 64
                                    || !id.bytes().all(|b| b.is_ascii_hexdigit())
                                    || !seen.insert(id)
                            })
                    })
            })
        {
            return None;
        }
        Some(s)
    }
    /// Find the group containing a topic.
    pub fn find(&self, id: &str) -> Option<&Group> {
        self.groups.iter().find(|g| g.contains(id))
    }
    /// Fold summaries once. A secondary opener counts as a post. If the
    /// primary disappears, never hide the remaining topics.
    pub fn fold(
        &self,
        topics: &mut HashMap<String, TopicSummary>,
        title: impl Fn(&Group) -> Option<String>,
    ) {
        for group in &self.groups {
            let Some(main) = group.visible(topics) else {
                continue;
            };
            let mut t = topics[main].clone();
            for keys in &group.roots[1..] {
                if let Some(other) = keys.iter().find_map(|k| topics.get(k)) {
                    t.reply_count = t
                        .reply_count
                        .saturating_add(other.reply_count.saturating_add(1));
                    if other.last_activity > t.last_activity {
                        t.last_activity = other.last_activity;
                        t.last_pubkey.clone_from(&other.last_pubkey);
                    }
                }
                for id in keys {
                    topics.remove(id);
                }
            }
            if let Some(label) = title(group) {
                t.content = label;
            }
            topics.insert(main.to_owned(), t);
        }
    }
}

/// Title-only shortlist. Exact normalised matches, token overlap and character
/// trigrams catch punctuation, reordered words and spelling variations.
pub fn suggestions(topics: &[TopicSummary], groups: &Groups) -> Vec<(String, String, u32)> {
    let mut index: HashMap<String, Vec<usize>> = HashMap::new();
    let mut candidates = Vec::new();
    let mut titles = Vec::new();
    for t in topics {
        if groups.find(&t.id).is_some() {
            continue;
        }
        let title = topic_title(&t.content);
        if title.starts_with('(') || title.starts_with('[') && title.ends_with(']') {
            continue;
        }
        let words: Vec<_> = title
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase)
            .collect();
        let normal = words.join(" ");
        if normal.chars().count() < 3 {
            continue;
        }
        let tokens: HashSet<String> = words
            .into_iter()
            .filter(|w| {
                !matches!(
                    w.as_str(),
                    "a" | "an" | "of" | "on" | "in" | "is" | "to" | "for" | "and" | "the"
                )
            })
            .collect();
        let grams: HashSet<String> = normal
            .chars()
            .collect::<Vec<_>>()
            .windows(3)
            .map(|s| s.iter().collect())
            .collect();
        let mut compared = HashSet::new();
        let mut keys: Vec<_> = tokens
            .iter()
            .map(|s| format!("w{s}"))
            .chain(grams.iter().map(|s| format!("g{s}")))
            .collect();
        keys.push(format!("={normal}"));
        let i = titles.len();
        for k in keys {
            let bucket = index.entry(k).or_default();
            for &j in bucket.iter().rev().take(32) {
                if !compared.insert(j) {
                    continue;
                }
                let (id, name, terms, tris): &(String, String, HashSet<String>, HashSet<String>) =
                    &titles[j];
                let dice = |a: &HashSet<String>, b: &HashSet<String>| {
                    200 * a.intersection(b).count() / (a.len() + b.len()).max(1)
                };
                let score = if name == &normal {
                    100
                } else {
                    let overlap = dice(&tokens, terms);
                    let shape = dice(&grams, tris);
                    if tokens.intersection(terms).count() >= 2 {
                        shape.max(overlap)
                    } else {
                        shape
                    }
                };
                if score >= 70 {
                    candidates.push((id.clone(), t.id.clone(), score as u32));
                }
            }
            bucket.push(i);
        }
        titles.push((t.id.clone(), normal, tokens, grams));
    }
    candidates.sort_unstable_by_key(|(a, b, n)| (std::cmp::Reverse(*n), a.clone(), b.clone()));
    candidates.truncate(12);
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(id: &str, name: &str, at: u64) -> TopicSummary {
        TopicSummary {
            id: id.into(),
            content: name.into(),
            created_at: at,
            last_activity: at,
            pubkey: id.into(),
            last_pubkey: id.into(),
            reply_count: 1,
        }
    }
    #[test]
    fn shortlist_is_manual_and_ignores_grouped_titles() {
        let ts = vec![
            row("a", "Cats and dogs!", 1),
            row("b", "CATS AND DOGS", 2),
            row("c", "Dogs & cats", 3),
            row("d", "Caterpillars", 4),
        ];
        let mut s = Groups::default();
        assert_eq!(suggestions(&ts, &s).len(), 3);
        s.groups.push(Group {
            roots: vec![vec!["a".into()], vec!["b".into()]],
            ..Default::default()
        });
        assert!(suggestions(&ts, &s).is_empty());
        let mut m = ts.into_iter().map(|t| (t.id.clone(), t)).collect();
        s.fold(&mut m, |_| Some("Custom".into()));
        assert_eq!(m["a"].content, "Custom");
        assert_eq!(m["a"].last_activity, 2);
        assert_eq!(m["a"].reply_count, 3);
        assert!(!m.contains_key("b"));
    }
}
