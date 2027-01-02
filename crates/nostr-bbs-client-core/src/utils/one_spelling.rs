//! One name for what this browser keeps for an account.
//!
//! Lists, alerts, read marks and drafts are stored under their account's public
//! key, which is written in lower case. Entries can also be there under the same
//! key in capitals. [`settle`] brings both together under the lower-case name
//! before anything reads them.

use serde_json::Value;

use crate::utils::web_storage::Area;

/// How the names of this site's own entries start. Others are not touched.
const OURS: [&str; 6] = [
    "nostrbbs:",
    "nostrbbs_",
    "nostr_bbs_",
    "nbbs:",
    "draft:",
    "draft-quote:",
];

/// `name` with every public key in it in lower case; `None` when it has no key
/// in capitals, or is not ours.
fn lower_name(name: &str) -> Option<String> {
    if !OURS.iter().any(|start| name.starts_with(start)) {
        return None;
    }
    let is_key = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    let parts: Vec<String> = name
        .split(':')
        .map(|part| match is_key(part) {
            true => part.to_ascii_lowercase(),
            false => part.to_string(),
        })
        .collect();
    Some(parts.join(":")).filter(|lower| lower != name)
}

/// Bring what is stored under a key in capitals to the lower-case name. An entry
/// goes from its old name only once all it holds is under the new one: when the
/// browser refuses the copy it stays, and the next page tries again.
pub(crate) fn settle() {
    for area in [Area::Local, Area::Session] {
        for old in area.keys() {
            let Some(name) = lower_name(&old) else {
                continue;
            };
            let Some(was) = area.get(&old) else {
                continue;
            };
            let whole = match area.get(&name) {
                None => Some(was),
                Some(now) if now == was => Some(now),
                Some(now) => join(&now, &was),
            };
            let Some(whole) = whole else {
                continue;
            };
            if area.set(&name, &whole) && area.get(&name).as_deref() == Some(whole.as_str()) {
                area.remove(&old);
            }
        }
    }
}

/// The lists `now` and `was` as one, and of two times the later. `None` for
/// anything else: a text, such as a draft, or a place in the forum cannot be two.
fn join(now: &str, was: &str) -> Option<String> {
    let now: Value = serde_json::from_str(now).ok()?;
    let was: Value = serde_json::from_str(was).ok()?;
    let whole = match (now, was) {
        // Some lists are stored as a text that holds the list.
        (Value::String(now), Value::String(was)) => Value::String(join(&now, &was)?),
        (Value::Object(now), Value::Object(was)) => {
            let holds_lists = |o: &Map| {
                all(o, Value::is_number) || o.values().any(|v| v.is_object() || v.is_array())
            };
            if !(holds_lists(&now) && holds_lists(&was)) {
                return None;
            }
            both(now, was)
        }
        (now @ Value::Array(_), was @ Value::Array(_)) if is_list(&now) && is_list(&was) => {
            joined(now, was)
        }
        (now @ Value::Number(_), was @ Value::Number(_)) => joined(now, was),
        _ => return None,
    };
    serde_json::to_string(&whole).ok()
}

type Map = serde_json::Map<String, Value>;

fn all(map: &Map, kind: impl Fn(&Value) -> bool) -> bool {
    map.values().all(kind)
}

/// Whether `value` holds any number of things of one kind. With unlike ones it is
/// one thing: a time and whether it was read, or a post and when it was seen.
fn is_list(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            all(map, Value::is_number) || all(map, Value::is_object) || all(map, Value::is_array)
        }
        Value::Array(items) => {
            items.iter().all(Value::is_string)
                || items.iter().all(Value::is_object)
                || items.iter().all(Value::is_array)
        }
        _ => false,
    }
}

/// What tells one item of a list from another: its id, the first value of a
/// pair, or all of it.
fn id_of(item: &Value) -> &Value {
    match item {
        Value::Object(fields) => fields.get("id").unwrap_or(item),
        Value::Array(pair) => pair.first().unwrap_or(item),
        _ => item,
    }
}

fn both(mut now: Map, was: Map) -> Value {
    for (name, was) in was {
        let whole = match now.remove(&name) {
            Some(now) => joined(now, was),
            None => was,
        };
        now.insert(name, whole);
    }
    Value::Object(now)
}

/// Everything in either list. Where both say something of the same thing, the
/// newer holds (see [`newer`]).
fn joined(now: Value, was: Value) -> Value {
    let lists = is_list(&now) && is_list(&was);
    match (now, was) {
        (Value::Object(now), Value::Object(was)) if lists => both(now, was),
        (Value::Array(mut now), Value::Array(mut was)) if lists => {
            was.retain(|old| {
                let same = now.iter_mut().find(|new| id_of(new) == id_of(old));
                same.map(|new| *new = newer(new.take(), old.clone()))
                    .is_none()
            });
            // Lists of records have the newest first, and those of names and
            // of pairs have it last.
            if now.iter().chain(&was).all(Value::is_object) {
                now.extend(was);
                Value::Array(now)
            } else {
                was.extend(now);
                Value::Array(was)
            }
        }
        (now, was) => newer(now, was),
    }
}

/// What holds of two records of one thing: the one with the later time, and
/// `now` when neither is later. What was read in either has been read. In a pair
/// each value counts for itself.
fn newer(now: Value, was: Value) -> Value {
    let time = |record: &Map| {
        let mut times = ["timestamp", "at", "created_at"].iter();
        times.find_map(|name| record.get(*name)?.as_f64())
    };
    match (now, was) {
        (Value::Number(now), Value::Number(was)) => {
            let later = was.as_f64() > now.as_f64();
            Value::Number(if later { was } else { now })
        }
        (Value::Bool(now), Value::Bool(was)) => Value::Bool(now || was),
        (Value::Object(now), Value::Object(was)) => {
            let read = [&now, &was]
                .iter()
                .any(|r| r.get("read") == Some(&true.into()));
            let later = time(&was) > time(&now);
            let mut record = if later { was } else { now };
            if read {
                record.insert("read".into(), true.into());
            }
            Value::Object(record)
        }
        (Value::Array(now), Value::Array(was)) if now.len() == was.len() => {
            now.into_iter().zip(was).map(|(n, w)| newer(n, w)).collect()
        }
        (now, _) => now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::web_storage::{everything, lose_writes_at, refuse_writes_at};
    use serde_json::json;

    const LOWER: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    fn empty() {
        for ((area, key), _) in everything() {
            area.remove(&key);
        }
        refuse_writes_at(None);
        lose_writes_at(None);
    }

    fn capitals() -> String {
        LOWER.to_ascii_uppercase()
    }

    #[test]
    fn what_was_kept_under_a_key_in_capitals_is_found() {
        empty();
        let kept = [
            "nostrbbs:notifications:{}",
            "nostrbbs:thread_subs:v1:{}",
            "nostrbbs:mutes:v2:{}",
            "nostrbbs_recent_searches:v2:{}",
            "nbbs:dm-read-marks:{}",
            "nostr_bbs_open_messages:v1:{}",
            "draft:v2:{}:section",
            "draft-quote:v1:{}:section",
        ];
        for name in kept {
            Area::Local.set(&name.replace("{}", &capitals()), name);
        }
        // Not ours, no key, and one that is right already.
        let others = [capitals(), format!("other:{}", capitals())];
        for name in others.iter().map(String::as_str).chain(["draft:v2:ABC"]) {
            Area::Local.set(name, "stays");
        }
        settle();
        for name in kept {
            assert_eq!(
                Area::Local.get(&name.replace("{}", LOWER)).as_deref(),
                Some(name)
            );
        }
        assert_eq!(everything().len(), kept.len() + 3);
        for name in others.iter().map(String::as_str).chain(["draft:v2:ABC"]) {
            assert_eq!(Area::Local.get(name).as_deref(), Some("stays"));
        }
        let once = everything();
        settle();
        assert_eq!(everything(), once);
    }

    #[test]
    fn an_entry_that_cannot_be_copied_stays() {
        empty();
        let old = format!("draft:v2:{}:s", capitals());
        Area::Local.set(&old, "words");
        refuse_writes_at(Some(
            "draft:v2:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789:s",
        ));
        settle();
        assert_eq!(Area::Local.get(&old).as_deref(), Some("words"));
        refuse_writes_at(None);
        settle();
        assert_eq!(Area::Local.get(&old), None);
        let now = Area::Local.get(&format!("draft:v2:{LOWER}:s"));
        assert_eq!(now.as_deref(), Some("words"));
    }

    #[test]
    fn an_entry_goes_only_when_its_copy_can_be_read_back() {
        empty();
        let old = format!("draft:v2:{}:s", capitals());
        Area::Local.set(&old, "words");
        lose_writes_at(Some(
            "draft:v2:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789:s",
        ));
        settle();
        assert_eq!(Area::Local.get(&old).as_deref(), Some("words"));
    }

    #[test]
    fn what_this_window_keeps_is_found_too() {
        empty();
        let (new, old) = (
            format!("draft:v2:{LOWER}:s"),
            format!("draft:v2:{}:s", capitals()),
        );
        Area::Session.set(&old, "words");
        settle();
        assert_eq!(Area::Session.get(&new).as_deref(), Some("words"));
        assert_eq!(everything().len(), 1);
    }

    #[test]
    fn an_entry_that_cannot_be_read_stays_and_so_does_the_other() {
        let list = json!({"items": [{"id": "1"}]}).to_string();
        for broken in ["{\"items\": [", ""] {
            assert_eq!(settled(&list, broken), (list.clone(), true));
            assert_eq!(settled(broken, &list), (broken.to_string(), true));
        }
    }

    /// What `now` under the lower-case name and `was` under the other become,
    /// and whether the old entry stays.
    fn settled(now: &str, was: &str) -> (String, bool) {
        empty();
        let (new, old) = (
            format!("nostrbbs:x:{LOWER}"),
            format!("nostrbbs:x:{}", capitals()),
        );
        Area::Local.set(&new, now);
        Area::Local.set(&old, was);
        settle();
        let stays = Area::Local.get(&old).is_some();
        (Area::Local.get(&new).unwrap(), stays)
    }

    #[test]
    fn lists_kept_under_both_spellings_become_one() {
        let cases = [
            // Read marks: maps of times, pairs with a flag, and a floor.
            (
                json!({"floor": 0, "topics": {"a": 5, "b": 9}, "channels": {}, "posts": {"p": [7, true]}}),
                json!({"floor": 4, "topics": {"a": 8, "c": 1}, "channels": {"z": 2}, "posts": {"p": [6, false], "q": [3, true]}}),
                json!({"floor": 4, "topics": {"a": 8, "b": 9, "c": 1}, "channels": {"z": 2}, "posts": {"p": [7, true], "q": [3, true]}}),
            ),
            (
                json!([["b", 9]]),
                json!([["a", 1], ["b", 2]]),
                json!([["a", 1], ["b", 9]]),
            ),
            (json!({"a": 5}), json!({"b": 6}), json!({"a": 5, "b": 6})),
            // Alerts: the newest first, one each. An empty list is stored as
            // soon as a page opens.
            (
                json!({"items": [{"id": "2", "read": true}]}),
                json!({"items": [{"id": "2", "read": false}, {"id": "1", "read": false}]}),
                json!({"items": [{"id": "2", "read": true}, {"id": "1", "read": false}]}),
            ),
            (
                json!({"items": []}),
                json!({"items": [{"id": "1"}]}),
                json!({"items": [{"id": "1"}]}),
            ),
            // Mutes.
            (
                json!({"muted_users": ["x"], "muted_channels": []}),
                json!({"muted_users": ["y", "x"], "muted_channels": ["c"]}),
                json!({"muted_users": ["y", "x"], "muted_channels": ["c"]}),
            ),
            // An alert that was read under either name has been read.
            (
                json!({"items": [{"id": "1", "timestamp": 5, "read": false}]}),
                json!({"items": [{"id": "1", "timestamp": 5, "read": true}]}),
                json!({"items": [{"id": "1", "timestamp": 5, "read": true}]}),
            ),
            // The later time of a pair, and a post that was read.
            (
                json!([["a", 1], ["b", 2]]),
                json!([["b", 9]]),
                json!([["a", 1], ["b", 9]]),
            ),
            (
                json!({"posts": {"p": [6, false]}}),
                json!({"posts": {"p": [7, true]}}),
                json!({"posts": {"p": [7, true]}}),
            ),
            // "Everything up to here is read" is one time.
            (json!(5), json!(8), json!(8)),
            (json!(8), json!(5), json!(8)),
            // A record in a map is taken whole.
            (
                json!({"positions": {"c": {"last_event_id": "new", "timestamp": 5}}}),
                json!({"positions": {"c": {"last_event_id": "old", "timestamp": 4}, "d": {"last_event_id": "d", "timestamp": 1}}}),
                json!({"positions": {"c": {"last_event_id": "new", "timestamp": 5}, "d": {"last_event_id": "d", "timestamp": 1}}}),
            ),
            (
                json!({"positions": {"c": {"last_event_id": "first", "timestamp": 1000}}}),
                json!({"positions": {"c": {"last_event_id": "last", "timestamp": 2000}}}),
                json!({"positions": {"c": {"last_event_id": "last", "timestamp": 2000}}}),
            ),
            // A list stored as a text.
            (
                json!("[{\"query\":\"new\"}]"),
                json!("[{\"query\":\"old\"}]"),
                json!("[{\"query\":\"new\"},{\"query\":\"old\"}]"),
            ),
        ];
        for (now, was, whole) in cases {
            let (got, stays) = settled(&now.to_string(), &was.to_string());
            let got: Value = serde_json::from_str(&got).unwrap();
            assert_eq!((got, stays), (whole, false));
        }
    }

    #[test]
    fn of_two_texts_the_lower_case_one_is_used_and_the_other_stays() {
        let place = |p: &str, topic: bool| match topic {
            true => json!({"path": p, "zone": "z", "topic": "t"}).to_string(),
            false => json!({"path": p, "zone": "z"}).to_string(),
        };
        for (now, was) in [
            ("new words".to_string(), "old words".to_string()),
            ("\"new\"".into(), "\"old\"".into()),
            (place("/a", false), place("/b", true)),
            (
                json!(["topic", "digest", ["id", "by"]]).to_string(),
                json!(["other", "digest", ["id", "by"]]).to_string(),
            ),
        ] {
            assert_eq!(settled(&now, &was), (now, true));
        }
    }
}
