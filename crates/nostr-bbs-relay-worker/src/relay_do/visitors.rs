//! Volatile, per-section presence. No Nostr event, read cursor or D1 write.
//! Each request is separately authenticated and authorised before listing.
use super::{section_stats as stats, NostrRelayDO};
use crate::zone_config::ZoneConfig;
use std::collections::VecDeque;

const WINDOW: u64 = 30 * 60;
const LIMIT: usize = 4096;
const DISPLAY: usize = 64;

#[derive(Default)]
pub(super) struct Visitors(VecDeque<(u64, String, String, String)>);

impl Visitors {
    // Include the zone binding in the scope so a section moved to another
    // zone does not bring its old readers with it.
    fn list(
        &mut self,
        now: u64,
        zone: &str,
        channel: &str,
        member: &str,
        share: bool,
    ) -> Vec<String> {
        self.0.retain(|(seen, z, c, m)| {
            now.saturating_sub(*seen) < WINDOW
                && !(share && z == zone && c == channel && m == member)
        });
        if share {
            if self.0.len() >= LIMIT {
                self.0.pop_front();
            }
            self.0
                .push_back((now, zone.into(), channel.into(), member.into()));
        }
        let mut keys: Vec<_> = self
            .0
            .iter()
            .rev()
            .filter(|(_, z, c, m)| z == zone && c == channel && m != member)
            .take(DISPLAY)
            .map(|(_, _, _, m)| m.clone())
            .collect();
        keys.sort_unstable();
        keys
    }
}

impl NostrRelayDO {
    pub(super) async fn handle_visitors(
        &self,
        session_id: u64,
        ip: &str,
        ws: &worker::WebSocket,
        id: &str,
        body: &serde_json::Value,
    ) {
        if !self.check_rate_limit(ip) {
            return Self::send_closed(ws, id, stats::REFUSE_RATE);
        }
        let Some(channel) = stats::requested_channel(body) else {
            return Self::send_closed(ws, id, stats::REFUSE_INVALID);
        };
        let session = self
            .sessions
            .borrow()
            .get(&session_id)
            .and_then(|s| s.authed_pubkey.clone());
        let Some(pk) = session else {
            return Self::send_closed(ws, id, "auth-required: sign in to view visitors");
        };
        let ctx = self.resolve_viewer_context(Some(pk)).await;
        let Some(member) = ctx.access_pubkey.as_deref() else {
            return Self::send_closed(ws, id, stats::REFUSE_RESTRICTED);
        };
        let zones = ZoneConfig::load(&self.env);
        let lookup = self.cached_channel_zone(&channel, &zones).await;
        let Ok(Some(zone)) = &lookup else {
            return Self::send_closed(ws, id, stats::REFUSE_RESTRICTED);
        };
        if stats::admission(&lookup, &zones, &ctx) != stats::Admission::Admit
            || !(ctx.viewer_is_admin
                || !ctx.viewer_cohorts.is_empty()
                || self.is_whitelisted(member).await)
        {
            return Self::send_closed(ws, id, stats::REFUSE_RESTRICTED);
        }
        let share = body.get("share").and_then(|v| v.as_bool()) == Some(true);
        let keys = self.visitors.borrow_mut().list(
            crate::auth::js_now_secs(),
            zone,
            &channel,
            member,
            share,
        );
        Self::send(
            ws,
            &serde_json::json!(["SECTION-VISITORS",id,{"channel":channel,"members":keys}]),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_deduplicated_and_expires_even_when_polled() {
        let mut v = Visitors::default();
        assert!(v.list(0, "z", "s", "a", true).is_empty());
        assert!(v.list(5, "z", "s", "a", true).is_empty());
        assert!(v.list(6, "z", "t", "b", false).is_empty());
        assert!(v.list(7, "q", "s", "b", false).is_empty());
        assert_eq!(v.list(1804, "z", "s", "b", false), ["a"]);
        assert!(v.list(1805, "z", "s", "b", false).is_empty());
        assert!(v.0.is_empty());
    }
    #[test]
    fn bounded() {
        let mut v = Visitors::default();
        for n in 0..=LIMIT {
            v.list(1, "z", "s", &n.to_string(), true);
        }
        assert_eq!(v.0.len(), LIMIT);
        assert_eq!(v.list(2, "z", "s", "b", false).len(), DISPLAY);
    }
}
