//! Shared UI components for the nostr-bbs forum client.
//!
//! Header and AuthGate are provided by `app.rs` (the layout shell).
//! This module houses all reusable display components.

// -- Existing components ------------------------------------------------------
pub mod channel_card;
pub mod history_loader;
pub mod message_bubble;
pub mod particle_canvas;
pub mod sheet_scanner;
pub mod welcome_onboarding;
pub mod zone_rotation_notice;

// -- Visual effects (WebGPU / Canvas2D / CSS fallback) -----------------------
pub mod fx;

// -- Core UI (Stream 1) ------------------------------------------------------
// Agent disclosure badge (COM-13/F2, ADR-106 Decision 3): marks agent-authored
// items with the authorising principal read from the server-side registry.
pub mod agent_badge;
pub mod avatar;
pub mod badge;
pub mod bbs_sash;
pub mod confirm_dialog;
// Click-to-copy for every abridged public key in the UI.
pub mod copy_key;
pub mod emoji_picker;
pub mod empty_state;
// Inline plain-English explainer for hard terms (relay / WebID / encrypted …)
// used across the de-jargoned onboarding surfaces.
pub mod info_term;
pub mod modal;
pub mod popover_coord;
pub mod toast;
// Subscribed-topics panel and the topic-row subscribe controls.
pub mod subscriptions_panel;

// -- Rich Messages (Stream 2) ------------------------------------------------
pub mod link_preview;
pub mod media_embed;
pub mod member_picker;
pub mod mention_autocomplete;
pub mod mention_text;
pub mod message_input;
pub mod quoted_message;
pub mod reaction_bar;
pub mod tip_button;

// -- Auth Flow + Profile (Stream 3) ------------------------------------------
pub mod profile_activity;
pub mod profile_modal;
// Lightweight anchored profile preview (read-only) — the popover counterpart to
// the full `profile_modal` overlay; wired into `UserDisplay`.
pub mod profile_popover;
pub mod user_display;

// -- Navigation + Mobile (Stream 4) ------------------------------------------
pub mod back_button;
pub mod breadcrumb;
pub mod canonical_address;
pub mod continue_link;
pub mod mobile_bottom_nav;
pub mod notification_bell;
pub mod pager;
pub mod swipe_actions;

// -- Forum/BBS Hierarchy (Stream 5) ------------------------------------------
pub mod category_card;
pub mod channel_edit_modal;
pub mod section_card;
pub mod topic_list;

// -- Calendar/Events (Stream 6) ----------------------------------------------
pub mod create_event_modal;
pub mod event_card;
pub mod flat_peek;
pub mod mini_calendar;
pub mod notification_center;
pub mod poker_coach;
pub mod poker_schedule;
pub mod rsvp_buttons;
pub mod table3d;

// -- Search + DM Enhancement (Stream 8) --------------------------------------
pub mod bookmarks_modal;
pub mod global_search;
pub mod image_upload;
pub mod virtual_list;

// -- Social Features (Stream 9) ----------------------------------------------
pub mod draft_indicator;
pub mod export_modal;
pub mod pinned_messages;

// -- Zone Access (Stream 10) -------------------------------------------------
pub mod access_denied;

// -- PWA / Offline (Stream 12) -----------------------------------------------
pub mod offline_banner;

// -- Accessibility & Polish (Stream 11) --------------------------------------
pub mod nsec_backup;
pub mod push_settings;
// Recovery & device-onboarding sheet (ADR-095): printable one-page QR sheet
// that backs up the account and onboards 0xchat — client-side only.
pub mod recovery_sheet;
pub mod screen_reader;

// -- Integration (Stream 14) ------------------------------------------------
pub mod channel_stats;
pub mod zone_hero;

// -- Moderation (Phase 3 / P2) ----------------------------------------------
pub mod hidden_message;
pub mod report_button;
pub mod thread_view;

// -- UX Completion (Stream 6) -----------------------------------------------
pub mod admin_checklist;

// -- Onboarding & Badges (Phase 2 P1) --------------------------------------
pub mod badge_display;
pub mod onboarding_modal;

// -- Git Source Control + App Manifest (JSS Phase 1 / ADR-089) -------------
pub mod git_panel;
pub mod private_storage;
pub mod steward_invite;
