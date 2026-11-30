//! Page navigation for a topic shown as numbered pages: first, previous,
//! the page numbers around the current one with gaps, next and last.
//!
//! Each link is a real navigation (`?page=N`), so Back and Forward step
//! through the pages read. The numbers come from client-core's
//! [`pager_items`]; this adds the step links and renders them.

use leptos::prelude::*;

use crate::app::base_href;
use crate::pages::page_href;
use crate::topics::{pager_items, PagerItem};

/// One element of the pager, in order. A step link holding `None` is shown
/// disabled: there is no page in that direction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PagerLink {
    /// To page 1.
    First(Option<u32>),
    /// To the page before.
    Previous(Option<u32>),
    /// To this page.
    Page(u32),
    /// The page shown.
    Current(u32),
    /// Pages left out.
    Gap,
    /// To the page after.
    Next(Option<u32>),
    /// To the last page.
    Last(Option<u32>),
}

/// Whether a topic shows a pager at all: only with more than one page, and
/// never in newest-posts mode (`fallback`), whose single page is not a
/// numbered page of the topic.
pub(crate) fn pager_visible(pages: u32, fallback: bool) -> bool {
    pages > 1 && !fallback
}

/// The pager for `page` of `pages`. Empty when there is one page. `page` is
/// brought inside `1..=pages`.
pub(crate) fn pager_links(page: u32, pages: u32) -> Vec<PagerLink> {
    if pages <= 1 {
        return Vec::new();
    }
    let page = page.clamp(1, pages);
    let back = (page > 1).then_some(page - 1);
    let forward = (page < pages).then_some(page + 1);
    let mut links = vec![PagerLink::First(back.map(|_| 1)), PagerLink::Previous(back)];
    links.extend(pager_items(page, pages).into_iter().map(|item| match item {
        PagerItem::Page(n) => PagerLink::Page(n),
        PagerItem::Current(n) => PagerLink::Current(n),
        PagerItem::Gap => PagerLink::Gap,
    }));
    links.push(PagerLink::Next(forward));
    links.push(PagerLink::Last(forward.map(|_| pages)));
    links
}

/// Shared look of a pager cell: at least 44 px tall on touch screens.
const CELL: &str =
    "inline-flex items-center justify-center min-w-[2.25rem] h-9 px-2 rounded-md text-sm";
const LINK: &str = "text-gray-300 bg-gray-800/60 border border-gray-700 hover:border-[color:var(--zone-accent)] hover:text-[color:var(--zone-accent)] focus:outline-none focus-visible:ring-2 focus-visible:ring-[color:var(--zone-accent)]";
const DISABLED: &str = "text-gray-600 border border-gray-800 cursor-default";
const CURRENT: &str = "font-semibold text-gray-900 bg-[color:var(--zone-accent)]";

/// The pager for `page` of `pages` of the topic at `topic_path` (a
/// base-relative path, without query). Renders nothing for a single page;
/// the caller hides it in newest-posts mode. `label` names the navigation
/// landmark, as a page carries two of them.
#[component]
pub fn Pager(
    /// The page shown.
    page: u32,
    /// How many pages the topic has.
    pages: u32,
    /// The topic's base-relative path.
    #[prop(into)]
    topic_path: Signal<String>,
    /// The landmark's accessible name.
    #[prop(into)]
    label: String,
    /// DOM id of the `<nav>`, if any.
    #[prop(optional, into)]
    id: Option<String>,
    /// Called when the reader follows one of the pager's links.
    #[prop(optional)]
    on_navigate: Option<Callback<()>>,
) -> impl IntoView {
    let links = pager_links(page, pages);
    if links.is_empty() {
        return ().into_any();
    }
    // `try_get`, not `get`: each link's `href` is its own render effect,
    // and one already queued when the topic page is torn down (a route
    // change moves the address these links are derived from) runs after
    // `topic_path` is disposed. `get` panics there and takes the app down.
    let href = move |n: u32| base_href(&page_href(&topic_path.try_get().unwrap_or_default(), n));
    // Plain anchors, not the router's `<A>`: that marks every link to the
    // same path `aria-current="page"`, ignoring the query, so every page
    // number would be announced as current. The router's own click handling
    // still navigates a plain same-origin anchor in place, base included.
    let followed = move |_: leptos::ev::MouseEvent| {
        if let Some(cb) = on_navigate {
            cb.run(());
        }
    };
    let step = move |n: Option<u32>, text: &'static str, name: String| {
        match n {
        Some(n) => view! {
            <a href=move || href(n) class=format!("{CELL} {LINK}") aria-label=name on:click=followed>
                {text}
            </a>
        }
        .into_any(),
        None => view! {
            <span class=format!("{CELL} {DISABLED}") aria-disabled="true" aria-label=name>
                {text}
            </span>
        }
        .into_any(),
    }
    };
    let items = links
        .into_iter()
        .map(|link| match link {
            PagerLink::First(n) => step(n, "\u{AB}", "First page".to_string()),
            PagerLink::Previous(n) => step(n, "\u{2039}", "Previous page".to_string()),
            PagerLink::Next(n) => step(n, "\u{203A}", "Next page".to_string()),
            PagerLink::Last(n) => step(n, "\u{BB}", format!("Last page, page {pages}")),
            PagerLink::Page(n) => view! {
                <a href=move || href(n) class=format!("{CELL} {LINK}") aria-label=format!("Page {n}") on:click=followed>
                    {n.to_string()}
                </a>
            }
            .into_any(),
            PagerLink::Current(n) => view! {
                <span class=format!("{CELL} {CURRENT}") aria-current="page" aria-label=format!("Page {n}, current page")>
                    {n.to_string()}
                </span>
            }
            .into_any(),
            PagerLink::Gap => view! {
                <span class="inline-flex items-end justify-center w-6 h-9 text-gray-500" aria-hidden="true">
                    "\u{2026}"
                </span>
            }
            .into_any(),
        })
        .collect_view();
    view! {
        <nav id=id aria-label=label class="flex flex-wrap items-center gap-1 h-auto">
            {items}
        </nav>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;
    use PagerLink::*;

    /// The crash a member reported: a page link's `href` effect ran after
    /// the topic page was torn down and read the disposed address with
    /// `get`. Source-level, as the tear-down order cannot be staged natively.
    #[test]
    fn a_page_link_never_reads_the_topic_address_with_a_panicking_read() {
        let src: String = include_str!("pager.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        assert!(src.contains("topic_path.try_get()"));
        assert!(!src.contains("topic_path.get()"));
        assert!(!src.contains("topic_path.with("));
    }

    #[test]
    fn a_single_page_has_no_pager() {
        assert!(pager_links(1, 1).is_empty());
        assert!(pager_links(1, 0).is_empty());
        assert!(!pager_visible(1, false));
        assert!(!pager_visible(0, false));
    }

    #[test]
    fn newest_posts_mode_hides_the_pager() {
        assert!(pager_visible(2, false));
        assert!(!pager_visible(2, true));
        assert!(!pager_visible(40, true));
    }

    #[test]
    fn the_first_page_cannot_step_back() {
        assert_eq!(
            pager_links(1, 3),
            vec![
                First(None),
                Previous(None),
                Current(1),
                Page(2),
                Page(3),
                Next(Some(2)),
                Last(Some(3)),
            ]
        );
    }

    #[test]
    fn the_last_page_cannot_step_forward() {
        assert_eq!(
            pager_links(3, 3),
            vec![
                First(Some(1)),
                Previous(Some(2)),
                Page(1),
                Page(2),
                Current(3),
                Next(None),
                Last(None),
            ]
        );
    }

    #[test]
    fn a_middle_page_shows_gaps_both_sides() {
        assert_eq!(
            pager_links(10, 20),
            vec![
                First(Some(1)),
                Previous(Some(9)),
                Page(1),
                Gap,
                Page(8),
                Page(9),
                Current(10),
                Page(11),
                Page(12),
                Gap,
                Page(20),
                Next(Some(11)),
                Last(Some(20)),
            ]
        );
    }

    #[test]
    fn a_single_missing_page_is_shown_not_gapped() {
        // 1 [2] 3 4 5 6: page 5 is the only one between 4 and 6.
        let links = pager_links(2, 6);
        assert!(!links.contains(&Gap), "{links:?}");
        assert!(links.contains(&Page(5)));
        // Page 4 of 8: 1 2 3 [4] 5 6 _ 8 — page 7 alone is shown too.
        let links = pager_links(4, 8);
        assert!(!links.contains(&Gap), "{links:?}");
    }

    #[test]
    fn exactly_one_current_page_even_out_of_range() {
        for (page, pages) in [(0, 5), (9, 5), (1, 2), (2, 2), (500, 1000)] {
            let links = pager_links(page, pages);
            let current: Vec<_> = links.iter().filter(|l| matches!(l, Current(_))).collect();
            assert_eq!(current.len(), 1, "page {page} of {pages}: {links:?}");
            let shown = page.clamp(1, pages);
            assert_eq!(current[0], &Current(shown));
        }
    }
}
