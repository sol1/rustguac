//! Heading ids for the Docs page, shared by build.rs (the English docs, at
//! build time) and src/i18n.rs (translated docs, at startup).
//!
//! Links in the docs are written GitHub style (`integrations.md#vault--openbao-connections`,
//! `#multi-protocol-entries`), so headings get the anchors GitHub would give
//! them. A translated doc takes the English anchors by position, since its
//! headings match the English one for one (tests/docs-translations.mjs checks
//! that), so the same links work in every language. Ids carry a `doc-` prefix
//! so a heading can never clash with an element id of the page itself.

use pulldown_cmark::{CowStr, Event, Tag, TagEnd};
use std::collections::HashSet;

/// Prefix of every heading id on the Docs page.
pub const ID_PREFIX: &str = "doc-";

/// GitHub's anchor for a heading: lowercase, letters, digits, `-` and `_`
/// kept, each space turned into `-`, everything else dropped.
pub fn slugify(text: &str) -> String {
    let mut out = String::new();
    for c in text.trim().chars().flat_map(char::to_lowercase) {
        if c.is_alphanumeric() || c == '-' || c == '_' {
            out.push(c);
        } else if c == ' ' {
            out.push('-');
        }
    }
    out
}

/// The text of each heading, in order.
fn heading_texts(events: &[Event<'_>]) -> Vec<String> {
    let mut texts = Vec::new();
    let mut current: Option<String> = None;
    for event in events {
        match event {
            Event::Start(Tag::Heading { .. }) => current = Some(String::new()),
            Event::End(TagEnd::Heading(_)) => {
                if let Some(t) = current.take() {
                    texts.push(t);
                }
            }
            Event::Text(t) | Event::Code(t) => {
                if let Some(c) = current.as_mut() {
                    c.push_str(t);
                }
            }
            _ => {}
        }
    }
    texts
}

/// Give every heading an id. The i-th heading takes `english[i]` when given
/// (a translation), else its own slug; a repeat gets `-1`, `-2` and so on, as
/// on GitHub. Returns the events and the anchors, without the prefix.
pub fn with_heading_ids<'a>(
    events: Vec<Event<'a>>,
    english: Option<&[String]>,
) -> (Vec<Event<'a>>, Vec<String>) {
    let mut seen = HashSet::new();
    let anchors: Vec<String> = heading_texts(&events)
        .iter()
        .enumerate()
        .map(|(i, text)| {
            let base = english
                .and_then(|ids| ids.get(i))
                .cloned()
                .unwrap_or_else(|| slugify(text));
            let mut anchor = base.clone();
            let mut n = 0;
            while !seen.insert(anchor.clone()) {
                n += 1;
                anchor = format!("{base}-{n}");
            }
            anchor
        })
        .collect();

    let mut next = anchors.iter();
    let events = events
        .into_iter()
        .map(|event| match event {
            Event::Start(Tag::Heading {
                level,
                classes,
                attrs,
                ..
            }) => Event::Start(Tag::Heading {
                level,
                id: next.next().map(|a| CowStr::from(format!("{ID_PREFIX}{a}"))),
                classes,
                attrs,
            }),
            other => other,
        })
        .collect();
    (events, anchors)
}

/// The anchors of the headings in rendered docs HTML, in order: the ids
/// `with_heading_ids` wrote, without the prefix.
#[allow(dead_code)] // build.rs includes this file and does not use it
pub fn anchors_in_html(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<h") {
        rest = &rest[start + 2..];
        let is_heading = rest
            .as_bytes()
            .first()
            .is_some_and(|b| (b'1'..=b'6').contains(b));
        if !is_heading {
            continue;
        }
        let tag_end = rest.find('>').unwrap_or(rest.len());
        let tag = &rest[..tag_end];
        let marker = format!(" id=\"{ID_PREFIX}");
        if let Some(i) = tag.find(&marker) {
            let value = &tag[i + marker.len()..];
            if let Some(end) = value.find('"') {
                out.push(value[..end].to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pulldown_cmark::{html, Parser};

    fn render(md: &str, english: Option<&[String]>) -> (String, Vec<String>) {
        let (events, anchors) = with_heading_ids(Parser::new(md).collect(), english);
        let mut out = String::new();
        html::push_html(&mut out, events.into_iter());
        (out, anchors)
    }

    #[test]
    fn slugs_match_github() {
        assert_eq!(
            slugify("Vault / OpenBao connections"),
            "vault--openbao-connections"
        );
        assert_eq!(slugify("Configuration ([i18n])"), "configuration-i18n");
        assert_eq!(slugify("SSH Tunnel / Jump Hosts"), "ssh-tunnel--jump-hosts");
        assert_eq!(slugify("Über uns: Ä"), "über-uns-ä");
    }

    #[test]
    fn headings_get_prefixed_ids_and_repeats_are_numbered() {
        let (html, anchors) = render("# Title\n\n## Setup\n\n## Setup\n\n### `x_y` keys\n", None);
        assert_eq!(anchors, ["title", "setup", "setup-1", "x_y-keys"]);
        assert!(html.contains("<h2 id=\"doc-setup-1\">"), "{html}");
        assert_eq!(anchors_in_html(&html), anchors);
    }

    #[test]
    fn a_translation_takes_the_english_anchors_by_position() {
        let (en_html, en) = render("# Overview\n\n## Multi-protocol entries\n", None);
        assert_eq!(anchors_in_html(&en_html), en);
        // One heading more than the English: the extra one gets its own slug.
        let (html, anchors) = render(
            "# Überblick\n\n## Einträge mit mehreren Protokollen\n\n## Neu\n",
            Some(&en),
        );
        assert_eq!(anchors, ["overview", "multi-protocol-entries", "neu"]);
        assert!(html.contains("id=\"doc-multi-protocol-entries\""), "{html}");
    }
}
