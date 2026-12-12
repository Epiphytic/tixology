//! Extract source ranges from CommonMark with all parser extensions off.
//!
//! Top-level headings start sections. Each section ends at the next top-level
//! heading of the same or a lower number, or at the end of the document.
//! A heading range includes its markers and line break, if present.
//! A label keeps its inline Markdown syntax. Prose ranges follow paragraph
//! events. Fence ranges follow fenced code block events, including nested
//! blocks. An info range excludes the fence and outer spaces.
//! Link ranges keep the source syntax. Destination ranges exclude angle
//! brackets. A reference link gives the destination and definition ranges
//! at the definition site. Use the decoded destination as a separate value.
//! The extractor does not read or resolve a destination.

use std::{fmt, ops::Range};

use pulldown_cmark::{Event, LinkType, Options, Parser, Tag, TagEnd};

use crate::source_range::{SourceRange, SourceRangeError, SourceText};

const OPTIONS: Options = Options::empty();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub bytes: Range<usize>,
    pub coordinates: SourceRange,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Heading {
    pub level: u8,
    pub parent: Option<usize>,
    pub heading: Span,
    pub label: Span,
    pub section: Span,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Prose {
    pub section: Option<usize>,
    pub span: Span,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Link<'a> {
    pub section: Option<usize>,
    pub span: Span,
    pub destination: Span,
    pub definition: Option<Span>,
    pub decoded_destination: pulldown_cmark::CowStr<'a>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Example {
    pub section: Option<usize>,
    pub span: Span,
    pub info: Span,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Markdown<'a> {
    pub headings: Vec<Heading>,
    pub prose: Vec<Prose>,
    pub links: Vec<Link<'a>>,
    pub examples: Vec<Example>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum MarkdownError {
    Range(SourceRangeError),
    Syntax { offset: usize },
}

impl fmt::Display for MarkdownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Range(error) => error.fmt(f),
            Self::Syntax { offset } => write!(f, "cannot locate Markdown syntax at byte {offset}"),
        }
    }
}

impl std::error::Error for MarkdownError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Range(error) => Some(error),
            Self::Syntax { .. } => None,
        }
    }
}

fn span(text: &SourceText<'_>, bytes: Range<usize>) -> Result<Span, MarkdownError> {
    let coordinates = text
        .range(bytes.start, bytes.end)
        .map_err(MarkdownError::Range)?;
    Ok(Span { bytes, coordinates })
}

struct PendingLink<'a> {
    link_type: LinkType,
    section: Option<usize>,
    bytes: Range<usize>,
    label_end: usize,
    id: pulldown_cmark::CowStr<'a>,
    destination: pulldown_cmark::CowStr<'a>,
}

/// Extract the headings, paragraphs, links, and fenced code blocks in the text.
///
/// # Errors
///
/// Return an error if a parser offset is invalid or a parser event has syntax
/// that the extractor cannot locate in the source.
pub fn extract(source: &str) -> Result<Markdown<'_>, MarkdownError> {
    let text = SourceText::new(source);
    let mut events = Parser::new_ext(source, OPTIONS).into_offset_iter();
    let mut doc = Markdown::default();
    let mut sections = Vec::new();
    let mut pending: Vec<PendingLink<'_>> = Vec::new();
    let mut quotes = 0;
    let mut lists = 0;
    while let Some((event, bytes)) = events.next() {
        if !matches!(event, Event::End(TagEnd::Link))
            && let Some(link) = pending.last_mut()
        {
            link.label_end = link.label_end.max(bytes.end);
        }
        let section = sections.last().copied();
        match event {
            Event::Start(Tag::BlockQuote(_)) => quotes += 1,
            Event::End(TagEnd::BlockQuote(_)) => quotes -= 1,
            Event::Start(Tag::List(_)) => lists += 1,
            Event::End(TagEnd::List(_)) => lists -= 1,
            Event::Start(Tag::Heading { level, .. }) if quotes == 0 && lists == 0 => {
                let level = level as u8;
                close_sections(&text, &mut doc.headings, &mut sections, level, bytes.start)?;
                let heading = span(&text, bytes)?;
                let label = span(&text, heading_label(source, heading.bytes.clone(), level)?)?;
                let parent = sections.last().copied();
                sections.push(doc.headings.len());
                doc.headings.push(Heading {
                    level,
                    parent,
                    label,
                    section: heading.clone(),
                    heading,
                });
            }
            Event::Start(Tag::Paragraph) => doc.prose.push(Prose {
                section,
                span: span(&text, bytes)?,
            }),
            Event::Start(Tag::CodeBlock(pulldown_cmark::CodeBlockKind::Fenced(_))) => {
                let block = span(&text, bytes)?;
                let info = span(&text, fence_info(source, block.bytes.clone())?)?;
                doc.examples.push(Example {
                    section,
                    info,
                    span: block,
                });
            }
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                id,
                ..
            }) => {
                let mut bytes = bytes;
                // The offset iterator omits the final brackets of a collapsed link.
                if link_type == LinkType::Collapsed
                    && source
                        .get(bytes.end..)
                        .is_some_and(|tail| tail.starts_with("[]"))
                {
                    bytes.end += 2;
                }
                pending.push(PendingLink {
                    link_type,
                    section,
                    label_end: bytes.start + 1,
                    bytes,
                    id,
                    destination: dest_url,
                });
            }
            Event::End(TagEnd::Link) => {
                let link = pending.pop().ok_or(MarkdownError::Syntax {
                    offset: bytes.start,
                })?;
                let definition = events
                    .reference_definitions()
                    .get(link.id.as_ref())
                    .map(|reference| reference.span.clone());
                let link_span = span(&text, link.bytes.clone())?;
                let (destination, definition) = link_ranges(source, &link, definition, quotes)?;
                doc.links.push(Link {
                    section: link.section,
                    span: link_span,
                    destination: span(&text, destination)?,
                    definition: definition.map(|bytes| span(&text, bytes)).transpose()?,
                    decoded_destination: link.destination,
                });
            }
            _ => {}
        }
    }
    close_sections(&text, &mut doc.headings, &mut sections, 0, source.len())?;
    doc.links.sort_by_key(|link| link.span.bytes.start);
    Ok(doc)
}

fn close_sections(
    text: &SourceText<'_>,
    headings: &mut [Heading],
    sections: &mut Vec<usize>,
    next_level: u8,
    end: usize,
) -> Result<(), MarkdownError> {
    while let Some(&index) = sections.last() {
        let heading = &mut headings[index];
        if heading.level < next_level {
            break;
        }
        heading.section = span(text, heading.heading.bytes.start..end)?;
        sections.pop();
    }
    Ok(())
}

fn source_slice(source: &str, bytes: Range<usize>) -> Result<&str, MarkdownError> {
    let offset = bytes.start;
    source.get(bytes).ok_or(MarkdownError::Syntax { offset })
}

const PADDING: [char; 6] = [' ', '\t', '\u{b}', '\u{c}', '\r', '\n'];
const HORIZONTAL: [char; 4] = [' ', '\t', '\u{b}', '\u{c}'];

fn heading_label(
    source: &str,
    bytes: Range<usize>,
    level: u8,
) -> Result<Range<usize>, MarkdownError> {
    let offset = bytes.start;
    let raw = source_slice(source, bytes)?.trim_end_matches(PADDING);
    if let Some(line_break) = raw.rfind(['\r', '\n']) {
        // The last physical line in a setext heading contains the underline.
        return Ok(offset..offset + raw[..line_break].trim_end_matches(PADDING).len());
    }

    let marker = usize::from(level);
    let Some(body) = raw.get(marker..) else {
        return Err(MarkdownError::Syntax { offset });
    };
    let label = body.trim_start_matches(PADDING);
    let start = offset + raw.len() - label.len();
    let closer = label.trim_end_matches('#');
    let content = if closer.is_empty() || closer.ends_with([' ', '\t']) {
        closer.trim_end_matches(PADDING)
    } else {
        label
    };
    Ok(start..start + content.len())
}

fn fence_info(source: &str, bytes: Range<usize>) -> Result<Range<usize>, MarkdownError> {
    let offset = bytes.start;
    let raw = source_slice(source, bytes)?;
    let fence = raw.chars().next().ok_or(MarkdownError::Syntax { offset })?;
    let opening = raw.split(['\r', '\n']).next().unwrap_or_default();
    let rest = opening
        .trim_start_matches(fence)
        .trim_start_matches(PADDING);
    let start = offset + opening.len() - rest.len();
    Ok(start..start + rest.trim_end_matches(PADDING).len())
}

fn link_ranges(
    source: &str,
    link: &PendingLink<'_>,
    definition: Option<Range<usize>>,
    quotes: usize,
) -> Result<(Range<usize>, Option<Range<usize>>), MarkdownError> {
    let offset = link.bytes.start;
    let missing = MarkdownError::Syntax { offset };
    let destination = match link.link_type {
        LinkType::Inline => {
            let suffix = source_slice(source, link.label_end..link.bytes.end)?;
            let marker = suffix.find("](").ok_or(missing)? + link.label_end + 2;
            bare_destination(source, marker..link.bytes.end, quotes)?
        }
        LinkType::Autolink | LinkType::Email => offset + 1..link.bytes.end - 1,
        LinkType::Reference | LinkType::Collapsed | LinkType::Shortcut => {
            let definition = definition.ok_or(missing)?;
            let raw = source_slice(source, definition.clone())?;
            let marker = unescaped(raw.as_bytes())
                .find_map(|(i, byte)| {
                    (byte == b']' && raw.as_bytes().get(i + 1) == Some(&b':')).then_some(i + 2)
                })
                .ok_or(MarkdownError::Syntax {
                    offset: definition.start,
                })?;
            let line_prefix = source[..definition.start]
                .rsplit(['\r', '\n'])
                .next()
                .unwrap_or_default();
            let quotes = line_prefix.bytes().filter(|&byte| byte == b'>').count();
            let destination =
                bare_destination(source, definition.start + marker..definition.end, quotes)?;
            return Ok((destination, Some(definition)));
        }
        _ => return Err(missing),
    };
    Ok((destination, None))
}

// CommonMark can put a destination on the next line, after container markers.
fn bare_destination(
    source: &str,
    bytes: Range<usize>,
    quotes: usize,
) -> Result<Range<usize>, MarkdownError> {
    let offset = bytes.start;
    let raw = source_slice(source, bytes)?;
    let mut dest = raw.trim_start_matches(HORIZONTAL);
    if let Some(line) = dest
        .strip_prefix("\r\n")
        .or_else(|| dest.strip_prefix(['\r', '\n']))
    {
        dest = line.trim_start_matches(HORIZONTAL);
        for _ in 0..quotes {
            let Some(inside) = dest.strip_prefix('>') else {
                break;
            };
            dest = inside.trim_start_matches(HORIZONTAL);
        }
    }
    let start = offset + raw.len() - dest.len();
    if let Some(angle) = dest.strip_prefix('<') {
        let end = unescaped(angle.as_bytes())
            .find_map(|(i, byte)| (byte == b'>').then_some(i))
            .ok_or(MarkdownError::Syntax { offset: start })?;
        return Ok(start + 1..start + 1 + end);
    }

    let mut depth = 0;
    for (i, byte) in unescaped(dest.as_bytes()) {
        match byte {
            b'(' => depth += 1,
            b')' if depth > 0 => depth -= 1,
            0..=32 | b')' => return Ok(start..start + i),
            _ => {}
        }
    }
    Ok(start..start + dest.len())
}

fn unescaped(bytes: &[u8]) -> impl Iterator<Item = (usize, u8)> + '_ {
    let mut iter = bytes.iter().copied().enumerate().peekable();
    std::iter::from_fn(move || {
        while let Some((i, byte)) = iter.next() {
            if byte == b'\\'
                && iter
                    .peek()
                    .is_some_and(|(_, next)| next.is_ascii_punctuation())
            {
                iter.next();
            } else {
                return Some((i, byte));
            }
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source_range::Position;

    fn raw<'a>(source: &'a str, span: &Span) -> &'a str {
        &source[span.bytes.clone()]
    }

    #[test]
    fn headings_sections_and_skipped_levels() {
        let source = "## First ##\r\n> # Quoted\r\n\r\n- # Listed\r\n\r\n# Root\r\n### Child\r\n\r\nSet *ext*\r\n-----\r\n";
        let doc = extract(source).unwrap();
        assert_eq!(
            doc.headings
                .iter()
                .map(|h| (h.level, h.parent))
                .collect::<Vec<_>>(),
            [(2, None), (1, None), (3, Some(1)), (2, Some(1))]
        );
        let [first, root, child, setext] = doc.headings.as_slice() else {
            panic!("expected four headings")
        };
        assert_eq!(first.heading.bytes, 0..13);
        assert_eq!(
            first.heading.coordinates.end,
            Position { line: 2, column: 1 }
        );
        assert_eq!(raw(source, &first.label), "First");
        assert_eq!(
            raw(source, &first.section),
            "## First ##\r\n> # Quoted\r\n\r\n- # Listed\r\n\r\n"
        );
        assert_eq!(
            raw(source, &root.section),
            "# Root\r\n### Child\r\n\r\nSet *ext*\r\n-----\r\n"
        );
        assert_eq!(raw(source, &child.section), "### Child\r\n\r\n");
        assert_eq!(raw(source, &setext.heading), "Set *ext*\r\n-----\r\n");
        assert_eq!(raw(source, &setext.label), "Set *ext*");
    }

    #[test]
    fn options_and_unicode_keep_source_spelling() {
        assert!(OPTIONS.is_empty());
        let source = "\u{feff}---\r\nx: test\r\n---\r\n\r\n# \\*A\u{301} \u{1f680} -- {#id}\r\nline\rnext \"hi\" -- &amp;\r\n";
        let doc = extract(source).unwrap();
        assert_eq!(doc.headings.len(), 2);
        let heading = &doc.headings[1];
        assert_eq!(
            raw(source, &heading.label),
            "\\*A\u{301} \u{1f680} -- {#id}"
        );
        assert_eq!(
            heading.heading.coordinates.start,
            Position { line: 5, column: 1 }
        );
        assert_eq!(
            raw(source, &doc.prose[0].span),
            "line\rnext \"hi\" -- &amp;\r\n"
        );
        assert_eq!(doc.prose[0].section, Some(1));
    }

    #[test]
    fn links_keep_raw_destinations_and_definitions() {
        let source = "[a](../a\\_b) [b](<a&amp;b>) [c][ref] [ref][] [ref] <https://x/a%20> <a@b.test>\r\n\r\n[ref]: <dir/a&amp;b> \"title\"\r\n";
        let doc = extract(source).unwrap();
        assert_eq!(
            doc.links
                .iter()
                .map(|link| (
                    raw(source, &link.span),
                    raw(source, &link.destination),
                    link.decoded_destination.as_ref()
                ))
                .collect::<Vec<_>>(),
            [
                ("[a](../a\\_b)", "../a\\_b", "../a_b"),
                ("[b](<a&amp;b>)", "a&amp;b", "a&b"),
                ("[c][ref]", "dir/a&amp;b", "dir/a&b"),
                ("[ref][]", "dir/a&amp;b", "dir/a&b"),
                ("[ref]", "dir/a&amp;b", "dir/a&b"),
                ("<https://x/a%20>", "https://x/a%20", "https://x/a%20"),
                ("<a@b.test>", "a@b.test", "a@b.test"),
            ]
        );
        for link in &doc.links[2..5] {
            assert_eq!(
                raw(source, link.definition.as_ref().unwrap()),
                "[ref]: <dir/a&amp;b> \"title\""
            );
        }
        assert!(doc.links[0].definition.is_none());
    }

    #[test]
    fn nested_delimiters_and_empty_destination() {
        let source = "[a `x](y)`](outer(inner) \"title\") [\\]](a\\(b) []() [a](<a\\>b>)";
        let doc = extract(source).unwrap();
        assert_eq!(
            doc.links
                .iter()
                .map(|link| raw(source, &link.destination))
                .collect::<Vec<_>>(),
            ["outer(inner)", "a\\(b", "", "a\\>b"]
        );
    }

    #[test]
    fn fenced_examples_including_nested_and_unclosed() {
        let source = "# Head\r\n\r\n> ~~~~  lang\\_ &amp; \r\n> # fake\r\n> ~~~~\r\n\r\n- item\r\n\r\n  ```` raw\r\n  code\r\n  ````\r\n\r\n~~~\r\n# hidden";
        let doc = extract(source).unwrap();
        assert_eq!(doc.examples.len(), 3);
        assert_eq!(doc.headings.len(), 1);
        assert_eq!(raw(source, &doc.examples[0].info), "lang\\_ &amp;");
        assert_eq!(raw(source, &doc.examples[1].info), "raw");
        assert_eq!(raw(source, &doc.examples[2].span), "~~~\r\n# hidden");
        assert!(
            doc.examples
                .iter()
                .all(|example| example.section == Some(0))
        );
    }

    #[test]
    fn moved_section_keeps_source_and_changes_parent() {
        let a = "# Parent\n## Child\n\n*Same* prose.\n\n# Parent\n";
        let b = "# Parent\n# Parent\n## Child\n\n*Same* prose.\n";
        let old = extract(a).unwrap();
        let new = extract(b).unwrap();
        assert_eq!(old.headings.len(), 3);
        assert_eq!(new.headings.len(), 3);
        let (old_child, new_child) = (&old.headings[1], &new.headings[2]);
        assert_eq!(raw(a, &old_child.label), raw(b, &new_child.label));
        assert_eq!(raw(a, &old.prose[0].span), raw(b, &new.prose[0].span));
        assert_ne!(old_child.section, new_child.section);
        assert_eq!(
            raw(b, &new.headings[0].label),
            raw(b, &new.headings[1].label)
        );
        assert_ne!(new.headings[0].heading, new.headings[1].heading);
        assert_eq!((old_child.parent, new_child.parent), (Some(0), Some(1)));
    }
}
