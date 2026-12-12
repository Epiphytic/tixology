//! Convert UTF-8 byte offsets to line and column numbers.
//!
//! Lines and columns start at 1. Count each Unicode scalar as one column.
//! This includes a tab, a byte order mark, and a combining mark.
//! LF and CRLF each start a new line. A lone CR adds one column.
//! All other scalars add one column.
//!
//! A range includes its start and excludes its end. The two offsets can be
//! equal. An offset after a line break gives column 1 on the next line.
//! At the end of the text, use the position after the last scalar or line break.

use std::fmt;

/// A one-based line number and Unicode scalar column number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

/// The positions at the start and exclusive end of a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceRange {
    pub start: Position,
    pub end: Position,
}

/// The offset at the start or end of a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    Start,
    End,
}

/// An invalid byte offset in a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceRangeError {
    /// The start offset is greater than the end offset.
    StartAfterEnd {
        start: usize,
        end: usize,
    },
    OutOfBounds {
        endpoint: Endpoint,
        offset: usize,
    },
    NotCharBoundary {
        endpoint: Endpoint,
        offset: usize,
    },
    InsideCrlf {
        endpoint: Endpoint,
        offset: usize,
    },
}

impl fmt::Display for SourceRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::StartAfterEnd { start, end } => {
                write!(f, "start offset {start} is after end offset {end}")
            }
            Self::OutOfBounds { endpoint, offset } => {
                write!(
                    f,
                    "{endpoint:?} offset {offset} is past the end of the text"
                )
            }
            Self::NotCharBoundary { endpoint, offset } => {
                write!(f, "{endpoint:?} offset {offset} splits a UTF-8 scalar")
            }
            Self::InsideCrlf { endpoint, offset } => {
                write!(f, "{endpoint:?} offset {offset} is between CR and LF")
            }
        }
    }
}

impl std::error::Error for SourceRangeError {}

/// A line index for UTF-8 source text.
pub struct SourceText<'a> {
    text: &'a str,
    line_starts: Vec<usize>,
}

impl<'a> SourceText<'a> {
    /// Make an index of the lines in the text.
    pub fn new(text: &'a str) -> Self {
        let mut line_starts = vec![0];
        for (offset, byte) in text.bytes().enumerate() {
            if byte == b'\n' {
                line_starts.push(offset + 1);
            }
        }
        Self { text, line_starts }
    }

    /// Get the positions for two zero-based byte offsets.
    ///
    /// # Errors
    ///
    /// Check the order of the offsets first. Then check the text length,
    /// UTF-8 scalar boundaries, and the space between CR and LF, in that order.
    /// At each step, check the start offset before the end offset.
    pub fn range(&self, start: usize, end: usize) -> Result<SourceRange, SourceRangeError> {
        use SourceRangeError::*;

        if start > end {
            return Err(StartAfterEnd { start, end });
        }
        let endpoints = [(Endpoint::Start, start), (Endpoint::End, end)];
        for (endpoint, offset) in endpoints {
            if offset > self.text.len() {
                return Err(OutOfBounds { endpoint, offset });
            }
        }
        for (endpoint, offset) in endpoints {
            if !self.text.is_char_boundary(offset) {
                return Err(NotCharBoundary { endpoint, offset });
            }
        }
        let bytes = self.text.as_bytes();
        for (endpoint, offset) in endpoints {
            if offset > 0 && bytes.get(offset - 1..=offset) == Some(b"\r\n") {
                return Err(InsideCrlf { endpoint, offset });
            }
        }

        Ok(SourceRange {
            start: self.position(start),
            end: self.position(end),
        })
    }

    fn position(&self, offset: usize) -> Position {
        let line = self.line_starts.partition_point(|&start| start <= offset);
        let line_start = self.line_starts[line - 1];
        Position {
            line,
            column: self.text[line_start..offset].chars().count() + 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coordinates(start: (usize, usize), end: (usize, usize)) -> SourceRange {
        SourceRange {
            start: Position {
                line: start.0,
                column: start.1,
            },
            end: Position {
                line: end.0,
                column: end.1,
            },
        }
    }

    #[test]
    fn rust_definition() {
        let source = "// é\r\nfn café() {\r\n    \"🦀\";\r\n}\r\n";
        assert_eq!(&source[7..35], "fn café() {\r\n    \"🦀\";\r\n}");
        let text = SourceText::new(source);
        assert_eq!(text.range(7, 35), Ok(coordinates((2, 1), (4, 2))));
        assert_eq!(text.range(10, 15), Ok(coordinates((2, 4), (2, 8))));
    }

    #[test]
    fn python_definition() {
        let source = "# é\r\ndef café():\r\n    return \"é\"\r\n";
        assert_eq!(&source[6..35], "def café():\r\n    return \"é\"");
        let text = SourceText::new(source);
        assert_eq!(text.range(6, 35), Ok(coordinates((2, 1), (3, 15))));
        assert_eq!(text.range(10, 15), Ok(coordinates((2, 5), (2, 9))));
    }

    #[test]
    fn markdown_definition() {
        let source = "# Café\r\n## E\u{301}lan\r\n";
        assert_eq!(&source[9..18], "## E\u{301}lan");
        let text = SourceText::new(source);
        assert_eq!(text.range(9, 18), Ok(coordinates((2, 1), (2, 9))));
        assert_eq!(text.range(13, 15), Ok(coordinates((2, 5), (2, 6))));
    }

    #[test]
    fn empty_text_and_eof() {
        assert_eq!(
            SourceText::new("").range(0, 0),
            Ok(coordinates((1, 1), (1, 1)))
        );
        assert_eq!(
            SourceText::new("é").range(2, 2),
            Ok(coordinates((1, 2), (1, 2)))
        );
    }

    #[test]
    fn line_breaks() {
        let text = SourceText::new("\r\r\n\n\r");
        assert_eq!(text.range(0, 1), Ok(coordinates((1, 1), (1, 2))));
        assert_eq!(text.range(1, 3), Ok(coordinates((1, 2), (2, 1))));
        assert_eq!(text.range(3, 4), Ok(coordinates((2, 1), (3, 1))));
        assert_eq!(text.range(4, 5), Ok(coordinates((3, 1), (3, 2))));
    }

    #[test]
    fn scalars_that_do_not_start_lines() {
        let text = SourceText::new("\u{feff}\t\u{2028}\u{b}\u{c}");
        assert_eq!(text.range(3, 9), Ok(coordinates((1, 2), (1, 6))));
        assert_eq!(
            text.range(0, 1),
            Err(SourceRangeError::NotCharBoundary {
                endpoint: Endpoint::End,
                offset: 1,
            })
        );
    }

    #[test]
    fn invalid_ranges_and_precedence() {
        use Endpoint::{End, Start};
        use SourceRangeError::*;

        let text = SourceText::new("é\r\né");
        for (start, end, error) in [
            (8, 7, StartAfterEnd { start: 8, end: 7 }),
            (
                7,
                8,
                OutOfBounds {
                    endpoint: Start,
                    offset: 7,
                },
            ),
            (
                1,
                7,
                OutOfBounds {
                    endpoint: End,
                    offset: 7,
                },
            ),
            (
                1,
                5,
                NotCharBoundary {
                    endpoint: Start,
                    offset: 1,
                },
            ),
            (
                3,
                5,
                NotCharBoundary {
                    endpoint: End,
                    offset: 5,
                },
            ),
            (
                3,
                3,
                InsideCrlf {
                    endpoint: Start,
                    offset: 3,
                },
            ),
            (
                2,
                3,
                InsideCrlf {
                    endpoint: End,
                    offset: 3,
                },
            ),
        ] {
            assert_eq!(text.range(start, end), Err(error), "range {start}..{end}");
        }
    }
}
