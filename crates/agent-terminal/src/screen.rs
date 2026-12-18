use std::collections::VecDeque;

use crate::{MAX_OUTPUT, Observation};

/// Keep complete, newest rendered rows. Empty rows at the end of a viewport
/// do not displace the latest visible content.
pub(crate) struct RecentRows {
    rows: VecDeque<Vec<u8>>,
    bytes: usize,
    count: usize,
    empty: usize,
    truncated: bool,
}

impl RecentRows {
    pub(crate) fn new(count: u32, truncated: bool) -> Self {
        Self {
            rows: VecDeque::new(),
            bytes: 0,
            count: count as usize,
            empty: 0,
            truncated,
        }
    }

    pub(crate) fn push(&mut self, row: &[u8]) {
        if row.is_empty() {
            self.empty = (self.empty + 1).min(self.count);
            return;
        }
        for _ in 0..std::mem::take(&mut self.empty) {
            self.push_row(Vec::new());
        }
        self.push_row(row.to_vec());
    }

    pub(crate) fn omit_line(&mut self) {
        self.truncated = true;
    }

    fn push_row(&mut self, row: Vec<u8>) {
        if self.rows.len() == self.count {
            self.pop();
        }
        if row.len() >= MAX_OUTPUT {
            self.rows.clear();
            self.bytes = 0;
            self.truncated = true;
            return;
        }
        while self.bytes + row.len() + 1 > MAX_OUTPUT {
            self.pop();
            self.truncated = true;
        }
        self.bytes += row.len() + 1;
        self.rows.push_back(row);
    }

    fn pop(&mut self) {
        self.bytes -= self.rows.pop_front().expect("remaining screen row").len() + 1;
    }

    pub(crate) fn finish(self) -> Observation {
        let mut bytes = Vec::with_capacity(self.bytes);
        for row in self.rows {
            bytes.extend(row);
            bytes.push(b'\n');
        }
        Observation {
            bytes,
            truncated: self.truncated,
        }
    }
}
