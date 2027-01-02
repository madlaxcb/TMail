//! O(1)-memory paged sliding-window cache backing `gpui::uniform_list` for 100k-500k+ messages.
//!
//! Keeps at most `VIRTUAL_MAX_CACHED_PAGES` pages (`16 * 256 = 4,096` lightweight rows, < 1 MiB)
//! in memory regardless of total mailbox size. Stale async page loads from superseded scroll
//! or filter generations are discarded automatically.

use mail_core::domain::{MessageListItem, MessageListQuerySpec};
use std::collections::{HashSet, VecDeque};
use std::ops::Range;
use std::sync::Arc;

pub const VIRTUAL_PAGE_SIZE: usize = 256;
pub const VIRTUAL_MAX_CACHED_PAGES: usize = 16;

pub(crate) struct VirtualMailboxState {
    pub query_spec: MessageListQuerySpec,
    pub query_generation: u64,
    pub total_rows: usize,
    pub pages_lru: VecDeque<(usize, Arc<Vec<MessageListItem>>)>,
    pub in_flight_pages: HashSet<usize>,
    pub total_refresh_in_flight: bool,
    pub last_visible_range: Range<usize>,
}

impl Default for VirtualMailboxState {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualMailboxState {
    pub fn new() -> Self {
        Self {
            query_spec: MessageListQuerySpec::default(),
            query_generation: 1,
            total_rows: 0,
            pages_lru: VecDeque::with_capacity(VIRTUAL_MAX_CACHED_PAGES),
            in_flight_pages: HashSet::new(),
            total_refresh_in_flight: false,
            last_visible_range: 0..0,
        }
    }

    /// Switches query specification and invalidates cached pages if changed.
    /// Returns `true` when cache was invalidated and caller should reload count + page 0.
    pub fn set_query(&mut self, spec: MessageListQuerySpec) -> bool {
        if self.query_spec == spec {
            return false;
        }
        self.query_spec = spec;
        self.query_generation = self.query_generation.saturating_add(1);
        self.pages_lru.clear();
        self.in_flight_pages.clear();
        self.total_refresh_in_flight = false;
        true
    }

    /// Returns the currently visible page indices (at most 2–3 pages) for flicker-free refresh.
    pub fn visible_page_indices(&self) -> Vec<usize> {
        if self.total_rows == 0 || self.last_visible_range.is_empty() {
            return vec![0];
        }
        let max_page = self.total_rows.saturating_sub(1) / VIRTUAL_PAGE_SIZE;
        let start_p = (self.last_visible_range.start / VIRTUAL_PAGE_SIZE).min(max_page);
        let end_p = (self.last_visible_range.end.saturating_sub(1) / VIRTUAL_PAGE_SIZE).min(max_page);
        (start_p..=end_p).take(3).collect()
    }

    /// Atomically swaps refreshed visible pages and updates `total_rows` WITHOUT ever clearing
    /// currently visible rows into skeleton placeholders (eliminating list flicker during bulk sync).
    /// Returns `true` only when `total_rows` or any refreshed visible page actually changed.
    pub fn apply_background_refresh(
        &mut self,
        gen: u64,
        new_total: usize,
        refreshed_pages: Vec<(usize, Vec<MessageListItem>)>,
    ) -> bool {
        if gen != self.query_generation {
            return false;
        }
        self.total_refresh_in_flight = false;
        let mut changed = new_total != self.total_rows;
        for (page_idx, new_rows) in &refreshed_pages {
            let same = self
                .pages_lru
                .iter()
                .find(|(p, _)| p == page_idx)
                .is_some_and(|(_, existing)| existing.as_slice() == new_rows.as_slice());
            if !same {
                changed = true;
                break;
            }
        }
        if !changed {
            return false;
        }
        self.total_rows = new_total;
        if new_total == 0 {
            self.pages_lru.clear();
            self.in_flight_pages.clear();
            return true;
        }
        // Keep only the freshly fetched visible pages and drop stale off-screen pages so
        // scrolling later fetches fresh SQL rows without ever flashing the active viewport.
        self.in_flight_pages.clear();
        self.pages_lru.clear();
        for (page_idx, rows) in refreshed_pages {
            self.pages_lru.push_back((page_idx, Arc::new(rows)));
        }
        while self.pages_lru.len() > VIRTUAL_MAX_CACHED_PAGES {
            self.pages_lru.pop_front();
        }
        true
    }

    pub fn has_page(&self, page_idx: usize) -> bool {
        self.pages_lru.iter().any(|(p, _)| *p == page_idx)
    }

    /// Looks up a single row without touching LRU ordering (safe inside `&self` render).
    pub fn peek_row(&self, row_idx: usize) -> Option<&MessageListItem> {
        let page_idx = row_idx / VIRTUAL_PAGE_SIZE;
        let offset = row_idx % VIRTUAL_PAGE_SIZE;
        let (_, rows) = self.pages_lru.iter().find(|(p, _)| *p == page_idx)?;
        rows.get(offset)
    }

    /// Looks up a single row and promotes its page to MRU.
    #[allow(dead_code)]
    pub fn get_row_touch(&mut self, row_idx: usize) -> Option<MessageListItem> {
        let page_idx = row_idx / VIRTUAL_PAGE_SIZE;
        let offset = row_idx % VIRTUAL_PAGE_SIZE;
        let pos = self.pages_lru.iter().position(|(p, _)| *p == page_idx)?;
        let entry = self.pages_lru.remove(pos)?;
        let out = entry.1.get(offset).cloned();
        self.pages_lru.push_back(entry);
        out
    }

    /// Returns uncached, non-in-flight page indices covering `visible_range` plus 1 neighbor
    /// page on either side (marking them in flight).
    pub fn claim_pages_for_range(&mut self, visible_range: Range<usize>) -> Vec<usize> {
        if self.total_rows == 0 || visible_range.is_empty() {
            return Vec::new();
        }
        self.last_visible_range = visible_range.clone();
        let max_page = (self.total_rows.saturating_sub(1)) / VIRTUAL_PAGE_SIZE;
        let start_page = (visible_range.start / VIRTUAL_PAGE_SIZE).saturating_sub(1);
        let end_page = (visible_range.end.saturating_sub(1) / VIRTUAL_PAGE_SIZE)
            .saturating_add(1)
            .min(max_page);
        let mut need = Vec::new();
        for p in start_page..=end_page {
            if !self.has_page(p) && self.in_flight_pages.insert(p) {
                need.push(p);
            }
        }
        need
    }

    /// Inserts a completed background page load; ignores stale responses from prior generations.
    pub fn insert_page(&mut self, gen: u64, page_idx: usize, rows: Vec<MessageListItem>) -> bool {
        if gen != self.query_generation {
            return false;
        }
        self.in_flight_pages.remove(&page_idx);
        if let Some(pos) = self.pages_lru.iter().position(|(p, _)| *p == page_idx) {
            self.pages_lru.remove(pos);
        }
        self.pages_lru.push_back((page_idx, Arc::new(rows)));
        while self.pages_lru.len() > VIRTUAL_MAX_CACHED_PAGES {
            self.pages_lru.pop_front();
        }
        true
    }

    pub fn release_in_flight(&mut self, gen: u64, page_idx: usize) {
        if gen == self.query_generation {
            self.in_flight_pages.remove(&page_idx);
        }
    }

    /// Patches `unread` / `starred` inline inside cached pages so click/toggle feels instant.
    pub fn patch_row_flags(&mut self, message_id: &str, unread: Option<bool>, starred: Option<bool>) {
        for (_, page_arc) in &mut self.pages_lru {
            if let Some(pos) = page_arc.iter().position(|m| m.id == message_id) {
                let page_vec = Arc::make_mut(page_arc);
                if let Some(u) = unread {
                    page_vec[pos].unread = u;
                }
                if let Some(s) = starred {
                    page_vec[pos].starred = s;
                }
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_item(idx: usize) -> MessageListItem {
        MessageListItem {
            id: format!("m-{idx}"),
            account_id: "a1".to_owned(),
            folder_id: "a1:inbox".to_owned(),
            uid: Some(idx as u32 + 1),
            thread_id: format!("t-{idx}"),
            thread_count: 1,
            subject: format!("S {idx}"),
            sender_name: "Alice".to_owned(),
            sender_address: "alice@example.invalid".to_owned(),
            date_epoch_ms: idx as i64,
            time_label: "12:00".to_owned(),
            date_group: "Today".to_owned(),
            preview: String::new(),
            tags_json: "[]".to_owned(),
            unread: idx % 2 == 0,
            starred: false,
            has_attachments: false,
            phishing_warning: false,
            has_raw_blob: false,
        }
    }

    #[test]
    fn virtual_mailbox_300k_rows_bounds_lru_and_drops_stale_generations() {
        let mut vm = VirtualMailboxState::new();
        vm.total_rows = 300_000;
        let gen1 = vm.query_generation;

        // Jump randomly across 300,000 rows loading 30 distinct pages -> LRU stays <= 16 pages.
        for jump in 0..30usize {
            let row = (jump * 9_777) % 300_000;
            let page = row / VIRTUAL_PAGE_SIZE;
            let need = vm.claim_pages_for_range(row..row + 20);
            assert!(need.contains(&page) || vm.has_page(page));
            for p in need {
                let start = p * VIRTUAL_PAGE_SIZE;
                let batch: Vec<_> = (start..start + 2).map(dummy_item).collect();
                assert!(vm.insert_page(gen1, p, batch));
            }
            assert!(vm.pages_lru.len() <= VIRTUAL_MAX_CACHED_PAGES);
        }

        // Changing query bumps generation and rejects stale page loads from gen1.
        let mut next_spec = MessageListQuerySpec::default();
        next_spec.filter_unread = true;
        assert!(vm.set_query(next_spec));
        assert!(!vm.insert_page(gen1, 0, vec![dummy_item(0)]));
        assert!(vm.pages_lru.is_empty());

        // Fast flag patch works cleanly in cached page.
        let gen2 = vm.query_generation;
        assert!(vm.insert_page(gen2, 0, vec![dummy_item(0)]));
        assert!(vm.peek_row(0).unwrap().unread);
        vm.patch_row_flags("m-0", Some(false), Some(true));
        assert!(!vm.peek_row(0).unwrap().unread);
        assert!(vm.peek_row(0).unwrap().starred);

        // Zero-flicker background refresh returns false when unchanged and swaps atomically when changed.
        vm.total_rows = 1;
        let mut patched_item0 = dummy_item(0);
        patched_item0.unread = false;
        patched_item0.starred = true;
        assert!(!vm.apply_background_refresh(gen2, 1, vec![(0, vec![patched_item0.clone()])]));
        assert!(vm.peek_row(0).is_some(), "visible row must never flash empty");
        assert!(vm.apply_background_refresh(
            gen2,
            2,
            vec![(0, vec![patched_item0, dummy_item(1)])]
        ));
        assert_eq!(vm.total_rows, 2);
        assert!(vm.peek_row(1).is_some());
    }
}
