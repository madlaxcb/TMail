//! Jamie Zawinski (JWZ) email threading tree builder (`Message-ID` + `References` +
//! `In-Reply-To` + subject-prefix fallback) with cycle detection and collapse support.

use crate::domain::MessageRecord;
use std::collections::{HashMap, HashSet};

/// Flattened display row produced by [`build_jwz_thread_rows`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadedRow {
    pub message_index: usize,
    pub thread_root_id: String,
    pub depth: u8,
    pub total_in_thread: usize,
    pub unread_in_thread: usize,
    pub is_root: bool,
}

#[derive(Debug)]
struct Container {
    msg_idx: Option<usize>,
    parent: Option<usize>,
    children: Vec<usize>,
}

fn normalize_msg_id(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

fn parse_references(references: Option<&str>, in_reply_to: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(refs) = references {
        for part in refs.split_whitespace() {
            if let Some(id) = normalize_msg_id(part) {
                if !out.contains(&id) {
                    out.push(id);
                }
            }
        }
    }
    if let Some(irt) = in_reply_to.and_then(normalize_msg_id) {
        if !out.contains(&irt) {
            out.push(irt);
        }
    }
    out
}

/// Normalizes subjects by stripping repeated `Re:` / `Fwd:` / `回复:` / `转发:` prefixes.
pub fn normalize_subject(raw: &str) -> String {
    let mut cur = raw.trim();
    loop {
        let lower = cur.to_ascii_lowercase();
        let stripped = if lower.starts_with("re:")
            || lower.starts_with("fw:")
            || lower.starts_with("aw:")
        {
            Some(&cur[3..])
        } else if lower.starts_with("fwd:") {
            Some(&cur[4..])
        } else {
            ["回复:", "回复：", "转发:", "转发："]
                .iter()
                .find_map(|pfx| cur.strip_prefix(pfx))
        };
        match stripped {
            Some(next) => cur = next.trim_start(),
            None => break,
        }
    }
    cur.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn get_or_create_container(
    id: &str,
    containers: &mut Vec<Container>,
    id_map: &mut HashMap<String, usize>,
) -> usize {
    if let Some(&idx) = id_map.get(id) {
        idx
    } else {
        let idx = containers.len();
        containers.push(Container {
            msg_idx: None,
            parent: None,
            children: Vec::new(),
        });
        id_map.insert(id.to_owned(), idx);
        idx
    }
}

fn would_create_cycle(containers: &[Container], mut ancestor: usize, descendant: usize) -> bool {
    let mut steps = 0usize;
    loop {
        if ancestor == descendant {
            return true;
        }
        let Some(p) = containers[ancestor].parent else {
            return false;
        };
        ancestor = p;
        steps += 1;
        if steps > containers.len() {
            return true;
        }
    }
}

fn unlink_from_parent(containers: &mut [Container], node: usize) {
    if let Some(old_p) = containers[node].parent.take() {
        containers[old_p].children.retain(|&c| c != node);
    }
}

fn link_parent_child(containers: &mut [Container], parent: usize, child: usize) {
    if parent == child || would_create_cycle(containers, parent, child) {
        return;
    }
    unlink_from_parent(containers, child);
    containers[child].parent = Some(parent);
    if !containers[parent].children.contains(&child) {
        containers[parent].children.push(child);
    }
}

fn collect_subtree_msgs(
    containers: &[Container],
    node: usize,
    depth: u8,
    out: &mut Vec<(usize, u8)>,
    messages: &[MessageRecord],
) {
    if let Some(m_idx) = containers[node].msg_idx {
        out.push((m_idx, depth.min(4)));
    }
    let next_depth = if containers[node].msg_idx.is_some() {
        depth.saturating_add(1)
    } else {
        depth
    };
    let mut children = containers[node].children.clone();
    children.sort_by_key(|&c| {
        subtree_min_date(containers, c, messages).unwrap_or(i64::MAX)
    });
    for c in children {
        collect_subtree_msgs(containers, c, next_depth, out, messages);
    }
}

fn subtree_min_date(
    containers: &[Container],
    node: usize,
    messages: &[MessageRecord],
) -> Option<i64> {
    let mut best = containers[node].msg_idx.map(|i| messages[i].date_epoch_ms);
    for &c in &containers[node].children {
        if let Some(d) = subtree_min_date(containers, c, messages) {
            best = Some(best.map_or(d, |b| b.min(d)));
        }
    }
    best
}

/// Groups `messages` using the JWZ threading algorithm and emits flattened display rows.
pub fn build_jwz_thread_rows(
    messages: &[MessageRecord],
    collapsed_roots: &HashSet<String>,
) -> Vec<ThreadedRow> {
    if messages.is_empty() {
        return Vec::new();
    }

    let mut containers: Vec<Container> = Vec::with_capacity(messages.len() * 2);
    let mut id_map: HashMap<String, usize> = HashMap::with_capacity(messages.len() * 2);

    // 1. Build Message-ID / References / In-Reply-To graph.
    for (idx, msg) in messages.iter().enumerate() {
        let msg_key = msg
            .message_id
            .as_deref()
            .and_then(normalize_msg_id)
            .unwrap_or_else(|| format!("__tmail_msg_{}", msg.id));

        let c_idx = get_or_create_container(&msg_key, &mut containers, &mut id_map);
        if containers[c_idx].msg_idx.is_none() {
            containers[c_idx].msg_idx = Some(idx);
        } else {
            let dup_key = format!("{msg_key}#dup#{idx}");
            let dup_idx = get_or_create_container(&dup_key, &mut containers, &mut id_map);
            containers[dup_idx].msg_idx = Some(idx);
            link_parent_child(&mut containers, c_idx, dup_idx);
            continue;
        }

        let refs = parse_references(
            msg.references_header.as_deref(),
            msg.in_reply_to.as_deref(),
        );
        let mut prev_parent: Option<usize> = None;
        for ref_id in refs {
            let r_idx = get_or_create_container(&ref_id, &mut containers, &mut id_map);
            if let Some(pp) = prev_parent {
                if containers[r_idx].parent.is_none() {
                    link_parent_child(&mut containers, pp, r_idx);
                }
            }
            prev_parent = Some(r_idx);
        }
        if let Some(pp) = prev_parent {
            link_parent_child(&mut containers, pp, c_idx);
        }
    }

    // 2. Collect top-level roots and prune empty dummy wrappers with 0/1 child.
    let mut roots: Vec<usize> = (0..containers.len())
        .filter(|&i| containers[i].parent.is_none())
        .collect();

    let mut pruned_roots = Vec::new();
    for mut r in roots.drain(..) {
        while containers[r].msg_idx.is_none() && containers[r].children.len() == 1 {
            let child = containers[r].children[0];
            containers[child].parent = None;
            r = child;
        }
        if containers[r].msg_idx.is_some() || !containers[r].children.is_empty() {
            pruned_roots.push(r);
        }
    }

    // 3. Merge sibling roots sharing the same normalized subject.
    let mut subject_groups: HashMap<String, Vec<usize>> = HashMap::new();
    let mut ungrouped_roots = Vec::new();
    for r in pruned_roots {
        let mut sample_items = Vec::new();
        collect_subtree_msgs(&containers, r, 0, &mut sample_items, messages);
        if sample_items.is_empty() {
            continue;
        }
        let norm_subj = sample_items
            .first()
            .map(|&(m_idx, _)| normalize_subject(&messages[m_idx].subject))
            .unwrap_or_default();
        if norm_subj.is_empty() {
            ungrouped_roots.push(vec![r]);
        } else {
            subject_groups.entry(norm_subj).or_default().push(r);
        }
    }

    let mut thread_clusters: Vec<Vec<usize>> = subject_groups.into_values().collect();
    thread_clusters.extend(ungrouped_roots);

    // 4. Materialize each thread cluster & sort threads newest-first.
    struct MaterializedThread {
        max_date_ms: i64,
        root_id: String,
        items: Vec<(usize, u8)>,
    }

    let mut materialized = Vec::with_capacity(thread_clusters.len());
    for mut cluster_roots in thread_clusters {
        cluster_roots.sort_by_key(|&r| subtree_min_date(&containers, r, messages).unwrap_or(i64::MAX));
        let mut items = Vec::new();
        for (pos, r) in cluster_roots.into_iter().enumerate() {
            let base_depth = if pos == 0 { 0 } else { 1 };
            collect_subtree_msgs(&containers, r, base_depth, &mut items, messages);
        }
        if items.is_empty() {
            continue;
        }
        // Normalize first item depth to 0 so root row always sits flush left.
        if let Some(first) = items.first_mut() {
            first.1 = 0;
        }
        let max_date_ms = items
            .iter()
            .map(|&(idx, _)| messages[idx].date_epoch_ms)
            .max()
            .unwrap_or(0);
        let root_id = messages[items[0].0].id.clone();
        materialized.push(MaterializedThread {
            max_date_ms,
            root_id,
            items,
        });
    }

    materialized.sort_by_key(|b| std::cmp::Reverse(b.max_date_ms));

    let mut out = Vec::with_capacity(messages.len());
    for thr in materialized {
        let total_in_thread = thr.items.len();
        let unread_in_thread = thr
            .items
            .iter()
            .filter(|&&(idx, _)| messages[idx].unread)
            .count();
        let collapsed = collapsed_roots.contains(&thr.root_id);
        for (pos, (msg_idx, depth)) in thr.items.into_iter().enumerate() {
            if collapsed && pos > 0 {
                continue;
            }
            out.push(ThreadedRow {
                message_index: msg_idx,
                thread_root_id: thr.root_id.clone(),
                depth,
                total_in_thread,
                unread_in_thread,
                is_root: pos == 0,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_msg(
        id: &str,
        mid: Option<&str>,
        irt: Option<&str>,
        refs: Option<&str>,
        subj: &str,
        ts: i64,
        unread: bool,
    ) -> MessageRecord {
        MessageRecord {
            id: id.to_owned(),
            account_id: "acct".to_owned(),
            folder_id: "inbox".to_owned(),
            uid: None,
            gm_msgid: None,
            gm_thrid: None,
            message_id: mid.map(str::to_owned),
            in_reply_to: irt.map(str::to_owned),
            references_header: refs.map(str::to_owned),
            thread_id: format!("thr-{id}"),
            subject: subj.to_owned(),
            sender_name: "Sender".to_owned(),
            sender_address: "s@example.invalid".to_owned(),
            recipients_json: "[]".to_owned(),
            date_epoch_ms: ts,
            time_label: "10:00".to_owned(),
            date_group: "Today".to_owned(),
            preview: "prev".to_owned(),
            tags_json: "[]".to_owned(),
            spf_pass: true,
            dkim_pass: true,
            dmarc_pass: true,
            unread,
            starred: false,
            has_attachments: false,
            phishing_warning: false,
            scan_state: None,
            mime_plan_version: 1,
            mime_plan_json: None,
            raw_blob_uuid: None,
            reparse_version: 1,
        }
    }

    #[test]
    fn jwz_builds_reference_tree_handles_cycles_merges_subjects_and_collapses() {
        let msgs = vec![
            mk_msg("m1", Some("<a@x>"), None, None, "Budget Q4", 100, false),
            mk_msg("m2", Some("<b@x>"), Some("<a@x>"), Some("<a@x>"), "Re: Budget Q4", 200, true),
            // Missing parent <missing@x> + cycle attempt in m3/m4
            mk_msg("m3", Some("<c@x>"), Some("<missing@x>"), Some("<a@x> <missing@x>"), "Re: 回复: Budget Q4", 300, true),
            // Separate subject-only match without References
            mk_msg("m4", Some("<d@x>"), None, None, "Fwd: Budget Q4", 400, false),
            // Cycle self-reference must not loop
            mk_msg("m5", Some("<cyc@x>"), Some("<cyc@x>"), Some("<cyc@x>"), "Independent", 50, true),
        ];

        let rows = build_jwz_thread_rows(&msgs, &HashSet::new());
        assert_eq!(rows.len(), 5);
        // Budget Q4 thread has newest ts=400 so appears first, root is m1
        assert_eq!(msgs[rows[0].message_index].id, "m1");
        assert!(rows[0].is_root);
        assert_eq!(rows[0].total_in_thread, 4);
        assert_eq!(rows[0].unread_in_thread, 2);
        assert_eq!(rows[0].depth, 0);
        // m5 appears as separate thread after Budget Q4
        assert_eq!(msgs[rows[4].message_index].id, "m5");

        // Collapse Budget Q4 thread -> hides children, leaving 2 rows total
        let mut collapsed = HashSet::new();
        collapsed.insert("m1".to_owned());
        let collapsed_rows = build_jwz_thread_rows(&msgs, &collapsed);
        assert_eq!(collapsed_rows.len(), 2);
        assert_eq!(collapsed_rows[0].total_in_thread, 4);
        assert_eq!(collapsed_rows[0].unread_in_thread, 2);
    }
}
