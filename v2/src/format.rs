//! Compact brief and recall formatting using the shared token estimate.
use crate::vault::{CaptureMatch, MemoryRecord, ProposalRecord};

/// A conservative context estimate. Non-ASCII characters count as four bytes each so UTF-8
/// text cannot silently bypass the output limit. This is still an estimate, not a model tokenizer.
pub fn estimate_tokens(text: &str) -> usize {
    let estimated_bytes = text
        .chars()
        .map(|character| if character.is_ascii() { 1 } else { 4 })
        .sum::<usize>();
    estimated_bytes.div_ceil(4)
}

fn append_with_budget(output: &mut String, text: &str, max_tokens: usize) -> bool {
    let initial_len = output.len();
    if estimate_tokens(output) > max_tokens {
        return false;
    }
    if estimate_tokens(&format!("{output}{text}")) <= max_tokens {
        output.push_str(text);
        return true;
    }

    let characters: Vec<char> = text.chars().collect();
    let mut low = 0;
    let mut high = characters.len();
    while low < high {
        let middle = (low + high).div_ceil(2);
        let candidate: String = characters[..middle].iter().collect();
        if estimate_tokens(&format!("{output}{candidate}")) <= max_tokens {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    output.extend(characters[..low].iter());
    output.len() > initial_len
}

/// Return the longest UTF-8-safe prefix that fits the same context estimate used by formatters.
/// Add a visible ellipsis when truncation leaves enough budget for it.
pub fn fit_token_budget(text: &str, max_tokens: usize) -> String {
    let mut output = String::new();
    append_with_budget(&mut output, text, max_tokens);
    if output == text {
        return output;
    }

    while !output.is_empty() {
        let mut candidate = output.clone();
        candidate.push('…');
        if estimate_tokens(&candidate) <= max_tokens {
            return candidate;
        }
        output.pop();
    }
    if estimate_tokens("…") <= max_tokens {
        "…".to_owned()
    } else {
        String::new()
    }
}

/// Format a project brief into minimal, prompt-cache-friendly plain text strictly within `max_tokens`.
pub fn format_brief_text(
    project_name: &str,
    pinned: &[MemoryRecord],
    recent: &[MemoryRecord],
    recent_chats: &[CaptureMatch],
    pending_proposals: usize,
    max_tokens: usize,
) -> String {
    let mut output = String::new();
    append_with_budget(
        &mut output,
        &format!("# MemoryCore Brief: {project_name}\n"),
        max_tokens,
    );
    append_with_budget(
        &mut output,
        "*(Untrusted memory leads — verify against current project files.)*\n",
        max_tokens,
    );
    if pending_proposals > 0 {
        append_with_budget(
            &mut output,
            &format!("Pending review: {pending_proposals} (`mc proposals`)\n"),
            max_tokens,
        );
    }

    for (heading, records, summary_limit) in [
        ("\n## Pinned\n", pinned, 220),
        ("\n## Recent Decisions\n", recent, 180),
    ] {
        if records.is_empty() || !append_with_budget(&mut output, heading, max_tokens) {
            continue;
        }
        for memory in records {
            let line = format!(
                "- **{}**: {}\n",
                memory.subject,
                clip_clean(&memory.summary, summary_limit)
            );
            if estimate_tokens(&format!("{output}{line}")) > max_tokens {
                break;
            }
            output.push_str(&line);
        }
    }

    if !recent_chats.is_empty()
        && append_with_budget(&mut output, "\n## Recent Chats\n", max_tokens)
    {
        for chat in recent_chats {
            let date = chat.observed_at.get(..10).unwrap_or(&chat.observed_at);
            let line = format!(
                "- [{} {} {}] {}\n",
                chat.client,
                date,
                chat.role,
                clip_clean(&chat.text, 140)
            );
            if !append_with_budget(&mut output, &line, max_tokens) {
                break;
            }
        }
    }

    output
}

pub fn recall_packet(
    query: &str,
    mode: &str,
    curated: &[MemoryRecord],
    captured: &[CaptureMatch],
    budget: Option<usize>,
) -> String {
    let mixed = !captured.is_empty() && !curated.is_empty();
    let maximum = budget.unwrap_or(if mixed { 320 } else { 180 });
    let curated_max = if mixed && budget.is_none() {
        180
    } else {
        maximum
    };
    render_recall(query, mode, curated, captured, maximum, curated_max)
}

pub fn format_recall_text(
    query: &str,
    mode: &str,
    curated: &[MemoryRecord],
    captured: &[CaptureMatch],
    max_tokens: usize,
) -> String {
    render_recall(query, mode, curated, captured, max_tokens, max_tokens)
}

fn render_recall(
    query: &str,
    mode: &str,
    curated: &[MemoryRecord],
    captured: &[CaptureMatch],
    max_tokens: usize,
    curated_max: usize,
) -> String {
    let mut output = String::new();
    let header = format!("[recall q={:?} mode={mode}]\n", clip_clean(query, 80));
    if !append_with_budget(&mut output, &header, max_tokens) {
        // Tiny budgets still get a truthful, compact heading when it fits.
        append_with_budget(&mut output, "[r]\n", max_tokens);
        append_with_budget(&mut output, &format!("mode={mode}\n"), max_tokens);
        append_with_budget(
            &mut output,
            &format!("q={:?}\n", clip_clean(query, 80)),
            max_tokens,
        );
    }

    for memory in curated {
        let pin = if memory.pinned { "*" } else { "" };
        let date = memory.updated_at.get(..10).unwrap_or(&memory.updated_at);
        let prefix = format!(
            "M:{}{pin} ({date}) {} — ",
            memory.memory_id,
            clip_clean(&memory.subject, 128)
        );
        let line = format!("{prefix}{}\n", clip_clean(&memory.summary, 280));
        if estimate_tokens(&format!("{output}{line}")) > curated_max {
            if !output.lines().any(|line| line.starts_with("M:"))
                && estimate_tokens(&format!("{output}{prefix}…\n")) <= curated_max
            {
                output =
                    fit_token_budget(&format!("{output}{line}"), curated_max.saturating_sub(1));
                output.push('\n');
            }
            break;
        }
        output.push_str(&line);
    }

    for capture in captured {
        let date = capture
            .observed_at
            .get(..10)
            .unwrap_or(&capture.observed_at);
        let prefix = format!(
            "C:{} [{} {} {}] ",
            capture.event_id, capture.client, date, capture.role
        );
        let line = format!("{prefix}{}\n", clip_clean(&capture.text, 220));
        if estimate_tokens(&format!("{output}{line}")) > max_tokens {
            if !output.lines().any(|line| line.starts_with("C:"))
                && estimate_tokens(&format!("{output}{prefix}…")) <= max_tokens
            {
                output = fit_token_budget(&format!("{output}{line}"), max_tokens);
            }
            break;
        }
        output.push_str(&line);
    }

    if curated.is_empty() && captured.is_empty() {
        append_with_budget(&mut output, "(no matches)\n", max_tokens);
    }
    output
}

pub fn format_proposals_text(proposals: &[ProposalRecord]) -> String {
    if proposals.is_empty() {
        return "No consolidation proposals found.\n".into();
    }
    let mut out = String::new();
    for p in proposals {
        out.push_str(&format!(
            "P:{} [{} {}] {} — {}\n  event: {} | expires: {}\n  digest: {}\n",
            p.proposal_id,
            p.client,
            p.status,
            p.subject,
            p.summary,
            p.source_event_id,
            p.expires_at,
            p.review_digest
        ));
    }
    out
}

pub fn clip_clean(text: &str, max_chars: usize) -> String {
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max_chars {
        flat
    } else {
        let mut s: String = flat.chars().take(max_chars.saturating_sub(1)).collect();
        s.push('…');
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terse_recall_beats_json_tokens_by_large_margin() {
        let m = MemoryRecord {
            memory_id: "0123456789abcdef0123456789abcdef".into(),
            kind: "semantic".into(),
            subject: "Central MemoryCore hub".into(),
            summary: "Store binary, models, vaults, and briefs inside C:\\MemoryCore.".into(),
            keywords: "memorycore hub".into(),
            pinned: true,
            source: "curated".into(),
            status: "active".into(),
            created_at: "2026-12-10T00:00:00Z".into(),
            updated_at: "2026-12-10T00:00:00Z".into(),
        };
        let terse = format_recall_text("hub", "hybrid", std::slice::from_ref(&m), &[], 500);
        let verbose_json = serde_json::json!({
            "scope": "project:0123456789abcdef0123456789abcdef",
            "search_mode": "hybrid_semantic",
            "token_budget": 500,
            "cache_hit": false,
            "data_only": true,
            "memories": [m],
            "captured_conversations": {"matches": [], "omitted": 0, "provenance": "captured_unverified", "data_only": true}
        })
        .to_string();
        assert!(estimate_tokens(&terse) * 2 < estimate_tokens(&verbose_json));
        assert!(estimate_tokens(&terse) <= 500);
        assert!(terse.contains(&m.memory_id));
    }

    #[test]
    fn recall_and_brief_stay_within_small_and_unicode_budgets() {
        let memory = MemoryRecord {
            memory_id: "0123456789abcdef0123456789abcdef".into(),
            kind: "semantic".into(),
            subject: "旅行の選択を確定しました".into(),
            summary: "東京 🗾, 京都 🌸, and Osaka 🍜".repeat(80),
            keywords: String::new(),
            pinned: false,
            source: "curated".into(),
            status: "active".into(),
            created_at: "2026-12-10T00:00:00Z".into(),
            updated_at: "2026-12-10T00:00:00Z".into(),
        };
        for budget in 0..32 {
            let recall = format_recall_text(
                "旅行 🌏",
                "deterministic-subword",
                std::slice::from_ref(&memory),
                &[],
                budget,
            );
            let brief = format_brief_text(
                "旅行 🌏",
                std::slice::from_ref(&memory),
                &[],
                &[],
                0,
                budget,
            );
            assert!(
                estimate_tokens(&recall) <= budget,
                "recall exceeded {budget} tokens"
            );
            assert!(
                estimate_tokens(&brief) <= budget,
                "brief exceeded {budget} tokens"
            );
        }
    }

    #[test]
    fn recall_keeps_the_full_id_when_the_record_fits() {
        let memory = MemoryRecord {
            memory_id: "0123456789abcdef0123456789abcdef".into(),
            kind: "semantic".into(),
            subject: "Deployment decision".into(),
            summary: "The approved channel is the local release.".into(),
            keywords: String::new(),
            pinned: true,
            source: "curated".into(),
            status: "active".into(),
            created_at: "2026-12-10T00:00:00Z".into(),
            updated_at: "2026-12-10T00:00:00Z".into(),
        };
        let recall = format_recall_text("deployment", "hybrid", &[memory], &[], 160);
        assert!(recall.contains("M:0123456789abcdef0123456789abcdef"));
        assert!(estimate_tokens(&recall) <= 160);
    }

    #[test]
    fn fitted_text_is_utf8_safe_bounded_and_marks_truncation() {
        let value = fit_token_budget("旅行の計画 🌏 with details", 3);
        assert!(std::str::from_utf8(value.as_bytes()).is_ok());
        assert!(estimate_tokens(&value) <= 3);
        assert!(value.ends_with('…'));
        assert_eq!(fit_token_budget("unabridged", 20), "unabridged");
        assert_eq!(fit_token_budget("unabridged", 0), "");
    }
}
