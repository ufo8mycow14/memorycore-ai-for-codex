//! Reversible visibility controls for captured conversation chats.
use crate::McResult;
use rusqlite::{Connection, OptionalExtension, params};

pub(crate) fn ensure_schema(conn: &Connection) -> McResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS chat_policy(
            client TEXT NOT NULL,
            chat_id TEXT NOT NULL,
            excluded INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL,
            PRIMARY KEY(client, chat_id)
        );",
    )?;
    Ok(())
}

pub(crate) fn is_excluded(conn: &Connection, client: &str, chat_id: &str) -> McResult<bool> {
    let excluded: Option<i64> = conn
        .query_row(
            "SELECT excluded FROM chat_policy WHERE client=? AND chat_id=?",
            params![client, chat_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(excluded.unwrap_or(0) != 0)
}

pub(crate) fn set_excluded(
    conn: &Connection,
    client: &str,
    chat_id: &str,
    excluded: bool,
) -> McResult<()> {
    let client = client.trim();
    let chat_id = chat_id.trim();
    if client.is_empty() || chat_id.is_empty() {
        return Err("client and chat ID must both be nonempty".into());
    }
    if client.len() > 256 || chat_id.len() > 1024 {
        return Err("client or chat ID exceeds its supported length".into());
    }

    let tx = conn.unchecked_transaction()?;
    let now = crate::utc_now();
    tx.execute(
        "INSERT INTO chat_policy(client,chat_id,excluded,updated_at) VALUES(?,?,?,?)
         ON CONFLICT(client,chat_id) DO UPDATE SET excluded=?3, updated_at=?4",
        params![client, chat_id, i64::from(excluded), now],
    )?;
    if excluded {
        crate::rollover::exclude(&tx, client, chat_id)?;
        tx.execute(
            "UPDATE consolidation_proposal SET status=4, updated_at=?
             WHERE status=0 AND client=? AND chat_id=?",
            params![now, client, chat_id],
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::vault::{CandidateItem, Vault};
    use jiff::{SignedDuration, Timestamp};
    use std::fs;
    use std::path::PathBuf;

    fn test_vault(label: &str) -> (PathBuf, Vault) {
        let root = std::env::temp_dir().join(format!(
            "mc_chat_policy_{label}_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let vault = Vault::open(root.join("vault"), "project:test".into()).unwrap();
        (root, vault)
    }

    #[test]
    fn exclusion_skips_new_turns_and_advances_cursor_without_erasing_retained_turns() {
        let (root, mut vault) = test_vault("resume");
        let first = (
            "event-before-exclusion".into(),
            "user".into(),
            crate::utc_now(),
            "Synthetic turn retained before exclusion.".into(),
            false,
        );
        assert_eq!(
            vault
                .append_capture_batch("stream-a", "chat-a", "codex", "file-a", 100, &[first])
                .unwrap(),
            1
        );

        vault.set_chat_excluded("codex", "chat-a", true).unwrap();
        assert!(vault.chat_is_excluded("codex", "chat-a").unwrap());
        assert!(
            vault
                .search_captured("retained", 10, 200)
                .unwrap()
                .is_empty()
        );
        assert!(vault.recent_captured(10, 200).unwrap().is_empty());
        let excluded_stats = vault.stats().unwrap();
        assert_eq!(excluded_stats.captured_events, 0);
        assert_eq!(excluded_stats.excluded_retained_events, 1);
        let skipped = (
            "event-during-exclusion".into(),
            "user".into(),
            crate::utc_now(),
            "Synthetic turn excluded from capture.".into(),
            false,
        );
        assert_eq!(
            vault
                .append_capture_batch("stream-a", "chat-a", "codex", "file-a", 200, &[skipped])
                .unwrap(),
            0
        );
        assert_eq!(vault.stream_offset("stream-a").unwrap().unwrap().1, 200);
        assert!(
            vault
                .read_captured_event("event-before-exclusion")
                .unwrap()
                .is_none()
        );
        assert!(
            vault
                .read_captured_event("event-during-exclusion")
                .unwrap()
                .is_none()
        );

        vault.set_chat_excluded("codex", "chat-a", false).unwrap();
        assert!(!vault.chat_is_excluded("codex", "chat-a").unwrap());
        assert!(
            vault
                .read_captured_event("event-before-exclusion")
                .unwrap()
                .is_some()
        );
        assert_eq!(vault.search_captured("retained", 10, 200).unwrap().len(), 1);
        assert_eq!(vault.recent_captured(10, 200).unwrap().len(), 1);
        let included_stats = vault.stats().unwrap();
        assert_eq!(included_stats.captured_events, 1);
        assert_eq!(included_stats.excluded_retained_events, 0);
        assert!(
            vault
                .read_captured_event("event-during-exclusion")
                .unwrap()
                .is_none()
        );

        drop(vault);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn policy_is_scoped_to_the_client_and_chat_pair() {
        let (root, vault) = test_vault("scope");
        vault.set_chat_excluded("codex", "chat-a", true).unwrap();
        assert!(vault.chat_is_excluded("codex", "chat-a").unwrap());
        assert!(!vault.chat_is_excluded("claude", "chat-a").unwrap());
        assert!(!vault.chat_is_excluded("codex", "chat-b").unwrap());

        // Reopening the encrypted vault keeps the explicit setting.
        drop(vault);
        let reopened = Vault::open(root.join("vault"), "project:test".into()).unwrap();
        assert!(reopened.chat_is_excluded("codex", "chat-a").unwrap());

        drop(reopened);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exclusion_closes_pending_proposals_and_blocks_new_proposals() {
        let (root, mut vault) = test_vault("proposal");
        let last_activity = crate::utc_string(Timestamp::now() - SignedDuration::from_hours(25));
        let now_epoch = Timestamp::now().as_second() as f64;
        let item = CandidateItem {
            source_event_id: "synthetic-source-event".into(),
            kind: "decision".into(),
            subject: "Synthetic project decision".into(),
            summary: "A synthetic decision used to test exclusion.".into(),
            keywords: "synthetic".into(),
            observed_at: last_activity.clone(),
        };
        let receipt = vault
            .propose_consolidation(
                "chat-a",
                "codex",
                1,
                &last_activity,
                false,
                true,
                80.0,
                now_epoch,
                std::slice::from_ref(&item),
            )
            .unwrap();
        assert_eq!(receipt.created, 1);
        assert_eq!(vault.list_proposals("pending", 10).unwrap().len(), 1);

        vault.set_chat_excluded("codex", "chat-a", true).unwrap();
        assert!(vault.list_proposals("pending", 10).unwrap().is_empty());
        let excluded = vault.list_proposals("excluded", 10).unwrap();
        assert_eq!(excluded.len(), 1);
        assert_eq!(excluded[0].status, "excluded");

        let blocked = vault
            .propose_consolidation(
                "chat-a",
                "codex",
                2,
                &last_activity,
                false,
                true,
                80.0,
                now_epoch,
                std::slice::from_ref(&item),
            )
            .unwrap();
        assert!(!blocked.eligible);
        assert_eq!(blocked.reason, "chat_excluded_by_user");

        drop(vault);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn empty_chat_identity_is_rejected() {
        let (root, vault) = test_vault("empty");
        assert!(vault.set_chat_excluded(" ", "chat-a", true).is_err());
        assert!(vault.set_chat_excluded("codex", "", true).is_err());

        drop(vault);
        let _ = fs::remove_dir_all(&root);
    }
}
