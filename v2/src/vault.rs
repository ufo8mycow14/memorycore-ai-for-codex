//! In-process encrypted SQLCipher vault engine: curated memories, TurboVec hybrid recall,
//! compact compressed conversation archive, 24h consolidation proposals, and rolling backups.
use crate::crypto::{
    harden_private_dir, protect_local_key, random_key, sha256_str, unprotect_local_key,
};
use crate::policy::{check_curated_text, redact_text};
use crate::semantic::{SemanticEngine, decode_vector, encode_vector, turbovec_rank};
use crate::{EMBEDDING_DIMS, MIN_IDLE_SECONDS, MIN_QUOTA_PERCENT, McResult};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use jiff::{SignedDuration, Timestamp};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration as StdDuration, Instant};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRecord {
    pub memory_id: String,
    pub kind: String,
    pub subject: String,
    pub summary: String,
    pub keywords: String,
    pub pinned: bool,
    pub source: String,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureMatch {
    pub event_id: String,
    pub chat_id: String,
    pub client: String,
    pub role: String,
    pub observed_at: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatSummary {
    pub client: String,
    pub chat_id: String,
    pub event_count: usize,
    pub visible_turns: usize,
    pub last_activity_at: String,
    pub excluded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecallTrace {
    pub lexical_rank: Option<usize>,
    pub semantic_rank: Option<usize>,
    pub semantic_similarity: Option<f32>,
    pub lexical_contribution: f64,
    pub semantic_contribution: f64,
    pub combined_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalRecord {
    pub proposal_id: String,
    pub chat_id: String,
    pub client: String,
    pub source_event_id: String,
    pub kind: String,
    pub subject: String,
    pub summary: String,
    pub keywords: String,
    pub observed_at: String,
    pub created_at: String,
    pub expires_at: String,
    pub review_digest: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdleChatInfo {
    pub chat_id: String,
    pub client: String,
    pub last_activity_at: String,
    pub max_pk: i64,
    pub turn_count: i64,
    pub external_context: bool,
    pub idle_seconds: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureTurn {
    pub pk: i64,
    pub event_id: String,
    pub role: String,
    pub observed_at: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateItem {
    pub source_event_id: String,
    pub kind: String,
    pub subject: String,
    pub summary: String,
    pub keywords: String,
    pub observed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposeReceipt {
    pub eligible: bool,
    pub reason: String,
    pub created: usize,
    pub skipped: usize,
    pub proposal_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStats {
    pub scope: String,
    pub curated_active: i64,
    pub curated_pinned: i64,
    pub captured_events: i64,
    pub captured_chats: i64,
    pub excluded_retained_events: i64,
    pub excluded_retained_chats: i64,
    pub pending_proposals: i64,
    pub accepted_proposals: i64,
    pub rejected_proposals: i64,
    pub vector_rows: i64,
    pub db_bytes: u64,
    pub backup_bytes: u64,
    pub encrypted: bool,
}

pub struct Vault {
    pub dir: PathBuf,
    pub scope: String,
    pub db_path: PathBuf,
    pub key_path: PathBuf,
    pub(crate) conn: Connection,
    raw_key: Zeroizing<Vec<u8>>,
}

impl Vault {
    /// Open or initialise an encrypted SQLCipher vault with a DPAPI-protected 256-bit key.
    pub fn open(dir: PathBuf, scope: String) -> McResult<Self> {
        harden_private_dir(&dir)?;
        let db_path = dir.join("vault.sqlite3");
        let key_path = dir.join("key.dpapi");
        let raw_key = load_or_create_protected_key(&key_path, &db_path)?;
        Self::open_with_raw_key(dir, scope, db_path, key_path, raw_key)
    }

    pub(crate) fn open_read_only(dir: PathBuf, scope: String) -> McResult<Self> {
        let db_path = dir.join("vault.sqlite3");
        let key_path = dir.join("key.dpapi");
        let raw_key = read_protected_key_if_present(&key_path)?
            .ok_or("project vault key is missing; review cannot initialise a vault")?;
        let conn =
            Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(StdDuration::from_secs(10))?;
        apply_sqlcipher_key(&conn, &raw_key)?;
        conn.execute_batch("PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;")?;
        let vault = Self {
            dir,
            scope,
            db_path,
            key_path,
            conn,
            raw_key,
        };
        vault.verify_scope()?;
        Ok(vault)
    }

    pub fn open_with_raw_key(
        dir: PathBuf,
        scope: String,
        db_path: PathBuf,
        key_path: PathBuf,
        raw_key: Zeroizing<Vec<u8>>,
    ) -> McResult<Self> {
        let conn = Connection::open(&db_path)?;
        // Install the handler before keying or changing journal mode: opening several
        // connections to a new database can otherwise race during WAL activation.
        conn.busy_timeout(StdDuration::from_secs(10))?;
        apply_sqlcipher_key(&conn, &raw_key)?;
        conn.execute_batch(
            "PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA cache_size = -2048;
             PRAGMA temp_store = MEMORY;",
        )?;
        let journal_mode = retry_sqlite_busy("enable WAL journal mode", || {
            conn.query_row("PRAGMA journal_mode = WAL", [], |row| {
                row.get::<_, String>(0)
            })
        })?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(
                format!("SQLite selected journal mode {journal_mode:?} instead of WAL").into(),
            );
        }
        let vault = Self {
            dir,
            scope,
            db_path,
            key_path,
            conn,
            raw_key,
        };
        vault.init_schema()?;
        Ok(vault)
    }

    pub fn raw_key_bytes(&self) -> &[u8] {
        &self.raw_key
    }

    /// Return whether this client/chat's captured events are hidden from user-facing views.
    pub fn chat_is_excluded(&self, client: &str, chat_id: &str) -> McResult<bool> {
        crate::chat_policy::is_excluded(&self.conn, client, chat_id)
    }

    /// Set a reversible per-client chat visibility policy. Excluded raw events remain encrypted
    /// in this vault and existing encrypted snapshots. Pending proposals are invalidated.
    pub fn set_chat_excluded(&self, client: &str, chat_id: &str, excluded: bool) -> McResult<()> {
        crate::chat_policy::set_excluded(&self.conn, client, chat_id, excluded)
    }

    pub fn chat_exclusion_status(&self, client: &str, chat_id: &str) -> McResult<bool> {
        self.chat_is_excluded(client, chat_id)
    }

    fn init_schema(&self) -> McResult<()> {
        // Schema creation and check-then-ALTER migrations must be one serialized
        // write transaction. BEGIN IMMEDIATE also coordinates separate processes.
        retry_sqlite_busy("lock vault schema migration", || {
            self.conn.execute_batch("BEGIN IMMEDIATE")
        })?;
        if let Err(error) = self.init_schema_locked() {
            return match self.conn.execute_batch("ROLLBACK") {
                Ok(()) => Err(error),
                Err(rollback_error) => Err(format!(
                    "vault schema initialisation failed ({error}); rollback failed ({rollback_error})"
                )
                .into()),
            };
        }
        self.conn.execute_batch("COMMIT")?;
        Ok(())
    }

    fn init_schema_locked(&self) -> McResult<()> {
        let now_iso = crate::utc_now();
        let vid = uuid::Uuid::new_v4().simple().to_string();
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vault_meta(
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                vault_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                schema_version INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS memories(
                memory_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                kind TEXT NOT NULL,
                subject TEXT NOT NULL,
                summary TEXT NOT NULL,
                keywords TEXT NOT NULL DEFAULT '',
                pinned INTEGER NOT NULL DEFAULT 0,
                source TEXT NOT NULL DEFAULT 'curated',
                status INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_memories_scope_status ON memories(scope, status, pinned DESC, updated_at DESC);
            CREATE INDEX IF NOT EXISTS idx_active_memory_pages ON memories(scope, memory_id) WHERE status=0;
            CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
                memory_id UNINDEXED,
                subject,
                summary,
                keywords,
                tokenize='unicode61'
            );
            CREATE TABLE IF NOT EXISTS memory_vectors(
                memory_id TEXT PRIMARY KEY,
                model TEXT NOT NULL,
                dims INTEGER NOT NULL,
                vector BLOB NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS memory_evidence(
                evidence_id INTEGER PRIMARY KEY AUTOINCREMENT,
                scope TEXT NOT NULL,
                memory_id TEXT NOT NULL,
                source_type TEXT NOT NULL,
                locator TEXT NOT NULL,
                expected_sha256 TEXT,
                captured_event_id TEXT,
                created_at TEXT NOT NULL,
                UNIQUE(scope, memory_id, source_type, locator)
            );
            CREATE INDEX IF NOT EXISTS idx_memory_evidence_memory
                ON memory_evidence(scope, memory_id, created_at);
            CREATE TABLE IF NOT EXISTS memory_relations(
                scope TEXT NOT NULL,
                source_memory_id TEXT NOT NULL,
                target_memory_id TEXT NOT NULL,
                relation TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY(scope, source_memory_id, target_memory_id, relation)
            );
            CREATE TABLE IF NOT EXISTS proposal_memory(
                scope TEXT NOT NULL,
                proposal_id TEXT NOT NULL,
                memory_id TEXT NOT NULL,
                review_digest TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY(scope, proposal_id)
            );
            CREATE INDEX IF NOT EXISTS idx_memory_relations_target
                ON memory_relations(scope, target_memory_id, created_at);
            CREATE TABLE IF NOT EXISTS capture_streams(
                stream_id TEXT PRIMARY KEY,
                chat_id TEXT NOT NULL,
                client TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                byte_offset INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS capture_events(
                pk INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT UNIQUE NOT NULL,
                stream_id TEXT NOT NULL,
                chat_id TEXT NOT NULL,
                client TEXT NOT NULL,
                role TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                body_gz BLOB,
                body_plain TEXT,
                external_context INTEGER NOT NULL DEFAULT 0,
                redactions INTEGER NOT NULL DEFAULT 0,
                visible INTEGER NOT NULL DEFAULT 1
            );
            CREATE INDEX IF NOT EXISTS idx_capture_chat ON capture_events(chat_id, visible, pk);
            CREATE INDEX IF NOT EXISTS idx_capture_obs ON capture_events(visible, observed_at DESC, pk DESC);
            CREATE VIRTUAL TABLE IF NOT EXISTS capture_fts USING fts5(
                event_id UNINDEXED,
                text,
                tokenize='unicode61'
            );
            CREATE TABLE IF NOT EXISTS consolidation_chat(
                chat_id TEXT PRIMARY KEY,
                last_pk INTEGER NOT NULL,
                last_activity_at TEXT NOT NULL,
                consolidated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS consolidation_chat_v2(
                client TEXT NOT NULL,
                chat_id TEXT NOT NULL,
                last_pk INTEGER NOT NULL,
                last_activity_at TEXT NOT NULL,
                consolidated_at TEXT NOT NULL,
                PRIMARY KEY(client, chat_id)
            );
            CREATE TABLE IF NOT EXISTS consolidation_proposal(
                proposal_id TEXT PRIMARY KEY,
                candidate_key TEXT NOT NULL DEFAULT '',
                chat_id TEXT NOT NULL,
                client TEXT NOT NULL,
                source_event_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                subject TEXT NOT NULL,
                summary TEXT NOT NULL,
                keywords TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                review_digest TEXT NOT NULL,
                status INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_prop_status ON consolidation_proposal(status, created_at DESC);",
        )?;
        ensure_column(
            &self.conn,
            "consolidation_proposal",
            "candidate_key",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        self.backfill_candidate_keys()?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_prop_candidate_identity
             ON consolidation_proposal(client,chat_id,source_event_id,candidate_key)",
            [],
        )?;
        crate::chat_policy::ensure_schema(&self.conn)?;
        self.migrate_legacy_consolidation_watermarks()?;
        self.conn.execute(
            "INSERT OR IGNORE INTO vault_meta(singleton, vault_id, scope, schema_version, created_at)
             VALUES(1, ?, ?, 3, ?)",
            params![vid, self.scope, now_iso],
        )?;
        self.verify_scope()?;
        self.conn.execute(
            "UPDATE vault_meta SET schema_version=3 WHERE singleton=1 AND schema_version<3",
            [],
        )?;
        Ok(())
    }

    fn migrate_legacy_consolidation_watermarks(&self) -> McResult<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO consolidation_chat_v2
             (client,chat_id,last_pk,last_activity_at,consolidated_at)
             SELECT
                (SELECT min(ce.client) FROM capture_events ce WHERE ce.chat_id=legacy.chat_id),
                legacy.chat_id,
                0,
                legacy.last_activity_at,
                legacy.consolidated_at
             FROM consolidation_chat legacy
             WHERE (
                SELECT count(DISTINCT ce.client)
                FROM capture_events ce
                WHERE ce.chat_id=legacy.chat_id
             )=1",
            [],
        )?;
        Ok(())
    }

    fn backfill_candidate_keys(&self) -> McResult<()> {
        let mut stmt = self.conn.prepare(
            "SELECT proposal_id,source_event_id,kind,subject,summary
             FROM consolidation_proposal WHERE candidate_key=''",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        for (proposal_id, event_id, kind, subject, summary) in rows {
            let key = candidate_identity(&event_id, &kind, &subject, &summary);
            self.conn.execute(
                "UPDATE consolidation_proposal SET candidate_key=? WHERE proposal_id=? AND candidate_key=''",
                params![key, proposal_id],
            )?;
        }
        Ok(())
    }

    fn verify_scope(&self) -> McResult<()> {
        let actual: String = self.conn.query_row(
            "SELECT scope FROM vault_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        if actual != self.scope {
            return Err("vault identity does not match the selected project".into());
        }
        Ok(())
    }

    pub fn verify(&self) -> McResult<bool> {
        let res: String = self
            .conn
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        Ok(res.eq_ignore_ascii_case("ok"))
    }

    pub fn vault_id(&self) -> McResult<String> {
        Ok(self.conn.query_row(
            "SELECT vault_id FROM vault_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )?)
    }

    /// Create a rolling verified encrypted backup (pruning old backups above `max_keep` so disk stays lean).
    pub fn backup_rolling(&self, max_keep: usize) -> McResult<PathBuf> {
        let bdir = self.dir.join("backups");
        fs::create_dir_all(&bdir)?;
        let stamp = Timestamp::now().strftime("%Y%m%dT%H%M%SZ").to_string();
        let id = format!(
            "{stamp}-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let dst_db = bdir.join(format!("{id}.sqlite3"));
        let dst_key = bdir.join(format!("{id}.dpapi"));
        let snapshot = self.encrypted_snapshot_bytes()?;
        crate::crypto::atomic_write(&dst_db, &snapshot)?;
        let protected = match protect_local_key(self.raw_key.as_slice()) {
            Ok(protected) => protected,
            Err(error) => {
                let _ = fs::remove_file(&dst_db);
                return Err(error);
            }
        };
        if let Err(error) = crate::crypto::atomic_write(&dst_key, &protected) {
            let _ = fs::remove_file(&dst_db);
            return Err(error);
        }

        // Prune excess backups, keeping the newest `max_keep`.
        if max_keep > 0 {
            let mut entries: Vec<PathBuf> = fs::read_dir(&bdir)?
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sqlite3"))
                .collect();
            entries.sort();
            while entries.len() > max_keep {
                let oldest = entries.remove(0);
                let _ = fs::remove_file(&oldest);
                let _ = fs::remove_file(oldest.with_extension("dpapi"));
                let _ = fs::remove_file(format!("{}-wal", oldest.display()));
                let _ = fs::remove_file(format!("{}-shm", oldest.display()));
            }
        }
        Ok(dst_db)
    }

    /// Return one consistent online backup, encrypted with this vault's SQLCipher key.
    ///
    /// SQLite's backup API reads a transactionally consistent view even while writers
    /// commit to the source WAL. The scratch database lives in the already-private vault
    /// directory, and the function returns bytes only after the destination passes both
    /// an integrity check and a vault-scope check.
    pub fn encrypted_snapshot_bytes(&self) -> McResult<Vec<u8>> {
        let scratch_path = self.dir.join(format!(
            ".snapshot-{}.sqlite3",
            uuid::Uuid::new_v4().simple()
        ));
        let scratch = EncryptedSnapshotFile::create(scratch_path)?;
        let mut snapshot = Connection::open(&scratch.0)?;
        apply_sqlcipher_key(&snapshot, &self.raw_key)?;
        {
            let backup = rusqlite::backup::Backup::new(&self.conn, &mut snapshot)?;
            backup.run_to_completion(128, std::time::Duration::from_millis(5), None)?;
        }
        let check: String = snapshot.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        if !check.eq_ignore_ascii_case("ok") {
            return Err("vault snapshot integrity check failed".into());
        }
        let copied_scope: String = snapshot.query_row(
            "SELECT scope FROM vault_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        if copied_scope != self.scope {
            return Err("vault snapshot scope does not match the source vault".into());
        }
        let copied_vault_id: String = snapshot.query_row(
            "SELECT vault_id FROM vault_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let source_vault_id = self.vault_id()?;
        if copied_vault_id != source_vault_id {
            return Err("vault snapshot identity does not match the source vault".into());
        }
        let (busy, frames, checkpointed): (i64, i64, i64) =
            snapshot.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        if busy != 0 || (frames >= 0 && checkpointed < frames) {
            return Err(format!(
                "vault snapshot WAL checkpoint incomplete (busy={busy}, frames={frames}, checkpointed={checkpointed})"
            )
            .into());
        }
        drop(snapshot);

        let bytes = fs::read(&scratch.0)?;
        if bytes.is_empty() {
            return Err("vault snapshot file was empty".into());
        }
        Ok(bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_memory(
        &self,
        kind: &str,
        subject: &str,
        summary: &str,
        keywords: &str,
        pinned: bool,
        source: &str,
        semantic: Option<&mut SemanticEngine>,
        max_backups: usize,
    ) -> McResult<MemoryRecord> {
        let subj = subject.trim();
        let summ = summary.trim();
        let kw = keywords.trim();
        if subj.is_empty() || summ.is_empty() {
            return Err("subject and summary must be non-empty".into());
        }
        if ![
            "semantic",
            "procedural",
            "episodic",
            "decision",
            "preference",
        ]
        .contains(&kind)
        {
            return Err(
                "kind must be semantic, procedural, episodic, decision, or preference".into(),
            );
        }
        check_curated_text(subj, 512)?;
        check_curated_text(summ, 8192)?;
        check_curated_text(kw, 512)?;

        if max_backups > 0 {
            let _ = self.backup_rolling(max_backups);
        }

        let now_iso = crate::utc_now();
        let mid = uuid::Uuid::new_v4().simple().to_string();
        self.conn.execute(
            "INSERT INTO memories(memory_id,scope,kind,subject,summary,keywords,pinned,source,status,created_at,updated_at)
             VALUES(?,?,?,?,?,?,?,?,0,?,?)",
            params![mid, self.scope, kind, subj, summ, kw, i64::from(pinned), source, now_iso, now_iso],
        )?;
        self.conn.execute(
            "INSERT INTO memories_fts(memory_id,subject,summary,keywords) VALUES(?,?,?,?)",
            params![mid, subj, summ, kw],
        )?;
        if let Some(eng) = semantic {
            let vec = eng.embed_passage(&format!("{subj}\n{summ}\n{kw}"));
            let model = eng.model_identity();
            let blob = encode_vector(&vec);
            self.conn.execute(
                "INSERT OR REPLACE INTO memory_vectors(memory_id,model,dims,vector,updated_at) VALUES(?,?,?,?,?)",
                params![mid, model, EMBEDDING_DIMS as i64, blob, now_iso],
            )?;
        }
        Ok(MemoryRecord {
            memory_id: mid,
            kind: kind.to_owned(),
            subject: subj.to_owned(),
            summary: summ.to_owned(),
            keywords: kw.to_owned(),
            pinned,
            source: source.to_owned(),
            status: "active".to_owned(),
            created_at: now_iso.clone(),
            updated_at: now_iso,
        })
    }

    pub fn list_memories(&self, limit: usize, offset: usize) -> McResult<Vec<MemoryRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT memory_id,kind,subject,summary,keywords,pinned,source,status,created_at,updated_at
             FROM memories WHERE scope=? AND status=0
             ORDER BY pinned DESC, updated_at DESC LIMIT ? OFFSET ?",
        )?;
        let rows = stmt
            .query_map(
                params![self.scope, i64::try_from(limit)?, i64::try_from(offset)?],
                map_memory,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Resolve a displayed ID and set visibility in one transaction. A repeated request
    /// still refreshes the caller's brief after an earlier partial write.
    pub fn set_curated_visibility(&self, input: &str, visible: bool) -> McResult<String> {
        let prefix = input.trim().trim_start_matches("M:").to_ascii_lowercase();
        if !(8..=32).contains(&prefix.len()) || !prefix.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("expected at least eight hexadecimal memory ID characters".into());
        }
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let matches = {
            let mut query = tx.prepare(
                "SELECT memory_id FROM memories WHERE scope=? AND status IN (0,1)
                 AND substr(memory_id,1,length(?))=? LIMIT 2",
            )?;
            query
                .query_map(params![self.scope, prefix, prefix], |row| {
                    row.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let id = match matches.as_slice() {
            [id] => id,
            [] => return Err("memory not found or superseded".into()),
            _ => return Err("memory ID prefix is ambiguous".into()),
        };
        let status = i64::from(!visible);
        tx.execute(
            "UPDATE memories SET status=?1,updated_at=?2 WHERE scope=?3 AND memory_id=?4 AND status<>?1",
            params![status, crate::utc_now(), self.scope, id],
        )?;
        tx.commit()?;
        Ok(id.clone())
    }

    pub fn set_memory_status(&self, memory_id: &str, active: bool) -> McResult<bool> {
        let now_iso = crate::utc_now();
        let changed = if active {
            self.conn.execute(
                "UPDATE memories SET status=0, updated_at=? WHERE scope=? AND memory_id=? AND status=1",
                params![now_iso, self.scope, memory_id],
            )?
        } else {
            self.conn.execute(
                "UPDATE memories SET status=1, updated_at=? WHERE scope=? AND memory_id=? AND status=0",
                params![now_iso, self.scope, memory_id],
            )?
        };
        Ok(changed > 0)
    }

    /// Hybrid recall combining FTS5 BM25 lexical ranking and TurboVec 4-bit semantic vector search via RRF.
    pub fn recall_curated(
        &self,
        query: &str,
        limit: usize,
        semantic: Option<&mut SemanticEngine>,
    ) -> McResult<(Vec<MemoryRecord>, String)> {
        let (records, mode, _) = self.recall_curated_with_trace(query, limit, semantic)?;
        Ok((records, mode))
    }

    pub fn recall_curated_with_trace(
        &self,
        query: &str,
        limit: usize,
        semantic: Option<&mut SemanticEngine>,
    ) -> McResult<(Vec<MemoryRecord>, String, HashMap<String, RecallTrace>)> {
        let limit = limit.clamp(1, 20);
        if let Some(identifier) = targeted_identifier_query(query) {
            let phrase = identifier_fts_phrase(&identifier);
            if !phrase.is_empty() {
                let mut stmt = self.conn.prepare(
                    "SELECT m.memory_id, m.kind, m.subject, m.summary, m.keywords, m.pinned,
                            m.source, m.status, m.created_at, m.updated_at
                     FROM memories_fts f JOIN memories m ON m.memory_id=f.memory_id
                     WHERE memories_fts MATCH ? AND m.scope=? AND m.status=0
                     ORDER BY bm25(memories_fts), m.pinned DESC, m.updated_at DESC, m.memory_id ASC
                     LIMIT 128",
                )?;
                let rows = stmt.query_map(params![phrase, self.scope], map_memory)?;
                let mut out = Vec::new();
                let mut traces = HashMap::new();
                for row in rows {
                    let record = row?;
                    if contains_whole_identifier(
                        &format!(
                            "{}\n{}\n{}",
                            record.subject, record.summary, record.keywords
                        ),
                        &identifier,
                    ) {
                        traces.insert(
                            record.memory_id.clone(),
                            RecallTrace {
                                lexical_rank: Some(out.len() + 1),
                                semantic_rank: None,
                                semantic_similarity: None,
                                lexical_contribution: 1.0,
                                semantic_contribution: 0.0,
                                combined_score: 1.0,
                            },
                        );
                        out.push(record);
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
                return Ok((out, "exact_identifier".to_owned(), traces));
            }
        }
        let mut scores: HashMap<String, f64> = HashMap::new();
        let mut lexical_ranks = HashMap::<String, usize>::new();
        let mut lexical_contributions = HashMap::<String, f64>::new();
        let mut semantic_ranks = HashMap::<String, usize>::new();
        let mut semantic_similarities = HashMap::<String, f32>::new();
        let mut semantic_contributions = HashMap::<String, f64>::new();

        // 1) FTS5 BM25 lexical search
        let fts_terms: Vec<String> = query
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| s.len() >= 2)
            .take(24)
            .map(|s| format!("\"{s}\""))
            .collect();
        if !fts_terms.is_empty() {
            let fts_q = fts_terms.join(" OR ");
            let mut stmt = self.conn.prepare(
                "SELECT m.memory_id FROM memories_fts f
                 JOIN memories m ON m.memory_id = f.memory_id
                 WHERE memories_fts MATCH ? AND m.scope=? AND m.status=0
                 ORDER BY bm25(memories_fts), m.pinned DESC, m.updated_at DESC, m.memory_id ASC
                 LIMIT ?",
            )?;
            let rows = stmt.query_map(
                params![fts_q, self.scope, (limit.max(8) * 3) as i64],
                |row| row.get::<_, String>(0),
            )?;
            for (rank, result) in rows.enumerate() {
                let id = result?;
                let contribution = 1.0 / (20.0 + rank as f64);
                lexical_ranks.entry(id.clone()).or_insert(rank + 1);
                *lexical_contributions.entry(id.clone()).or_insert(0.0) += contribution;
                *scores.entry(id).or_insert(0.0) += contribution;
            }
        }

        // 2) TurboVec semantic search using vectors from the engine that actually encoded them.
        let mut mode = "lexical".to_owned();
        if let Some(eng) = semantic {
            let mut query_vector = eng.embed_query(query);
            let mut model = eng.model_identity();
            mode = format!("lexical+semantic({})", eng.mode_label());

            // The first pass can reveal an inference failure during backfill. The next pass then
            // uses the fallback identity and its own vectors rather than comparing unlike spaces.
            for _ in 0..2 {
                let missing: Vec<(String, String, String, String)> = {
                    let mut stmt = self.conn.prepare(
                        "SELECT m.memory_id, m.subject, m.summary, m.keywords
                         FROM memories m
                         LEFT JOIN memory_vectors v ON v.memory_id = m.memory_id AND v.model = ?
                         WHERE m.scope=? AND m.status=0 AND v.memory_id IS NULL
                         ORDER BY m.memory_id ASC LIMIT 64",
                    )?;
                    stmt.query_map(params![model, self.scope], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                };
                let now_iso = crate::utc_now();
                for (mid, subj, summ, kw) in missing {
                    let vector = eng.embed_passage(&format!("{subj}\n{summ}\n{kw}"));
                    let producer = eng.model_identity();
                    let blob = encode_vector(&vector);
                    self.conn.execute(
                        "INSERT OR REPLACE INTO memory_vectors(memory_id,model,dims,vector,updated_at) VALUES(?,?,?,?,?)",
                        params![mid, producer, EMBEDDING_DIMS as i64, blob, now_iso],
                    )?;
                }

                let actual_model = eng.model_identity();
                if actual_model == model {
                    break;
                }
                query_vector = eng.embed_query(query);
                model = eng.model_identity();
                mode = format!("lexical+semantic({})", eng.mode_label());
            }

            let candidates: Vec<(String, Vec<f32>)> = {
                let mut stmt = self.conn.prepare(
                    "SELECT v.memory_id, v.vector
                     FROM memory_vectors v
                     JOIN memories m ON m.memory_id = v.memory_id
                     WHERE m.scope=? AND m.status=0 AND v.model=?
                     ORDER BY v.memory_id ASC",
                )?;
                stmt.query_map(params![self.scope, model], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
                })?
                .filter_map(|r| r.ok())
                .filter_map(|(id, blob)| decode_vector(&blob).map(|v| (id, v)))
                .collect()
            };
            if !candidates.is_empty() {
                let ranked = turbovec_rank(&query_vector, &candidates, limit.max(8) * 3);
                let mut contributed = false;
                for (rank, (id, sim)) in ranked.into_iter().enumerate() {
                    if sim > 0.08 {
                        let contribution = 1.2 / (20.0 + rank as f64) + (sim as f64 * 0.05);
                        semantic_ranks.insert(id.clone(), rank + 1);
                        semantic_similarities.insert(id.clone(), sim);
                        *semantic_contributions.entry(id.clone()).or_insert(0.0) += contribution;
                        *scores.entry(id).or_insert(0.0) += contribution;
                        contributed = true;
                    }
                }
                mode = if contributed {
                    format!("hybrid_turbovec({})", eng.mode_label())
                } else {
                    format!("lexical+semantic({})", eng.mode_label())
                };
            }
        }

        let mut ranked_ids: Vec<(String, f64)> = scores.into_iter().collect();
        ranked_ids.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked_ids.truncate(limit);

        let mut out = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT memory_id,kind,subject,summary,keywords,pinned,source,status,created_at,updated_at
             FROM memories WHERE scope=? AND memory_id=? AND status=0",
        )?;
        let mut traces = HashMap::new();
        for (mid, combined_score) in ranked_ids {
            if let Some(rec) = stmt
                .query_row(params![self.scope, mid], map_memory)
                .optional()?
            {
                traces.insert(
                    rec.memory_id.clone(),
                    RecallTrace {
                        lexical_rank: lexical_ranks.get(&rec.memory_id).copied(),
                        semantic_rank: semantic_ranks.get(&rec.memory_id).copied(),
                        semantic_similarity: semantic_similarities.get(&rec.memory_id).copied(),
                        lexical_contribution: lexical_contributions
                            .get(&rec.memory_id)
                            .copied()
                            .unwrap_or(0.0),
                        semantic_contribution: semantic_contributions
                            .get(&rec.memory_id)
                            .copied()
                            .unwrap_or(0.0),
                        combined_score,
                    },
                );
                out.push(rec);
            }
        }
        Ok((out, mode, traces))
    }

    pub fn stream_offset(&self, stream_id: &str) -> McResult<Option<(String, i64)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT fingerprint, byte_offset FROM capture_streams WHERE stream_id=?",
                [stream_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// Append screened, compact conversation events atomically and advance the stream cursor.
    pub fn append_capture_batch(
        &mut self,
        stream_id: &str,
        chat_id: &str,
        client: &str,
        fingerprint: &str,
        new_offset: i64,
        events: &[(String, String, String, String, bool)], // (event_id, role, observed_at, raw_text, external_ctx)
    ) -> McResult<usize> {
        let now_iso = crate::utc_now();
        let tx = self.conn.transaction()?;
        let excluded: bool = tx.query_row(
            "SELECT COALESCE((SELECT excluded FROM chat_policy WHERE client=? AND chat_id=?),0)",
            params![client, chat_id],
            |row| Ok(row.get::<_, i64>(0)? != 0),
        )?;
        let events = if excluded { &[][..] } else { events };
        let mut inserted = 0usize;
        for (event_id, role, observed_at, raw_text, external_ctx) in events {
            let (clean, redactions) = redact_text(raw_text, 6000);
            let (gz_blob, plain_opt): (Option<Vec<u8>>, Option<&str>) = if clean.len() > 512 {
                (Some(gzip_compress(clean.as_bytes())?), None)
            } else {
                (None, Some(clean.as_str()))
            };
            let n = tx.execute(
                "INSERT OR IGNORE INTO capture_events
                 (event_id,stream_id,chat_id,client,role,observed_at,body_gz,body_plain,external_context,redactions,visible)
                 VALUES(?,?,?,?,?,?,?,?,?,?,1)",
                params![
                    event_id,
                    stream_id,
                    chat_id,
                    client,
                    role,
                    observed_at,
                    gz_blob,
                    plain_opt,
                    i64::from(*external_ctx),
                    redactions as i64
                ],
            )?;
            if n > 0 {
                inserted += 1;
                if role == "user" || role == "assistant" {
                    tx.execute(
                        "INSERT INTO capture_fts(event_id,text) VALUES(?,?)",
                        params![event_id, clean],
                    )?;
                }
            }
        }
        tx.execute(
            "INSERT INTO capture_streams(stream_id,chat_id,client,fingerprint,byte_offset,updated_at)
             VALUES(?,?,?,?,?,?)
             ON CONFLICT(stream_id) DO UPDATE SET
               chat_id=excluded.chat_id, client=excluded.client, fingerprint=excluded.fingerprint,
               byte_offset=CASE WHEN capture_streams.fingerprint=excluded.fingerprint
                   THEN max(capture_streams.byte_offset, excluded.byte_offset)
                   ELSE excluded.byte_offset END,
               updated_at=excluded.updated_at",
            params![stream_id, chat_id, client, fingerprint, new_offset, now_iso],
        )?;
        tx.commit()?;
        Ok(inserted)
    }

    /// List captured chat metadata (no message payloads) for `mc chat-policy` discovery.
    pub fn list_chats(
        &self,
        client_filter: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> McResult<Vec<ChatSummary>> {
        let limit = limit.clamp(1, 200);
        let client_filter = client_filter.unwrap_or("").trim().to_ascii_lowercase();
        let mut stmt = self.conn.prepare(
            "SELECT e.client, e.chat_id,
                    COUNT(*) AS event_count,
                    SUM(CASE WHEN e.visible=1 AND e.role IN ('user','assistant') THEN 1 ELSE 0 END) AS visible_turns,
                    MAX(e.observed_at) AS last_activity_at,
                    COALESCE(cp.excluded, 0) AS excluded
             FROM capture_events e
             LEFT JOIN chat_policy cp ON cp.client = e.client AND cp.chat_id = e.chat_id
             WHERE (? = '' OR lower(e.client) = ?)
             GROUP BY e.client, e.chat_id
             ORDER BY last_activity_at DESC, e.client ASC, e.chat_id ASC
             LIMIT ? OFFSET ?",
        )?;
        let rows = stmt
            .query_map(
                params![
                    client_filter,
                    client_filter,
                    i64::try_from(limit)?,
                    i64::try_from(offset)?
                ],
                |r| {
                    Ok(ChatSummary {
                        client: r.get(0)?,
                        chat_id: r.get(1)?,
                        event_count: r.get::<_, i64>(2)?.max(0) as usize,
                        visible_turns: r.get::<_, Option<i64>>(3)?.unwrap_or(0).max(0) as usize,
                        last_activity_at: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                        excluded: r.get::<_, i64>(5)? != 0,
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn search_captured(
        &self,
        query: &str,
        limit: usize,
        max_chars: usize,
    ) -> McResult<Vec<CaptureMatch>> {
        self.search_captured_page(query, limit, 0, max_chars)
    }

    pub fn search_captured_page(
        &self,
        query: &str,
        limit: usize,
        offset: usize,
        max_chars: usize,
    ) -> McResult<Vec<CaptureMatch>> {
        let limit = limit.min(100);
        if limit == 0 {
            return Ok(Vec::new());
        }
        if let Some(identifier) = targeted_identifier_query(query) {
            let phrase = identifier_fts_phrase(&identifier);
            if !phrase.is_empty() {
                let capped = limit.clamp(1, 20);
                let target_total = offset.saturating_add(capped);
                let scan = target_total.saturating_mul(16).min(4096) as i64;
                let mut stmt = self.conn.prepare(
                    "SELECT e.event_id,e.chat_id,e.client,e.role,e.observed_at,e.body_gz,e.body_plain
                     FROM capture_fts f JOIN capture_events e ON e.event_id=f.event_id
                     WHERE capture_fts MATCH ? AND e.visible=1
                       AND NOT EXISTS (SELECT 1 FROM chat_policy cp WHERE cp.client=e.client AND cp.chat_id=e.chat_id AND cp.excluded=1)
                     ORDER BY bm25(capture_fts), e.pk DESC LIMIT ?",
                )?;
                let rows = stmt.query_map(params![phrase, scan], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<Vec<u8>>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                    ))
                })?;
                let mut out = Vec::new();
                let mut matched = 0usize;
                for row in rows {
                    let row = row?;
                    let full = decode_body(row.5.as_deref(), row.6.as_deref())?;
                    if contains_whole_identifier(&full, &identifier) {
                        if matched >= offset {
                            out.push(CaptureMatch {
                                event_id: row.0,
                                chat_id: row.1,
                                client: row.2,
                                role: row.3,
                                observed_at: row.4,
                                text: full.chars().take(max_chars).collect(),
                            });
                            if out.len() >= capped {
                                break;
                            }
                        }
                        matched += 1;
                    }
                }
                return Ok(out);
            }
        }
        let terms: Vec<String> = query
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| s.len() >= 2)
            .take(24)
            .map(|s| format!("\"{s}\""))
            .collect();
        if terms.is_empty() {
            return Ok(Vec::new());
        }
        let fts_q = terms.join(" OR ");
        let mut stmt = self.conn.prepare(
            "SELECT e.event_id,e.chat_id,e.client,e.role,e.observed_at,e.body_gz,e.body_plain
             FROM capture_fts f
             JOIN capture_events e ON e.event_id = f.event_id
             WHERE capture_fts MATCH ? AND e.visible=1
               AND NOT EXISTS (
                   SELECT 1 FROM chat_policy cp
                   WHERE cp.client=e.client AND cp.chat_id=e.chat_id AND cp.excluded=1
               )
             ORDER BY bm25(capture_fts), e.pk DESC
             LIMIT ? OFFSET ?",
        )?;
        let rows = stmt.query_map(
            params![fts_q, i64::try_from(limit)?, i64::try_from(offset)?],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<Vec<u8>>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            let row = row?;
            let full = decode_body(row.5.as_deref(), row.6.as_deref())?;
            let clipped: String = full.chars().take(max_chars).collect();
            out.push(CaptureMatch {
                event_id: row.0,
                chat_id: row.1,
                client: row.2,
                role: row.3,
                observed_at: row.4,
                text: clipped,
            });
        }
        Ok(out)
    }

    pub fn recent_captured(&self, limit: usize, max_chars: usize) -> McResult<Vec<CaptureMatch>> {
        self.recent_captured_page(limit, 0, max_chars)
    }

    pub fn recent_captured_page(
        &self,
        limit: usize,
        offset: usize,
        max_chars: usize,
    ) -> McResult<Vec<CaptureMatch>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT event_id,chat_id,client,role,observed_at,body_gz,body_plain
             FROM capture_events
             WHERE visible=1 AND role IN ('user','assistant')
               AND NOT EXISTS (
                   SELECT 1 FROM chat_policy cp
                   WHERE cp.client=capture_events.client
                     AND cp.chat_id=capture_events.chat_id AND cp.excluded=1
               )
             ORDER BY observed_at DESC, pk DESC
             LIMIT ?",
        )?;
        // Scale scan window with offset+limit (bounded at 4096) so paginated browsing stays consistent
        // while keeping the 2-rows-per-chat diversity filter.
        let target_total = offset.saturating_add(limit);
        let scan = target_total
            .saturating_mul(4)
            .clamp(limit.saturating_mul(4).min(64), 4096) as i64;
        let rows = stmt.query_map([scan], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<Vec<u8>>>(5)?,
                r.get::<_, Option<String>>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        let mut seen_diverse = 0usize;
        let mut per_chat: HashMap<(String, String), usize> = HashMap::new();
        for row in rows {
            let row = row?;
            let count = per_chat.entry((row.2.clone(), row.1.clone())).or_insert(0);
            if *count >= 2 {
                continue;
            }
            *count += 1;
            if seen_diverse >= offset {
                let full = decode_body(row.5.as_deref(), row.6.as_deref())?;
                let clipped: String = full.chars().take(max_chars).collect();
                out.push(CaptureMatch {
                    event_id: row.0,
                    chat_id: row.1,
                    client: row.2,
                    role: row.3,
                    observed_at: row.4,
                    text: clipped,
                });
                if out.len() >= limit {
                    break;
                }
            }
            seen_diverse += 1;
        }
        Ok(out)
    }

    pub fn read_captured_event(&self, event_id: &str) -> McResult<Option<CaptureMatch>> {
        let row = self
            .conn
            .query_row(
                "SELECT event_id,chat_id,client,role,observed_at,body_gz,body_plain
                 FROM capture_events
                 WHERE event_id=? AND visible=1
                   AND NOT EXISTS (
                       SELECT 1 FROM chat_policy cp
                       WHERE cp.client=capture_events.client
                         AND cp.chat_id=capture_events.chat_id AND cp.excluded=1
                   )",
                [event_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<Vec<u8>>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some(r) => Ok(Some(CaptureMatch {
                event_id: r.0,
                chat_id: r.1,
                client: r.2,
                role: r.3,
                observed_at: r.4,
                text: decode_body(r.5.as_deref(), r.6.as_deref())?,
            })),
            None => Ok(None),
        }
    }

    pub fn idle_chats(
        &self,
        idle_seconds: u64,
        now_epoch: f64,
        limit: usize,
    ) -> McResult<Vec<IdleChatInfo>> {
        self.eligible_idle_chats(idle_seconds, now_epoch, limit, false)
    }

    pub fn eligible_idle_chats(
        &self,
        idle_seconds: u64,
        now_epoch: f64,
        limit: usize,
        skip_external: bool,
    ) -> McResult<Vec<IdleChatInfo>> {
        let threshold = idle_seconds.max(MIN_IDLE_SECONDS) as f64;
        let mut stmt = self.conn.prepare(
            "SELECT ce.chat_id, ce.client, max(ce.observed_at), max(ce.pk), count(*) FILTER (WHERE ce.role!='tool_meta'), max(ce.external_context),
                    COALESCE(cc.last_pk, 0)
             FROM capture_events ce
             LEFT JOIN consolidation_chat_v2 cc ON cc.client=ce.client AND cc.chat_id=ce.chat_id
             WHERE ce.visible=1 AND ce.role IN ('user','assistant','tool_meta')
               AND NOT EXISTS (
                   SELECT 1 FROM chat_policy cp
                   WHERE cp.client=ce.client AND cp.chat_id=ce.chat_id AND cp.excluded=1
               )
             GROUP BY ce.client, ce.chat_id
             HAVING count(*) FILTER (WHERE ce.role!='tool_meta') > 0
                AND (?1=0 OR max(ce.external_context)=0)
             ORDER BY CASE WHEN COALESCE(cc.last_pk, 0) < max(ce.pk) THEN 0 ELSE 1 END,
                      max(ce.observed_at) ASC
             LIMIT 1000",
        )?;
        let rows = stmt.query_map([skip_external], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)? != 0,
                r.get::<_, i64>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let row = row?;
            let Ok(dt) = row.2.parse::<Timestamp>() else {
                continue;
            };
            let idle = now_epoch - (dt.as_microsecond() as f64 / 1_000_000.0);
            if idle >= threshold && row.6 < row.3 {
                out.push(IdleChatInfo {
                    chat_id: row.0,
                    client: row.1,
                    last_activity_at: row.2,
                    max_pk: row.3,
                    turn_count: row.4,
                    external_context: row.5,
                    idle_seconds: idle.floor() as i64,
                });
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub fn chat_turns(
        &self,
        client: &str,
        chat_id: &str,
        after_pk: i64,
        limit: usize,
    ) -> McResult<Vec<CaptureTurn>> {
        let mut stmt = self.conn.prepare(
            "SELECT pk,event_id,role,observed_at,body_gz,body_plain
             FROM capture_events
             WHERE client=? AND chat_id=? AND visible=1 AND role IN ('user','assistant') AND pk>?
               AND NOT EXISTS (
                   SELECT 1 FROM chat_policy cp
                   WHERE cp.client=capture_events.client AND cp.chat_id=capture_events.chat_id AND cp.excluded=1
               )
             ORDER BY pk ASC LIMIT ?",
        )?;
        let rows = stmt.query_map(
            params![client, chat_id, after_pk, limit.clamp(1, 40) as i64],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                ))
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            let row = row?;
            let text = decode_body(row.4.as_deref(), row.5.as_deref())?;
            out.push(CaptureTurn {
                pk: row.0,
                event_id: row.1,
                role: row.2,
                observed_at: row.3,
                text,
            });
        }
        Ok(out)
    }

    pub fn consolidation_watermarks(&self) -> McResult<BTreeMap<(String, String), i64>> {
        let mut stmt = self
            .conn
            .prepare("SELECT client, chat_id, last_pk FROM consolidation_chat_v2")?;
        let mut map = BTreeMap::new();
        for row in stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })? {
            let row = row?;
            map.insert((row.0, row.1), row.2);
        }
        Ok(map)
    }

    /// Stage reviewable consolidation proposals under strict 24h idle, >= 25% quota, and external-context gates.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_consolidation(
        &mut self,
        chat_id: &str,
        client: &str,
        last_pk: i64,
        last_activity_at: &str,
        external_context: bool,
        disable_on_external: bool,
        quota_remaining_percent: f64,
        now_epoch: f64,
        items: &[CandidateItem],
    ) -> McResult<ProposeReceipt> {
        if items.len() > 256 {
            return Err("consolidation candidate limit exceeded".into());
        }
        if external_context && disable_on_external {
            return Ok(ProposeReceipt {
                eligible: false,
                reason: "external_context_excluded".into(),
                created: 0,
                skipped: 0,
                proposal_ids: vec![],
            });
        }
        let last_dt = last_activity_at.parse::<Timestamp>()?;
        let idle = now_epoch - (last_dt.as_microsecond() as f64 / 1_000_000.0);
        if !idle.is_finite() || idle < MIN_IDLE_SECONDS as f64 {
            return Ok(ProposeReceipt {
                eligible: false,
                reason: "chat_not_idle_long_enough".into(),
                created: 0,
                skipped: 0,
                proposal_ids: vec![],
            });
        }
        if !quota_remaining_percent.is_finite() || quota_remaining_percent < MIN_QUOTA_PERCENT {
            return Ok(ProposeReceipt {
                eligible: false,
                reason: "quota_below_threshold".into(),
                created: 0,
                skipped: 0,
                proposal_ids: vec![],
            });
        }

        let now_dt = Timestamp::now();
        let now_iso = crate::utc_string(now_dt);
        let expires_iso = crate::utc_string(now_dt + SignedDuration::from_hours(7 * 24));
        let vid = self.vault_id()?;

        // Keep proposal writes and their examined-turn watermark atomic for safe retries.
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let chat_excluded: bool = tx.query_row(
            "SELECT COALESCE((SELECT excluded FROM chat_policy WHERE client=? AND chat_id=?),0)",
            params![client, chat_id],
            |row| Ok(row.get::<_, i64>(0)? != 0),
        )?;
        if chat_excluded {
            return Ok(ProposeReceipt {
                eligible: false,
                reason: "chat_excluded_by_user".into(),
                created: 0,
                skipped: 0,
                proposal_ids: vec![],
            });
        }
        tx.execute(
            "UPDATE consolidation_proposal SET status=3, updated_at=? WHERE status=0 AND expires_at<=?",
            params![now_iso, now_iso],
        )?;

        let mut existing_subjects = BTreeSet::<String>::new();
        {
            let mut s1 =
                tx.prepare("SELECT lower(trim(subject)) FROM memories WHERE scope=? AND status=0")?;
            for result in s1.query_map([&self.scope], |row| row.get::<_, String>(0))? {
                existing_subjects.insert(result?);
            }
            let mut s2 = tx.prepare(
                "SELECT lower(trim(subject)) FROM consolidation_proposal WHERE status IN (0,1,2)",
            )?;
            for result in s2.query_map([], |row| row.get::<_, String>(0))? {
                existing_subjects.insert(result?);
            }
        }

        let mut created = 0usize;
        let mut skipped = 0usize;
        let mut proposal_ids = Vec::new();
        for item in items {
            let subj = item.subject.trim();
            let summ = item.summary.trim();
            let kw = item.keywords.trim();
            if subj.is_empty()
                || summ.is_empty()
                || check_curated_text(subj, 512).is_err()
                || check_curated_text(summ, 2048).is_err()
                || check_curated_text(kw, 512).is_err()
            {
                skipped += 1;
                continue;
            }
            let norm = subj.to_lowercase();
            let candidate_key = candidate_identity(&item.source_event_id, &item.kind, subj, summ);
            let prior: Option<(i64, String)> = tx
                .query_row(
                    "SELECT status,proposal_id FROM consolidation_proposal
                 WHERE client=? AND chat_id=? AND source_event_id=? AND candidate_key=?",
                    params![client, chat_id, item.source_event_id, candidate_key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            // A replay must preserve the existing review decision, even if the subject
            // was renamed or the proposal has expired since its original extraction.
            if prior.is_some() {
                skipped += 1;
                continue;
            }
            if existing_subjects.contains(&norm) {
                skipped += 1;
                continue;
            }
            let pid = uuid::Uuid::new_v4().simple().to_string();
            let digest =
                compute_review_digest(&vid, &self.scope, &pid, subj, summ, &item.source_event_id);
            tx.execute(
                "INSERT INTO consolidation_proposal
                 (proposal_id,candidate_key,chat_id,client,source_event_id,kind,subject,summary,keywords,observed_at,created_at,expires_at,review_digest,status,updated_at)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0,?)",
                params![
                    pid,
                    candidate_key,
                    chat_id,
                    client,
                    item.source_event_id,
                    item.kind,
                    subj,
                    summ,
                    kw,
                    item.observed_at,
                    now_iso,
                    expires_iso,
                    digest,
                    now_iso,
                ],
            )?;
            existing_subjects.insert(norm);
            proposal_ids.push(pid);
            created += 1;
        }
        tx.execute(
            "INSERT INTO consolidation_chat_v2(client,chat_id,last_pk,last_activity_at,consolidated_at)
             VALUES(?,?,?,?,?)
             ON CONFLICT(client,chat_id) DO UPDATE SET
               last_pk=max(consolidation_chat_v2.last_pk, excluded.last_pk),
               last_activity_at=excluded.last_activity_at,
               consolidated_at=excluded.consolidated_at",
            params![client, chat_id, last_pk, last_activity_at, now_iso],
        )?;
        tx.commit()?;
        Ok(ProposeReceipt {
            eligible: true,
            reason: "eligible".into(),
            created,
            skipped,
            proposal_ids,
        })
    }

    pub fn list_proposals(&self, status: &str, limit: usize) -> McResult<Vec<ProposalRecord>> {
        let code: i64 = match status {
            "pending" => 0,
            "accepted" => 1,
            "rejected" => 2,
            "expired" => 3,
            "excluded" => 4,
            _ => {
                return Err(
                    "status must be pending, accepted, rejected, expired, or excluded".into(),
                );
            }
        };
        let now_iso = crate::utc_now();
        let sql = if code == 0 {
            "SELECT proposal_id,chat_id,client,source_event_id,kind,subject,summary,keywords,observed_at,created_at,expires_at,review_digest,status
             FROM consolidation_proposal WHERE status=0 AND expires_at>? ORDER BY created_at DESC LIMIT ?"
        } else {
            "SELECT proposal_id,chat_id,client,source_event_id,kind,subject,summary,keywords,observed_at,created_at,expires_at,review_digest,status
             FROM consolidation_proposal WHERE status=? ORDER BY updated_at DESC LIMIT ?"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = if code == 0 {
            stmt.query_map(params![now_iso, limit as i64], map_proposal)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            stmt.query_map(params![code, limit as i64], map_proposal)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        Ok(rows)
    }

    pub fn accept_proposal(
        &self,
        proposal_id: &str,
        expected_digest: &str,
        pinned: bool,
        semantic: Option<&mut SemanticEngine>,
        max_backups: usize,
    ) -> McResult<MemoryRecord> {
        let now_iso = crate::utc_now();
        self.conn.execute(
            "UPDATE consolidation_proposal SET status=3, updated_at=? WHERE status=0 AND expires_at<=?",
            params![now_iso, now_iso],
        )?;
        let prop: ProposalRecord = self
            .conn
            .query_row(
                "SELECT proposal_id,chat_id,client,source_event_id,kind,subject,summary,keywords,observed_at,created_at,expires_at,review_digest,status
                 FROM consolidation_proposal WHERE proposal_id=?",
                [proposal_id],
                map_proposal,
            )
            .optional()?
            .ok_or("consolidation proposal not found")?;
        let vid = self.vault_id()?;
        let recomputed = compute_review_digest(
            &vid,
            &self.scope,
            &prop.proposal_id,
            &prop.subject,
            &prop.summary,
            &prop.source_event_id,
        );
        if prop.review_digest != expected_digest || recomputed != expected_digest {
            return Err("consolidation review_digest mismatch".into());
        }
        if prop.status == "accepted" {
            return self.accepted_proposal_memory(proposal_id, expected_digest);
        }
        if prop.status != "pending" {
            return Err("consolidation proposal is no longer pending".into());
        }
        if self.chat_exclusion_status(&prop.client, &prop.chat_id)? {
            self.conn.execute(
                "UPDATE consolidation_proposal SET status=4, updated_at=? WHERE proposal_id=? AND status=0",
                params![now_iso, proposal_id],
            )?;
            return Err("proposal source chat is excluded".into());
        }
        let source_visible: bool = self.conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM capture_events
                WHERE event_id=? AND chat_id=? AND client=? AND visible=1
                  AND role IN ('user','assistant')
             )",
            params![prop.source_event_id, prop.chat_id, prop.client],
            |row| row.get(0),
        )?;
        if !source_visible {
            self.conn.execute(
                "UPDATE consolidation_proposal SET status=4, updated_at=? WHERE proposal_id=? AND status=0",
                params![now_iso, proposal_id],
            )?;
            return Err("proposal source event is unavailable or excluded".into());
        }
        if max_backups > 0 {
            self.backup_rolling(max_backups)?;
        }
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> McResult<MemoryRecord> {
            let status: i64 = self.conn.query_row(
                "SELECT status FROM consolidation_proposal WHERE proposal_id=?",
                [proposal_id],
                |row| row.get(0),
            )?;
            if status == 1 {
                return self.accepted_proposal_memory(proposal_id, expected_digest);
            }
            if status != 0 {
                return Err("consolidation proposal is no longer pending".into());
            }
            let latest_event = self.conn.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM capture_events
                    WHERE event_id=? AND chat_id=? AND client=? AND visible=1
                      AND role IN ('user','assistant')
                 )",
                params![prop.source_event_id, prop.chat_id, prop.client],
                |row| row.get::<_, bool>(0),
            )?;
            if !latest_event || self.chat_exclusion_status(&prop.client, &prop.chat_id)? {
                return Err("proposal source became unavailable during acceptance".into());
            }
            let saved = self.save_memory(
                &prop.kind,
                &prop.subject,
                &prop.summary,
                &prop.keywords,
                pinned,
                &format!("consolidated:{}", prop.client),
                semantic,
                0,
            )?;
            self.conn.execute(
                "INSERT INTO memory_evidence(scope,memory_id,source_type,locator,expected_sha256,captured_event_id,created_at)
                 VALUES(?,?,'captured_event',?,NULL,?,?)",
                params![
                    self.scope,
                    saved.memory_id,
                    format!("event:{}", prop.source_event_id),
                    prop.source_event_id,
                    saved.created_at
                ],
            )?;
            self.conn.execute(
                "INSERT INTO proposal_memory(scope,proposal_id,memory_id,review_digest,created_at)
                 VALUES(?,?,?,?,?)",
                params![
                    self.scope,
                    proposal_id,
                    saved.memory_id,
                    expected_digest,
                    saved.created_at
                ],
            )?;
            let changed = self.conn.execute(
                "UPDATE consolidation_proposal SET status=1, updated_at=? WHERE proposal_id=? AND status=0",
                params![now_iso, proposal_id],
            )?;
            if changed != 1 {
                return Err("proposal is no longer pending".into());
            }
            Ok(saved)
        })();
        match result {
            Ok(saved) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(saved)
            }
            Err(error) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn accepted_proposal_memory(
        &self,
        proposal_id: &str,
        expected_digest: &str,
    ) -> McResult<MemoryRecord> {
        let proposal: (i64, String, Option<String>, Option<String>) = self.conn.query_row(
            "SELECT p.status,p.review_digest,pm.memory_id,pm.review_digest
             FROM consolidation_proposal p
             LEFT JOIN proposal_memory pm
               ON pm.scope=? AND pm.proposal_id=p.proposal_id
             WHERE p.proposal_id=?",
            params![self.scope, proposal_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        if proposal.0 != 1 {
            return Err("consolidation proposal is no longer accepted".into());
        }
        if proposal.1 != expected_digest || proposal.3.as_deref() != Some(expected_digest) {
            return Err("consolidation review_digest mismatch".into());
        }
        let memory_id = proposal
            .2
            .ok_or("accepted proposal predates proposal-to-memory mapping; retry is unsafe")?;
        let memory = self
            .conn
            .query_row(
                "SELECT memory_id,kind,subject,summary,keywords,pinned,source,status,created_at,updated_at
                 FROM memories WHERE scope=? AND memory_id=? AND status=0",
                params![self.scope, memory_id],
                map_memory,
            )
            .optional()?
            .ok_or("accepted proposal memory is forgotten or superseded")?;
        Ok(memory)
    }

    pub fn reject_proposal(&self, proposal_id: &str, expected_digest: &str) -> McResult<()> {
        let now_iso = crate::utc_now();
        let row: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT review_digest, status FROM consolidation_proposal WHERE proposal_id=?",
                [proposal_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (stored_digest, status) = row.ok_or("consolidation proposal not found")?;
        if status != 0 {
            return Err("consolidation proposal is no longer pending".into());
        }
        if stored_digest != expected_digest {
            return Err("consolidation review_digest mismatch".into());
        }
        self.conn.execute(
            "UPDATE consolidation_proposal SET status=2, updated_at=? WHERE proposal_id=?",
            params![now_iso, proposal_id],
        )?;
        Ok(())
    }

    pub fn stats(&self) -> McResult<VaultStats> {
        let now_iso = crate::utc_now();
        let curated_active: i64 = self.conn.query_row(
            "SELECT count(*) FROM memories WHERE scope=? AND status=0",
            [&self.scope],
            |r| r.get(0),
        )?;
        let curated_pinned: i64 = self.conn.query_row(
            "SELECT count(*) FROM memories WHERE scope=? AND status=0 AND pinned=1",
            [&self.scope],
            |r| r.get(0),
        )?;
        let visible_policy = "NOT EXISTS (
            SELECT 1 FROM chat_policy cp
            WHERE cp.client=capture_events.client
              AND cp.chat_id=capture_events.chat_id AND cp.excluded=1
        )";
        let captured_events: i64 = self.conn.query_row(
            &format!("SELECT count(*) FROM capture_events WHERE visible=1 AND {visible_policy}"),
            [],
            |r| r.get(0),
        )?;
        let captured_chats: i64 = self.conn.query_row(
            &format!("SELECT count(*) FROM (SELECT client,chat_id FROM capture_events WHERE visible=1 AND {visible_policy} GROUP BY client,chat_id)"),
            [],
            |r| r.get(0),
        )?;
        let excluded_retained_events: i64 = self.conn.query_row(
            "SELECT count(*) FROM capture_events ce JOIN chat_policy cp
             ON cp.client=ce.client AND cp.chat_id=ce.chat_id
             WHERE ce.visible=1 AND cp.excluded=1",
            [],
            |r| r.get(0),
        )?;
        let excluded_retained_chats: i64 = self.conn.query_row(
            "SELECT count(*) FROM chat_policy cp WHERE cp.excluded=1
             AND EXISTS (SELECT 1 FROM capture_events ce
                         WHERE ce.client=cp.client AND ce.chat_id=cp.chat_id AND ce.visible=1)",
            [],
            |r| r.get(0),
        )?;
        let pending_proposals: i64 = self.conn.query_row(
            "SELECT count(*) FROM consolidation_proposal WHERE status=0 AND expires_at>?",
            [&now_iso],
            |r| r.get(0),
        )?;
        let accepted_proposals: i64 = self.conn.query_row(
            "SELECT count(*) FROM consolidation_proposal WHERE status=1",
            [],
            |r| r.get(0),
        )?;
        let rejected_proposals: i64 = self.conn.query_row(
            "SELECT count(*) FROM consolidation_proposal WHERE status=2",
            [],
            |r| r.get(0),
        )?;
        let vector_rows: i64 =
            self.conn
                .query_row("SELECT count(*) FROM memory_vectors", [], |r| r.get(0))?;
        let db_bytes = file_size(&self.db_path)
            + file_size(&PathBuf::from(format!("{}-wal", self.db_path.display())));
        let backup_bytes = dir_size(&self.dir.join("backups"));
        Ok(VaultStats {
            scope: self.scope.clone(),
            curated_active,
            curated_pinned,
            captured_events,
            captured_chats,
            excluded_retained_events,
            excluded_retained_chats,
            pending_proposals,
            accepted_proposals,
            rejected_proposals,
            vector_rows,
            db_bytes,
            backup_bytes,
            encrypted: cfg!(feature = "sqlcipher"),
        })
    }

    pub fn checkpoint_wal(&self) -> McResult<()> {
        let (busy, frames, checkpointed): (i64, i64, i64) =
            self.conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
        if busy != 0 || (frames >= 0 && checkpointed < frames) {
            return Err(format!(
                "vault WAL checkpoint incomplete (busy={busy}, frames={frames}, checkpointed={checkpointed})"
            )
            .into());
        }
        Ok(())
    }
}

struct EncryptedSnapshotFile(PathBuf);

impl EncryptedSnapshotFile {
    fn create(path: PathBuf) -> McResult<Self> {
        // The vault directory has a protected DACL. Create the empty path exclusively
        // to avoid following an existing file or racing another snapshot.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        Ok(Self(path))
    }
}

impl Drop for EncryptedSnapshotFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(format!("{}-wal", self.0.display()));
        let _ = fs::remove_file(format!("{}-shm", self.0.display()));
    }
}

fn retry_sqlite_busy<T>(
    operation: &str,
    mut action: impl FnMut() -> rusqlite::Result<T>,
) -> McResult<T> {
    const BUSY_RETRY_LIMIT: StdDuration = StdDuration::from_secs(10);
    const BUSY_RETRY_INTERVAL: StdDuration = StdDuration::from_millis(25);
    let started = Instant::now();
    loop {
        match action() {
            Ok(value) => return Ok(value),
            Err(error) if is_sqlite_busy(&error) && started.elapsed() < BUSY_RETRY_LIMIT => {
                thread::sleep(BUSY_RETRY_INTERVAL.min(BUSY_RETRY_LIMIT - started.elapsed()));
            }
            Err(error) if is_sqlite_busy(&error) => {
                return Err(format!(
                    "timed out after {BUSY_RETRY_LIMIT:?} while trying to {operation}: {error}"
                )
                .into());
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn is_sqlite_busy(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(failure, _)
            if matches!(failure.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

fn ensure_column(conn: &Connection, table: &str, column: &str, definition: &str) -> McResult<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let columns = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !columns.iter().any(|name| name == column) {
        conn.execute_batch(&format!(
            "ALTER TABLE {table} ADD COLUMN {column} {definition}"
        ))?;
    }
    Ok(())
}

fn candidate_identity(event_id: &str, kind: &str, subject: &str, summary: &str) -> String {
    let norm = |s: &str| {
        s.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    sha256_str(&format!(
        "{event_id}\0{}\0{}\0{}",
        norm(kind),
        norm(subject),
        norm(summary)
    ))
}

fn apply_sqlcipher_key(conn: &Connection, raw_key: &[u8]) -> McResult<()> {
    #[cfg(feature = "sqlcipher")]
    {
        if raw_key.len() != 32 {
            return Err("expected 256-bit SQLCipher vault key".into());
        }
        conn.execute_batch("PRAGMA cipher_log_level=ERROR;")?;
        let ver: Option<String> = conn
            .query_row("PRAGMA cipher_version", [], |r| r.get(0))
            .optional()?;
        if ver.as_deref().unwrap_or("").is_empty() {
            return Err("SQLCipher encryption unavailable in current build".into());
        }
        let key_hex = Zeroizing::new(hex::encode(raw_key));
        let sql = Zeroizing::new(format!("PRAGMA key=\"x'{}'\";", key_hex.as_str()));
        conn.execute_batch(sql.as_str())?;
        conn.execute_batch("PRAGMA cipher_memory_security=ON; PRAGMA temp_store=MEMORY;")?;
    }
    #[cfg(not(feature = "sqlcipher"))]
    {
        let _ = (conn, raw_key);
    }
    Ok(())
}

fn compute_review_digest(
    vault_id: &str,
    scope: &str,
    proposal_id: &str,
    subject: &str,
    summary: &str,
    source_event_id: &str,
) -> String {
    sha256_str(&format!(
        "{vault_id}\0{scope}\0{proposal_id}\0{subject}\0{summary}\0{source_event_id}"
    ))
}

pub(crate) fn map_memory(r: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryRecord> {
    let st: i64 = r.get(7)?;
    Ok(MemoryRecord {
        memory_id: r.get(0)?,
        kind: r.get(1)?,
        subject: r.get(2)?,
        summary: r.get(3)?,
        keywords: r.get(4)?,
        pinned: r.get::<_, i64>(5)? != 0,
        source: r.get(6)?,
        status: match st {
            0 => "active",
            1 => "forgotten",
            2 => "superseded",
            _ => "inactive",
        }
        .to_owned(),
        created_at: r.get(8)?,
        updated_at: r.get(9)?,
    })
}

fn map_proposal(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProposalRecord> {
    let st: i64 = r.get(12)?;
    let label = match st {
        0 => "pending",
        1 => "accepted",
        2 => "rejected",
        4 => "excluded",
        _ => "expired",
    };
    Ok(ProposalRecord {
        proposal_id: r.get(0)?,
        chat_id: r.get(1)?,
        client: r.get(2)?,
        source_event_id: r.get(3)?,
        kind: r.get(4)?,
        subject: r.get(5)?,
        summary: r.get(6)?,
        keywords: r.get(7)?,
        observed_at: r.get(8)?,
        created_at: r.get(9)?,
        expires_at: r.get(10)?,
        review_digest: r.get(11)?,
        status: label.to_owned(),
    })
}

fn gzip_compress(bytes: &[u8]) -> McResult<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(bytes)?;
    Ok(enc.finish()?)
}

fn decode_body(gz: Option<&[u8]>, plain: Option<&str>) -> McResult<String> {
    if let Some(p) = plain {
        return Ok(p.to_owned());
    }
    if let Some(bytes) = gz {
        let mut dec = GzDecoder::new(bytes).take(65_537);
        let mut out = String::new();
        dec.read_to_string(&mut out)?;
        if out.len() > 65_536 {
            return Err("captured message exceeds the decoded size limit".into());
        }
        return Ok(out);
    }
    Ok(String::new())
}

fn release_number(candidate: &str) -> bool {
    let mut parts = candidate.split('.');
    (0..3).all(|_| {
        parts
            .next()
            .is_some_and(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    }) && parts.next().is_none()
}

fn targeted_identifier_query(query: &str) -> Option<String> {
    let chars: Vec<char> = query.chars().collect();
    let mut identifiers = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && identifier_syntax_char(chars[i]) {
            i += 1;
        }
        let candidate: String = chars[start..i]
            .iter()
            .collect::<String>()
            .trim_end_matches(['.', '-', '_', '/'])
            .to_owned();
        if candidate.chars().count() >= 4
            && (candidate.chars().any(char::is_alphabetic) || release_number(&candidate))
            && candidate.chars().any(char::is_numeric)
            && !(candidate.len() >= 32 && candidate.chars().all(|c| c.is_ascii_hexdigit()))
        {
            identifiers.push(candidate);
        }
    }
    if identifiers.len() != 1 {
        return None;
    }
    let identifier = identifiers.pop()?;
    let identifier = match identifier.strip_prefix(['v', 'V']) {
        Some(number) if release_number(number) => number.to_owned(),
        _ => identifier,
    };

    let words: Vec<String> = query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect();
    let exploratory = [
        "compare",
        "comparison",
        "versus",
        "vs",
        "difference",
        "differences",
        "explore",
        "overview",
        "summarise",
        "summarize",
        "explain",
        "analyse",
        "analyze",
        "review",
    ];
    if words
        .iter()
        .any(|word| exploratory.contains(&word.as_str()))
    {
        return None;
    }

    let first_word = words.first().map(String::as_str)?;
    let direct_question_or_lookup = [
        "what", "who", "which", "when", "where", "why", "how", "is", "are", "does", "do", "did",
        "can", "could", "would", "will", "tell", "show", "find", "lookup", "look", "search", "get",
        "status",
    ]
    .contains(&first_word);
    let query_without_terminal_punctuation = query
        .trim()
        .trim_end_matches(['.', '?', '!', ',', ';', ':'])
        .trim();
    let identifier_only = query_without_terminal_punctuation.eq_ignore_ascii_case(&identifier);
    (direct_question_or_lookup || identifier_only || release_number(&identifier))
        .then_some(identifier)
}

fn identifier_fts_phrase(identifier: &str) -> String {
    let terms: Vec<String> = identifier
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| format!("\"{s}\""))
        .collect();
    if release_number(identifier) {
        format!("{0} OR \"v{identifier}\"", terms.join(" + "))
    } else {
        terms.join(" + ")
    }
}

fn contains_whole_identifier(text: &str, identifier: &str) -> bool {
    let lower = text.to_lowercase();
    let needle = identifier.to_lowercase();
    if release_number(identifier) && contains_whole_identifier(&lower, &format!("v{needle}")) {
        return true;
    }
    lower.match_indices(&needle).any(|(start, _)| {
        let end = start + needle.len();
        let before = lower[..start].chars().next_back();
        let after = lower[end..].chars().next();
        let before_ok = !before.is_some_and(|ch| identifier_continuation(&lower, start, ch, false));
        let after_ok = !after.is_some_and(|ch| identifier_continuation(&lower, end, ch, true));
        before_ok && after_ok
    })
}

fn identifier_syntax_char(c: char) -> bool {
    c.is_alphanumeric() || "-_./".contains(c)
}

fn identifier_continuation(text: &str, index: usize, ch: char, after: bool) -> bool {
    if ch.is_alphanumeric() || "-_/".contains(ch) {
        return true;
    }
    if ch != '.' {
        return false;
    }
    let adjacent_alphanumeric = if after {
        text[index + ch.len_utf8()..].chars().next()
    } else {
        text[..index - ch.len_utf8()].chars().next_back()
    };
    adjacent_alphanumeric.is_some_and(char::is_alphanumeric)
}

fn file_size(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn dir_size(path: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(path) else {
        return 0;
    };
    rd.filter_map(|e| e.ok())
        .map(|e| e.metadata().map(|m| m.len()).unwrap_or(0))
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targeted_identifier_query_classifies_intent_and_identifier_boundaries() {
        assert_eq!(
            targeted_identifier_query("MemoryCore 3.1.0"),
            Some("3.1.0".into())
        );
        assert_eq!(targeted_identifier_query("compare 3.1.0 and 3.2.0"), None);
        assert!(!contains_whole_identifier("13.1.0", "3.1.0"));
        assert!(contains_whole_identifier("MemoryCore v3.1.0", "3.1.0"));
        assert!(!contains_whole_identifier("dev3.1.0", "3.1.0"));
        assert_eq!(
            targeted_identifier_query("MemoryCore v3.1.0"),
            Some("3.1.0".into())
        );
        assert_eq!(
            targeted_identifier_query("find AB-123.4"),
            Some("AB-123.4".into())
        );
        assert_eq!(
            targeted_identifier_query("where is ticket7?"),
            Some("ticket7".into())
        );
        assert_eq!(
            targeted_identifier_query("AB-123.4"),
            Some("AB-123.4".into())
        );
        assert_eq!(
            targeted_identifier_query("AB-123.4."),
            Some("AB-123.4".into())
        );
        assert_eq!(
            targeted_identifier_query("What is the assigned owner for reference AB-123.4?"),
            Some("AB-123.4".into())
        );
        assert_eq!(
            targeted_identifier_query("search 0123456789abcdef0123456789abcdef"),
            None
        );
        assert_eq!(
            targeted_identifier_query("tell me about AB12 and XY34"),
            None
        );
        assert_eq!(
            targeted_identifier_query("Compare the records associated with AB12"),
            None
        );
        assert_eq!(targeted_identifier_query("AB12 happened yesterday"), None);
        assert!(contains_whole_identifier("Ref ab-123.4!", "AB-123.4"));
        assert!(contains_whole_identifier("Ref AB-123.4.", "AB-123.4"));
        assert!(!contains_whole_identifier("Ref XAB-123.4Y!", "AB-123.4"));
        assert!(!contains_whole_identifier("Ref AB-123.40!", "AB-123.4"));
        assert!(!contains_whole_identifier("Ref AB-123.4.extra", "AB-123.4"));
    }

    #[test]
    fn exact_identifier_lookup_is_shared_by_curated_and_captured_search() {
        let tmp = std::env::temp_dir().join(format!(
            "mc_exact_id_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let mut vault = Vault::open(tmp.clone(), "project:test".into()).unwrap();
        let record = vault
            .save_memory(
                "semantic",
                "Record AB-123",
                "Owner: Casey. Release v3.1.0.",
                "ticket",
                false,
                "curated",
                None,
                0,
            )
            .unwrap();
        assert_eq!(
            vault
                .recall_curated("who owns AB-123?", 5, None)
                .unwrap()
                .0
                .iter()
                .map(|r| r.memory_id.as_str())
                .collect::<Vec<_>>(),
            vec![record.memory_id.as_str()]
        );
        assert!(
            vault
                .recall_curated("who owns ZZ-999?", 5, None)
                .unwrap()
                .0
                .is_empty()
        );
        assert_eq!(
            vault
                .recall_curated("Release 3.1.0", 5, None)
                .unwrap()
                .0
                .len(),
            1
        );
        let event = sha256_str("exact-id-event");
        vault
            .append_capture_batch(
                "s",
                "c",
                "codex",
                "fp",
                1,
                &[(
                    event,
                    "user".into(),
                    crate::utc_now(),
                    "AB-123 belongs to Casey".into(),
                    false,
                )],
            )
            .unwrap();
        assert_eq!(
            vault.search_captured("find AB-123", 5, 100).unwrap().len(),
            1
        );
        assert!(
            vault
                .search_captured("find ZZ-999", 5, 100)
                .unwrap()
                .is_empty()
        );
        let _ = fs::remove_dir_all(tmp);
    }

    #[test]
    fn existing_vault_rejects_a_different_project_binding() {
        let root = std::env::temp_dir().join(format!("mc-scope-{}", uuid::Uuid::new_v4()));
        let first = Vault::open(root.clone(), "project:one".into()).unwrap();
        let identity = first.vault_id().unwrap();
        drop(first);
        assert!(Vault::open(root.clone(), "project:two".into()).is_err());
        let original = Vault::open(root.clone(), "project:one".into()).unwrap();
        assert_eq!(identity, original.vault_id().unwrap());
        drop(original);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tool_metadata_blocks_external_consolidation_and_capture_index_errors_roll_back() {
        let root = std::env::temp_dir().join(format!("mc-cursor-{}", uuid::Uuid::new_v4()));
        let mut vault = Vault::open(root.clone(), "project:test".into()).unwrap();
        let timestamp = "2026-01-02T10:00:00+10:30";
        let rows = [
            (
                "user-event".into(),
                "user".into(),
                timestamp.into(),
                "Synthetic prompt".into(),
                false,
            ),
            (
                "tool-event".into(),
                "tool_meta".into(),
                timestamp.into(),
                "tool:web_search".into(),
                true,
            ),
        ];
        vault
            .append_capture_batch("s", "chat", "codex", "fp", 15, &rows)
            .unwrap();
        let epoch = timestamp.parse::<Timestamp>().unwrap().as_second() as f64 + 86_401.0;
        let idle = vault.idle_chats(MIN_IDLE_SECONDS, epoch, 5).unwrap();
        assert_eq!(idle.len(), 1);
        assert_eq!(idle[0].turn_count, 1);
        assert!(idle[0].external_context);
        assert!(
            vault
                .eligible_idle_chats(MIN_IDLE_SECONDS, epoch, 5, true)
                .unwrap()
                .is_empty()
        );
        vault
            .conn
            .execute_batch(
                "CREATE TEMP TABLE capture_fts(event_id TEXT, text TEXT CHECK(text IS NULL))",
            )
            .unwrap();
        let next = (
            "next".into(),
            "user".into(),
            timestamp.into(),
            "Next prompt".into(),
            false,
        );
        assert!(
            vault
                .append_capture_batch("s", "chat", "codex", "fp", 42, &[next])
                .is_err()
        );
        assert_eq!(vault.stream_offset("s").unwrap().unwrap().1, 15);
        assert!(vault.read_captured_event("next").unwrap().is_none());
        vault
            .append_capture_batch("s", "new-chat", "codex", "new-fp", 4, &[])
            .unwrap();
        assert_eq!(
            vault.stream_offset("s").unwrap(),
            Some(("new-fp".into(), 4))
        );
        drop(vault);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn encrypted_vault_save_recall_proposals_and_rolling_backups() {
        let tmp =
            std::env::temp_dir().join(format!("mc_v2_test_{}", uuid::Uuid::new_v4().simple()));
        let mut vault = Vault::open(tmp.clone(), "project:test".into()).unwrap();
        assert!(vault.verify().unwrap());

        let mut eng = SemanticEngine::new(tmp.join("models"), tmp.join("bin"));
        let saved = vault
            .save_memory(
                "semantic",
                "Zero token tax CLI",
                "Use compiled static markdown briefs and mc recall CLI to eliminate idle MCP schema overhead.",
                "tokens cli brief",
                true,
                "curated",
                Some(&mut eng),
                2,
            )
            .unwrap();
        assert!(saved.pinned);

        // Wrong key / plaintext rejection test when sqlcipher feature is active
        #[cfg(feature = "sqlcipher")]
        {
            let plain_bytes = fs::read(&vault.db_path).unwrap();
            assert!(!plain_bytes.starts_with(b"SQLite format 3\0"));
        }

        let (hits, mode, traces) = vault
            .recall_curated_with_trace("eliminate idle MCP schema overhead", 5, Some(&mut eng))
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].memory_id, saved.memory_id);
        assert!(mode.starts_with("hybrid_turbovec(deterministic-subword)"));
        let trace = traces
            .get(&saved.memory_id)
            .expect("recall trace for result");
        assert!(trace.lexical_rank.is_some());
        assert!(trace.semantic_rank.is_some());
        assert!(trace.semantic_similarity.is_some());
        assert!(trace.combined_score > 0.0);

        // Capture + 24h consolidation gate
        let t0 = "2026-11-20T00:00:00Z";
        let t0_epoch = t0.parse::<Timestamp>().unwrap().as_second() as f64;
        let ev_id = sha256_str("ev-1");
        let n = vault
            .append_capture_batch(
                "stream-1",
                "chat-1",
                "codex",
                "fp-1",
                100,
                &[(
                    ev_id.clone(),
                    "user".into(),
                    t0.into(),
                    "Decision: Keep everything in C:\\MemoryCore.".into(),
                    false,
                )],
            )
            .unwrap();
        assert_eq!(n, 1);

        let cand = CandidateItem {
            source_event_id: ev_id,
            kind: "semantic".into(),
            subject: "Decision: Single central hub".into(),
            summary: "Store all MemoryCore v2 vaults, models, and config inside C:\\MemoryCore."
                .into(),
            keywords: "memorycore central hub".into(),
            observed_at: t0.into(),
        };
        // 23h59m59s -> rejected
        let early = vault
            .propose_consolidation(
                "chat-1",
                "codex",
                1,
                t0,
                false,
                true,
                80.0,
                t0_epoch + 86399.0,
                std::slice::from_ref(&cand),
            )
            .unwrap();
        assert!(!early.eligible);
        assert_eq!(early.reason, "chat_not_idle_long_enough");

        // Low quota (24.9%) -> rejected
        let low_q = vault
            .propose_consolidation(
                "chat-1",
                "codex",
                1,
                t0,
                false,
                true,
                24.9,
                t0_epoch + 86400.0,
                std::slice::from_ref(&cand),
            )
            .unwrap();
        assert!(!low_q.eligible);
        assert_eq!(low_q.reason, "quota_below_threshold");

        // External context -> rejected
        let ext = vault
            .propose_consolidation(
                "chat-1",
                "codex",
                1,
                t0,
                true,
                true,
                80.0,
                t0_epoch + 86400.0,
                std::slice::from_ref(&cand),
            )
            .unwrap();
        assert!(!ext.eligible);
        assert_eq!(ext.reason, "external_context_excluded");

        // Exact 24h + 25% quota -> accepted into pending review queue
        let ok = vault
            .propose_consolidation(
                "chat-1",
                "codex",
                1,
                t0,
                false,
                true,
                25.0,
                t0_epoch + 86400.0,
                &[cand],
            )
            .unwrap();
        assert!(ok.eligible);
        assert_eq!(ok.created, 1);

        let pending = vault.list_proposals("pending", 10).unwrap();
        assert_eq!(pending.len(), 1);
        let active_before_accept = vault.list_memories(10, 0).unwrap().len();
        assert!(
            vault
                .accept_proposal(
                    &pending[0].proposal_id,
                    &"0".repeat(64),
                    false,
                    Some(&mut eng),
                    2
                )
                .is_err()
        );
        let promoted = vault
            .accept_proposal(
                &pending[0].proposal_id,
                &pending[0].review_digest,
                false,
                Some(&mut eng),
                2,
            )
            .unwrap();
        assert_eq!(promoted.subject, "Decision: Single central hub");
        let retried = vault
            .accept_proposal(
                &pending[0].proposal_id,
                &pending[0].review_digest,
                false,
                Some(&mut eng),
                2,
            )
            .unwrap();
        assert_eq!(retried.memory_id, promoted.memory_id);
        assert_eq!(
            vault.list_memories(10, 0).unwrap().len(),
            active_before_accept + 1
        );
        assert_eq!(
            vault
                .list_memories(10, 0)
                .unwrap()
                .iter()
                .filter(|memory| memory.memory_id == promoted.memory_id)
                .count(),
            1
        );
        let provenance = vault
            .inspect_memory(&promoted.memory_id[..8], &tmp, false)
            .unwrap();
        assert_eq!(
            provenance.proposal_ids,
            vec![pending[0].proposal_id.clone()]
        );
        assert_eq!(
            provenance.evidence[0].current_status,
            "captured_event_available"
        );
        assert!(
            vault
                .accept_proposal(
                    &pending[0].proposal_id,
                    &"1".repeat(64),
                    false,
                    Some(&mut eng),
                    2
                )
                .is_err()
        );

        drop(vault);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn idle_chat_consolidation_checkpoints_exact_pages_without_losing_later_turns() {
        let tmp =
            std::env::temp_dir().join(format!("mc_v2_pages_{}", uuid::Uuid::new_v4().simple()));
        let mut vault = Vault::open(tmp.clone(), "project:pages".into()).unwrap();
        let observed_at = "2026-11-20T00:00:00Z";
        let events: Vec<_> = (0..45)
            .map(|index| {
                (
                    sha256_str(&format!("page-event-{index}")),
                    "user".to_owned(),
                    observed_at.to_owned(),
                    format!(
                        "Decision: preserve sample item number {index:02} with its verified source."
                    ),
                    false,
                )
            })
            .collect();

        assert_eq!(
            vault
                .append_capture_batch(
                    "page-stream",
                    "page-chat",
                    "codex",
                    "page-fingerprint",
                    450,
                    &events
                )
                .unwrap(),
            45
        );

        let first_page = vault.chat_turns("codex", "page-chat", 0, 40).unwrap();
        assert_eq!(first_page.len(), 40);
        let first_watermark = first_page.last().unwrap().pk;
        let first_candidate = CandidateItem {
            source_event_id: first_page[0].event_id.clone(),
            kind: "semantic".into(),
            subject: "Page one reviewed decision".into(),
            summary: first_page[0].text.clone(),
            keywords: "page one".into(),
            observed_at: observed_at.into(),
        };
        let now = observed_at.parse::<Timestamp>().unwrap().as_second() as f64 + 86_400.0;
        let first_result = vault
            .propose_consolidation(
                "page-chat",
                "codex",
                first_watermark,
                observed_at,
                false,
                true,
                80.0,
                now,
                &[first_candidate],
            )
            .unwrap();
        assert_eq!(first_result.created, 1);
        assert_eq!(
            vault.consolidation_watermarks().unwrap()[&("codex".into(), "page-chat".into())],
            first_watermark
        );

        drop(vault);
        let mut vault = Vault::open(tmp.clone(), "project:pages".into()).unwrap();
        assert_eq!(
            vault.consolidation_watermarks().unwrap()[&("codex".into(), "page-chat".into())],
            first_watermark
        );
        let second_page = vault
            .chat_turns("codex", "page-chat", first_watermark, 40)
            .unwrap();
        assert_eq!(second_page.len(), 5);
        let second_watermark = second_page.last().unwrap().pk;
        let second_candidate = CandidateItem {
            source_event_id: second_page[0].event_id.clone(),
            kind: "semantic".into(),
            subject: "Page two reviewed decision".into(),
            summary: second_page[0].text.clone(),
            keywords: "page two".into(),
            observed_at: observed_at.into(),
        };
        let second_result = vault
            .propose_consolidation(
                "page-chat",
                "codex",
                second_watermark,
                observed_at,
                false,
                true,
                80.0,
                now,
                &[second_candidate],
            )
            .unwrap();
        assert_eq!(second_result.created, 1);
        assert_eq!(
            vault.consolidation_watermarks().unwrap()[&("codex".into(), "page-chat".into())],
            second_watermark
        );
        assert_eq!(vault.list_proposals("pending", 10).unwrap().len(), 2);

        drop(vault);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn consolidation_watermarks_and_turn_pages_are_scoped_to_client_and_chat() {
        let tmp =
            std::env::temp_dir().join(format!("mc_v2_clients_{}", uuid::Uuid::new_v4().simple()));
        let mut vault = Vault::open(tmp.clone(), "project:clients".into()).unwrap();
        let observed_at = "2026-11-20T00:00:00Z";
        let codex_id = sha256_str("codex-shared-chat-event");
        let claude_id = sha256_str("claude-shared-chat-event");
        vault
            .append_capture_batch(
                "codex-stream",
                "shared-chat",
                "codex",
                "codex-fingerprint",
                100,
                &[(
                    codex_id.clone(),
                    "user".into(),
                    observed_at.into(),
                    "Decision: codex host selected blue sample profile.".into(),
                    false,
                )],
            )
            .unwrap();
        vault
            .append_capture_batch(
                "claude-stream",
                "shared-chat",
                "claude",
                "claude-fingerprint",
                100,
                &[(
                    claude_id.clone(),
                    "user".into(),
                    observed_at.into(),
                    "Decision: claude host selected green sample profile.".into(),
                    false,
                )],
            )
            .unwrap();
        vault
            .append_capture_batch(
                "legacy-codex-stream",
                "legacy-chat",
                "codex",
                "legacy-fingerprint",
                100,
                &[(
                    sha256_str("legacy-codex-event"),
                    "user".into(),
                    observed_at.into(),
                    "Legacy reviewed turn.".into(),
                    false,
                )],
            )
            .unwrap();
        vault.append_capture_batch(
            "upgrade-stream", "upgrade-chat", "codex", "upgrade-fingerprint", 100,
            &[(sha256_str("over-40-upgrade-event"), "user".into(), observed_at.into(),
                "Decision: replay the legacy turn because its previous bounded pass may have skipped later candidates.".into(), false)],
        ).unwrap();
        let codex_page = vault.chat_turns("codex", "shared-chat", 0, 40).unwrap();
        let claude_page = vault.chat_turns("claude", "shared-chat", 0, 40).unwrap();
        let legacy_page = vault.chat_turns("codex", "legacy-chat", 0, 40).unwrap();
        let upgrade_page = vault.chat_turns("codex", "upgrade-chat", 0, 40).unwrap();
        assert_eq!(codex_page.len(), 1);
        assert_eq!(claude_page.len(), 1);
        assert_eq!(codex_page[0].event_id, codex_id);
        assert_eq!(claude_page[0].event_id, claude_id);

        vault
            .conn
            .execute(
                "INSERT INTO consolidation_chat(chat_id,last_pk,last_activity_at,consolidated_at) VALUES(?,?,?,?)",
                params!["shared-chat", codex_page[0].pk, observed_at, observed_at],
            )
            .unwrap();
        vault
            .conn
            .execute(
                "INSERT INTO consolidation_chat(chat_id,last_pk,last_activity_at,consolidated_at) VALUES(?,?,?,?)",
                params!["legacy-chat", legacy_page[0].pk, observed_at, observed_at],
            )
            .unwrap();
        vault.conn.execute(
            "INSERT INTO consolidation_chat(chat_id,last_pk,last_activity_at,consolidated_at) VALUES(?,?,?,?)",
            params!["upgrade-chat", upgrade_page[0].pk, observed_at, observed_at],
        ).unwrap();
        let newer_watermark = legacy_page[0].pk + 9;
        vault.conn.execute(
            "INSERT INTO consolidation_chat_v2(client,chat_id,last_pk,last_activity_at,consolidated_at) VALUES(?,?,?,?,?)",
            params!["codex", "legacy-chat", newer_watermark, observed_at, observed_at],
        ).unwrap();
        vault.migrate_legacy_consolidation_watermarks().unwrap();
        vault.migrate_legacy_consolidation_watermarks().unwrap();
        let migrated = vault.consolidation_watermarks().unwrap();
        assert_eq!(
            migrated[&("codex".into(), "legacy-chat".into())],
            newer_watermark
        );
        assert_eq!(
            migrated[&("codex".into(), "upgrade-chat".into())],
            0,
            "legacy progress cannot prove every turn in the last 40-turn batch was processed"
        );
        assert!(!migrated.contains_key(&("codex".into(), "shared-chat".into())));
        assert!(!migrated.contains_key(&("claude".into(), "shared-chat".into())));

        let now = observed_at.parse::<Timestamp>().unwrap().as_second() as f64 + 86_400.0;
        let mut idle_shared: Vec<_> = vault
            .idle_chats(86_400, now, 10)
            .unwrap()
            .into_iter()
            .filter(|chat| chat.chat_id == "shared-chat")
            .map(|chat| chat.client)
            .collect();
        idle_shared.sort();
        assert_eq!(idle_shared, vec!["claude", "codex"]);
        for (client, turn, subject) in [
            ("codex", &codex_page[0], "Codex host sample decision"),
            ("claude", &claude_page[0], "Claude host sample decision"),
        ] {
            let candidate = CandidateItem {
                source_event_id: turn.event_id.clone(),
                kind: "semantic".into(),
                subject: subject.into(),
                summary: turn.text.clone(),
                keywords: client.into(),
                observed_at: observed_at.into(),
            };
            let receipt = vault
                .propose_consolidation(
                    "shared-chat",
                    client,
                    turn.pk,
                    observed_at,
                    false,
                    true,
                    80.0,
                    now,
                    std::slice::from_ref(&candidate),
                )
                .unwrap();
            assert_eq!(receipt.created, 1);
            if client == "codex" {
                let proposal_id = receipt.proposal_ids[0].clone();
                let proposal = vault
                    .list_proposals("pending", 10)
                    .unwrap()
                    .into_iter()
                    .find(|p| p.proposal_id == proposal_id)
                    .unwrap();
                vault
                    .reject_proposal(&proposal_id, &proposal.review_digest)
                    .unwrap();
                let replay = vault
                    .propose_consolidation(
                        "shared-chat",
                        client,
                        turn.pk,
                        observed_at,
                        false,
                        true,
                        80.0,
                        now,
                        &[candidate],
                    )
                    .unwrap();
                assert_eq!(replay.created, 0);
                assert_eq!(replay.skipped, 1);
                let distinct_candidates: Vec<_> = (0..8).map(|n| CandidateItem {
                    source_event_id: turn.event_id.clone(),
                    kind: "semantic".into(),
                    subject: format!("Separate reviewed line {n} from the same captured turn"),
                    summary: format!("This distinct synthetic candidate line {n} remains individually reviewable."),
                    keywords: "separate line".into(),
                    observed_at: observed_at.into(),
                }).collect();
                let many = vault
                    .propose_consolidation(
                        "shared-chat",
                        client,
                        turn.pk,
                        observed_at,
                        false,
                        true,
                        80.0,
                        now,
                        &distinct_candidates,
                    )
                    .unwrap();
                assert_eq!(many.created, 8);
                let replay_many = vault
                    .propose_consolidation(
                        "shared-chat",
                        client,
                        turn.pk,
                        observed_at,
                        false,
                        true,
                        80.0,
                        now,
                        &distinct_candidates,
                    )
                    .unwrap();
                assert_eq!(replay_many.created, 0);
                assert_eq!(replay_many.skipped, 8);
            }
        }

        let watermarks = vault.consolidation_watermarks().unwrap();
        assert_eq!(
            watermarks[&("codex".into(), "shared-chat".into())],
            codex_page[0].pk
        );
        assert_eq!(
            watermarks[&("claude".into(), "shared-chat".into())],
            claude_page[0].pk
        );
        assert_eq!(
            watermarks[&("codex".into(), "legacy-chat".into())],
            newer_watermark
        );
        assert_eq!(vault.list_proposals("pending", 10).unwrap().len(), 9);
        assert_eq!(vault.list_proposals("rejected", 10).unwrap().len(), 1);

        drop(vault);
        let _ = fs::remove_dir_all(&tmp);
    }
}

fn load_or_create_protected_key(key_path: &Path, db_path: &Path) -> McResult<Zeroizing<Vec<u8>>> {
    let parent = key_path
        .parent()
        .ok_or("vault key path has no parent directory")?;
    for _ in 0..8 {
        if let Some(key) = read_protected_key_if_present(key_path)? {
            return Ok(key);
        }

        if db_path.exists() {
            if let Some(key) = read_protected_key_if_present(key_path)? {
                return Ok(key);
            }
            return Err(
                "vault database exists without its protected key; refusing to reinitialise".into(),
            );
        }

        let raw_key = Zeroizing::new(random_key().to_vec());
        let protected = protect_local_key(raw_key.as_slice())?;
        let staged_path = parent.join(format!(".key-{}.tmp", uuid::Uuid::new_v4().simple()));
        let staged = StagedVaultKey::create(staged_path)?;
        {
            let mut file = fs::OpenOptions::new().write(true).open(&staged.0)?;
            file.write_all(&protected)?;
            file.sync_all()?;
        }

        match fs::hard_link(&staged.0, key_path) {
            Ok(()) => return Ok(raw_key),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err("vault key creation changed repeatedly; retry opening the vault".into())
}

fn read_protected_key_if_present(key_path: &Path) -> McResult<Option<Zeroizing<Vec<u8>>>> {
    match fs::read(key_path) {
        Ok(blob) => Ok(Some(unprotect_local_key(&blob)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

struct StagedVaultKey(PathBuf);

impl StagedVaultKey {
    fn create(path: PathBuf) -> McResult<Self> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        Ok(Self(path))
    }
}

impl Drop for StagedVaultKey {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn encrypted_online_snapshot_stays_consistent_during_wal_writes() {
        let tmp = std::env::temp_dir().join(format!(
            "mc_snapshot_race_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let scope = "project:snapshot-race".to_owned();
        let vault = Vault::open(tmp.clone(), scope.clone()).unwrap();
        vault
            .save_memory(
                "semantic",
                "Snapshot baseline",
                "Synthetic baseline record for concurrent snapshot testing.",
                "snapshot",
                false,
                "curated",
                None,
                0,
            )
            .unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let writer_dir = tmp.clone();
        let writer_scope = scope.clone();
        let writer_barrier = Arc::clone(&barrier);
        let writer = thread::spawn(move || {
            let writer = Vault::open(writer_dir, writer_scope).unwrap();
            writer_barrier.wait();
            for index in 0..80 {
                writer
                    .save_memory(
                        "semantic",
                        &format!("Concurrent record {index:03}"),
                        &format!("Synthetic concurrent record number {index:03}."),
                        "snapshot race",
                        false,
                        "curated",
                        None,
                        0,
                    )
                    .unwrap();
                if index % 8 == 0 {
                    thread::sleep(Duration::from_millis(1));
                }
            }
        });

        barrier.wait();
        let key = Zeroizing::new(vault.raw_key_bytes().to_vec());
        let mut previous_count = 1i64;
        for index in 0..18 {
            let bytes = vault.encrypted_snapshot_bytes().unwrap();
            if cfg!(feature = "sqlcipher") {
                assert!(
                    !bytes
                        .windows(b"Concurrent record".len())
                        .any(|window| { window == b"Concurrent record" })
                );
            }
            let snapshot_dir = tmp.join(format!("snapshot-reader-{index}"));
            fs::create_dir_all(&snapshot_dir).unwrap();
            let db_path = snapshot_dir.join("snapshot.sqlite3");
            fs::write(&db_path, bytes).unwrap();
            let snapshot = Vault::open_with_raw_key(
                snapshot_dir,
                scope.clone(),
                db_path,
                tmp.join("unused-key-path"),
                Zeroizing::new(key.to_vec()),
            )
            .unwrap();
            assert!(snapshot.verify().unwrap());
            let count: i64 = snapshot
                .conn
                .query_row(
                    "SELECT count(*) FROM memories WHERE scope=?",
                    [&scope],
                    |row| row.get(0),
                )
                .unwrap();
            assert!((1..=81).contains(&count));
            assert!(count >= previous_count);
            previous_count = count;
            drop(snapshot);
        }

        writer.join().unwrap();
        let bytes = vault.encrypted_snapshot_bytes().unwrap();
        let final_dir = tmp.join("final-snapshot-reader");
        fs::create_dir_all(&final_dir).unwrap();
        let final_db = final_dir.join("snapshot.sqlite3");
        fs::write(&final_db, bytes).unwrap();
        let final_snapshot = Vault::open_with_raw_key(
            final_dir,
            scope.clone(),
            final_db,
            tmp.join("unused-final-key-path"),
            key,
        )
        .unwrap();
        let final_count: i64 = final_snapshot
            .conn
            .query_row(
                "SELECT count(*) FROM memories WHERE scope=?",
                [&scope],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(final_count, 81);
        assert!(
            fs::read_dir(&tmp)
                .unwrap()
                .filter_map(Result::ok)
                .all(|entry| !entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".snapshot-"))
        );
        drop(final_snapshot);
        drop(vault);
        let _ = fs::remove_dir_all(&tmp);
    }
}

#[cfg(test)]
mod vault_open_race_tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;

    #[test]
    fn existing_database_without_a_key_fails_closed_without_rewriting_either_path() {
        let dir =
            std::env::temp_dir().join(format!("mc_missing_key_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("vault.sqlite3");
        let original = b"synthetic pre-existing database marker";
        fs::write(&db_path, original).unwrap();

        let result = Vault::open(dir.clone(), "project:missing-key".into());

        assert!(result.is_err());
        assert_eq!(fs::read(&db_path).unwrap(), original);
        assert!(!dir.join("key.dpapi").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn retry_after_key_publication_before_database_creation_uses_the_published_key() {
        let dir = std::env::temp_dir().join(format!(
            "mc_key_before_database_{}",
            uuid::Uuid::new_v4().simple()
        ));
        harden_private_dir(&dir).unwrap();
        let key_path = dir.join("key.dpapi");
        let db_path = dir.join("vault.sqlite3");

        let first_key = load_or_create_protected_key(&key_path, &db_path).unwrap();
        assert!(key_path.is_file());
        assert!(!db_path.exists());
        drop(first_key);

        let vault = Vault::open(dir.clone(), "project:key-before-database".into()).unwrap();
        vault
            .save_memory(
                "semantic",
                "Retry after protected key creation",
                "A failed first open can retry using the atomically published key.",
                "first open retry",
                false,
                "curated",
                None,
                0,
            )
            .unwrap();
        assert!(vault.verify().unwrap());
        drop(vault);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn simultaneous_first_open_and_writes_share_one_key_and_preserve_all_records() {
        const WRITERS: usize = 12;
        let dir = std::env::temp_dir().join(format!(
            "mc_first_open_race_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let scope = "project:first-open-race".to_owned();
        let barrier = Arc::new(Barrier::new(WRITERS + 1));
        let mut writers = Vec::with_capacity(WRITERS);

        for index in 0..WRITERS {
            let worker_dir = dir.clone();
            let worker_scope = scope.clone();
            let worker_barrier = Arc::clone(&barrier);
            writers.push(thread::spawn(move || {
                worker_barrier.wait();
                let vault = Vault::open(worker_dir, worker_scope.clone()).unwrap();
                let subject = format!("Concurrent first-open record {index:02}");
                let summary =
                    format!("Synthetic first-open decision written by worker {index:02}.");
                let saved = vault
                    .save_memory(
                        "semantic",
                        &subject,
                        &summary,
                        "concurrent first open",
                        false,
                        "curated",
                        None,
                        0,
                    )
                    .unwrap();
                let stored: String = vault
                    .conn
                    .query_row(
                        "SELECT summary FROM memories WHERE scope=? AND memory_id=?",
                        params![worker_scope, saved.memory_id],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(stored, summary);
            }));
        }

        barrier.wait();
        for writer in writers {
            writer.join().unwrap();
        }

        let vault = Vault::open(dir.clone(), scope.clone()).unwrap();
        assert!(vault.verify().unwrap());
        let count: i64 = vault
            .conn
            .query_row(
                "SELECT count(*) FROM memories WHERE scope=?",
                [&scope],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, WRITERS as i64);
        let key_blob = fs::read(&vault.key_path).unwrap();
        assert_eq!(unprotect_local_key(&key_blob).unwrap().len(), 32);
        drop(vault);
        let _ = fs::remove_dir_all(&dir);
    }
}
