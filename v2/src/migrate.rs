//! Full Workstation & Encrypted Vault Migration (`mc backup` -> `.mcpack` -> `mc restore` / `mc reinstall`).
//! Wraps the complete migration archive with Argon2id + AES-256-GCM. Version 3 authenticates the
//! manifest, vault keys, project map, instructions, workstation files, and optional models together.
//! Version 2 remains importable for existing migration packs.
use crate::McResult;
use crate::adapters::sync_global_adapters;
use crate::brief::compile_all_briefs;
use crate::crypto::{
    SALT_LEN, atomic_write, derive_migration_key, open_aead, protect_local_key, random_bytes,
    seal_aead, sha256_bytes, unprotect_local_key,
};
use crate::home::{Config, Home};
use crate::vault::Vault;
use crate::workstation::{
    WorkstationBlueprint, remap_str, render_migration_instructions, render_post_restore_plan,
    scan_workstation,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tar::{Archive, Builder, Header};
use zeroize::Zeroizing;

const PACK_AAD: &[u8] = b"memorycore-mcpack-v2";
const PACK_MAGIC_V3: &[u8; 8] = b"MCPACK3\0";
const PACK_AAD_V3: &[u8] = b"memorycore-mcpack-v3:complete-archive";
const MAX_PACK_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_ARCHIVE_CONTENT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ARCHIVE_ENTRY_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ARCHIVE_FILES: usize = 50_000;

#[derive(Clone, Copy)]
enum PlannedAssetKind {
    Markdown,
    Skill,
    Config,
}

struct PlannedAssetWrite {
    destination: PathBuf,
    archive_path: String,
    rewrite_paths: bool,
    kind: PlannedAssetKind,
    protect_claude_auth: bool,
}

struct MigrationScratch(PathBuf);

impl MigrationScratch {
    fn create() -> McResult<Self> {
        let path = std::env::temp_dir().join(format!(
            "mc-restore-verify-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for MigrationScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct RestoreTransaction {
    originals: Vec<(PathBuf, Option<Zeroizing<Vec<u8>>>)>,
    seen: BTreeSet<PathBuf>,
    rollback_bytes: u64,
    created_dirs: Vec<PathBuf>,
    created_dir_set: BTreeSet<PathBuf>,
    committed: bool,
}
struct PackCursor {
    bytes: Zeroizing<Vec<u8>>,
    offset: usize,
}

struct RestoreDaemonLock {
    _file: File,
    path: PathBuf,
    remove_on_drop: bool,
}
impl Drop for RestoreDaemonLock {
    fn drop(&mut self) {
        if self.remove_on_drop {
            let _ = fs::remove_file(&self.path);
        }
    }
}
impl RestoreTransaction {
    fn new() -> Self {
        Self {
            originals: Vec::new(),
            seen: BTreeSet::new(),
            rollback_bytes: 0,
            created_dirs: Vec::new(),
            created_dir_set: BTreeSet::new(),
            committed: false,
        }
    }

    fn remember_file(&mut self, path: &Path) -> McResult<()> {
        let path = path.to_path_buf();
        if self.seen.contains(&path) {
            return Ok(());
        }
        let size = match fs::metadata(&path) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.into()),
        };
        let next_size = self
            .rollback_bytes
            .checked_add(size)
            .ok_or("restore rollback size overflow")?;
        if next_size > MAX_ARCHIVE_CONTENT_BYTES {
            return Err("restore would need more than 512 MiB of in-memory rollback data".into());
        }
        let previous = match fs::read(&path) {
            Ok(bytes) => Some(Zeroizing::new(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        if previous.as_ref().map_or(0, |bytes| bytes.len() as u64) != size {
            return Err(format!("restore target changed while reading: {}", path.display()).into());
        }
        self.remember_original(&path, previous)?;
        Ok(())
    }

    fn remember_original(
        &mut self,
        path: &Path,
        previous: Option<Zeroizing<Vec<u8>>>,
    ) -> McResult<()> {
        let path = path.to_path_buf();
        if !self.seen.insert(path.clone()) {
            return Ok(());
        }
        let size = previous.as_ref().map_or(0, |bytes| bytes.len() as u64);
        let next_size = self
            .rollback_bytes
            .checked_add(size)
            .ok_or("restore rollback size overflow")?;
        if next_size > MAX_ARCHIVE_CONTENT_BYTES {
            return Err("restore would need more than 512 MiB of in-memory rollback data".into());
        }
        self.rollback_bytes = next_size;
        self.originals.push((path, previous));
        Ok(())
    }

    fn create_dir_all(&mut self, path: &Path) -> McResult<()> {
        let mut missing = Vec::new();
        let mut current = path;
        while !current.exists() {
            missing.push(current.to_path_buf());
            let Some(parent) = current.parent() else {
                break;
            };
            current = parent;
        }
        for dir in missing {
            if self.created_dir_set.insert(dir.clone()) {
                self.created_dirs.push(dir);
            }
        }
        fs::create_dir_all(path)?;
        Ok(())
    }

    fn write(&mut self, path: &Path, bytes: &[u8]) -> McResult<()> {
        self.remember_file(path)?;
        if let Some(parent) = path.parent() {
            self.create_dir_all(parent)?;
        }
        atomic_write(path, bytes)
    }

    fn commit(&mut self) {
        self.committed = true;
    }

    fn rollback(&mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        for (path, original) in self.originals.iter().rev() {
            let result = match original {
                Some(bytes) => atomic_write(path, bytes.as_slice()),
                None => match fs::remove_file(path) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(error.into()),
                },
            };
            if let Err(error) = result {
                errors.push(format!("{}: {error}", path.display()));
            }
        }
        let mut created_dirs = self.created_dirs.clone();
        created_dirs.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
        for dir in &created_dirs {
            match fs::remove_dir(dir) {
                Ok(()) => {}
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        || error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
                Err(error) => errors.push(format!("{}: {error}", dir.display())),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}
impl Drop for RestoreTransaction {
    fn drop(&mut self) {
        if !self.committed {
            match self.rollback() {
                Ok(()) => eprintln!(
                    "mc restore failed; all recorded destination changes were rolled back"
                ),
                Err(error) => eprintln!("mc restore rollback was incomplete: {error}"),
            }
        }
    }
}
#[cfg(windows)]
fn acquire_restore_daemon_lock(
    path: &Path,
    transaction: &mut RestoreTransaction,
) -> McResult<RestoreDaemonLock> {
    use std::os::windows::fs::OpenOptionsExt;

    if let Some(parent) = path.parent() {
        transaction.create_dir_all(parent)?;
    }
    let existed = path.exists();
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .share_mode(0)
        .open(path)
        .map_err(|error| {
            format!(
                "target MemoryCore home is busy; stop its daemon before restore ({}): {error}",
                path.display()
            )
        })?;
    let previous = if existed {
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Some(Zeroizing::new(bytes))
    } else {
        None
    };
    transaction.remember_original(path, previous)?;
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    write!(file, "{}", std::process::id())?;
    file.flush()?;
    Ok(RestoreDaemonLock {
        _file: file,
        path: path.to_path_buf(),
        remove_on_drop: false,
    })
}

#[cfg(not(windows))]
fn acquire_restore_daemon_lock(
    path: &Path,
    transaction: &mut RestoreTransaction,
) -> McResult<RestoreDaemonLock> {
    if let Some(parent) = path.parent() {
        transaction.create_dir_all(parent)?;
    }
    let file = fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|error| {
            format!(
                "restore cannot prove the target home is idle; confirm its daemon is stopped and remove a stale lock if needed ({}): {error}",
                path.display()
            )
        })?;
    transaction.remember_original(path, None)?;
    Ok(RestoreDaemonLock {
        _file: file,
        path: path.to_path_buf(),
        remove_on_drop: true,
    })
}

impl Read for PackCursor {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let available = &self.bytes[self.offset..];
        let count = output.len().min(available.len());
        output[..count].copy_from_slice(&available[..count]);
        self.offset += count;
        Ok(count)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackManifest {
    pub format: String,
    pub created_at: String,
    pub version: String,
    pub salt_b64: String,
    pub vault_count: usize,
    pub includes_models: bool,
    #[serde(default)]
    pub includes_workstation: bool,
    pub sha256: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportReport {
    pub archive_format: String,
    pub archive: PathBuf,
    pub instructions_file: Option<PathBuf>,
    pub vaults_exported: usize,
    pub ai_programs_captured: usize,
    pub markdown_files_captured: usize,
    pub skills_captured: usize,
    pub mcp_servers_captured: usize,
    pub plugins_captured: usize,
    pub projects_mapped: usize,
    pub secrets_scrubbed: usize,
    pub archive_bytes: u64,
    pub includes_models: bool,
    pub includes_workstation: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    pub archive_format: String,
    pub home: PathBuf,
    pub dry_run: bool,
    pub vaults_imported: usize,
    pub vaults_verified: usize,
    pub paths_remapped: usize,
    pub briefs_compiled: usize,
    pub markdown_files_restored: usize,
    pub skills_files_restored: usize,
    pub configs_restored: usize,
    pub project_dirs_created: usize,
    pub post_restore_plan: Option<PathBuf>,
    pub secrets_to_reenter: Vec<String>,
}

pub struct RestoreOptions<'a> {
    pub passphrase: &'a str,
    pub remaps: &'a [(String, String)],
    pub apply: bool,
    pub restore_workstation: bool,
    pub recreate_project_dirs: bool,
    pub target_user_home: Option<PathBuf>,
    pub sync_adapters: bool,
}

pub fn export_pack(
    home: &Home,
    out_path: &Path,
    passphrase: &str,
    include_models: bool,
) -> McResult<ExportReport> {
    export_pack_full(home, out_path, passphrase, include_models, false)
}

pub fn export_pack_full(
    home: &Home,
    out_path: &Path,
    passphrase: &str,
    include_models: bool,
    include_workstation: bool,
) -> McResult<ExportReport> {
    let workstation = if include_workstation {
        Some(scan_workstation(home, &home.load_config()?)?)
    } else {
        None
    };
    export_pack_with_workstation(home, out_path, passphrase, include_models, workstation)
}

fn export_pack_with_workstation(
    home: &Home,
    out_path: &Path,
    passphrase: &str,
    include_models: bool,
    workstation: Option<(WorkstationBlueprint, BTreeMap<String, Vec<u8>>)>,
) -> McResult<ExportReport> {
    let cfg = home.load_config()?;
    let include_workstation = workstation.is_some();
    let salt = random_bytes::<SALT_LEN>();
    let master = derive_migration_key(passphrase, &salt)?;

    let mut staged_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut key_map: BTreeMap<String, String> = BTreeMap::new();

    // 1) Checkpoint & collect all encrypted SQLCipher vaults + unwrap their DPAPI keys in memory.
    if home.vaults_dir().is_dir() {
        for entry in fs::read_dir(home.vaults_dir())? {
            let entry = entry?;
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let db_path = dir.join("vault.sqlite3");
            let key_path = dir.join("key.dpapi");
            if !db_path.is_file() || !key_path.is_file() {
                continue;
            }
            let vid = entry.file_name().to_string_lossy().into_owned();
            let scope = if vid == "user_preferences" {
                "user_preferences:global".to_owned()
            } else {
                format!("project:{vid}")
            };
            let vault = Vault::open(dir.clone(), scope)?;
            // The SQLite online backup API captures the database and its WAL as one
            // committed snapshot. Copying vault.sqlite3 after a checkpoint can race a
            // writer, so stage and verify the encrypted snapshot through Vault.
            let snapshot = vault.encrypted_snapshot_bytes()?;
            let key_hex = Zeroizing::new(hex::encode(vault.raw_key_bytes()));
            drop(vault);

            staged_files.insert(format!("vaults/{vid}/vault.sqlite3"), snapshot);
            key_map.insert(vid, key_hex.as_str().to_owned());
        }
    }

    // 2) Seal vault keys with Argon2id + AES-256-GCM (never store plaintext keys!)
    let keys_json = Zeroizing::new(serde_json::to_vec(&key_map)?);
    let keys_enc = seal_aead(&master, PACK_AAD, &keys_json)?;
    staged_files.insert("keys.enc".into(), keys_enc);

    // 3) Include config.toml & instructions/
    let cfg_bytes = toml::to_string_pretty(&cfg)?.into_bytes();
    staged_files.insert("config.toml".into(), cfg_bytes);
    if home.instructions_dir().is_dir() {
        collect_dir_bytes(&home.instructions_dir(), "instructions", &mut staged_files)?;
    }
    if include_models && home.models_dir().is_dir() {
        collect_dir_bytes(&home.models_dir(), "models", &mut staged_files)?;
    }

    // 4) Full workstation blueprint: markdown instructions, skills, credential-scrubbed MCP/plugin/harness configs, project/DB map
    let mut ai_programs_captured = 0usize;
    let mut markdown_files_captured = 0usize;
    let mut skills_captured = 0usize;
    let mut mcp_servers_captured = 0usize;
    let mut plugins_captured = 0usize;
    let mut projects_mapped = 0usize;
    let mut secrets_scrubbed = 0usize;

    if include_workstation {
        let (bp, ws_files) = workstation.expect("workstation presence checked");
        ai_programs_captured = bp.ai_programs.len();
        markdown_files_captured = bp.markdown_files.len();
        skills_captured = bp.skills.len();
        mcp_servers_captured = bp.mcp_servers.len();
        plugins_captured = bp.plugins.len();
        projects_mapped = bp.projects.len();
        secrets_scrubbed = bp.secrets_to_reenter.len();

        let archive_name = out_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("memorycore-backup.mcpack");
        let guide_md = render_migration_instructions(&bp, archive_name);
        staged_files.insert(
            "workstation_blueprint.json".into(),
            serde_json::to_vec_pretty(&bp)?,
        );
        staged_files.insert(
            "MIGRATION_INSTRUCTIONS.md".into(),
            guide_md.as_bytes().to_vec(),
        );
        for (rel, bytes) in ws_files {
            staged_files.insert(rel, bytes);
        }
    }

    // 5) Build SHA-256 manifest covering every single file in the archive
    let mut hashes = BTreeMap::new();
    for (rel, data) in &staged_files {
        hashes.insert(rel.clone(), sha256_bytes(data));
    }
    let manifest = PackManifest {
        format: "memorycore-mcpack-v3".into(),
        created_at: crate::utc_now(),
        version: crate::VERSION.into(),
        salt_b64: B64.encode(salt),
        vault_count: key_map.len(),
        includes_models: include_models,
        includes_workstation: include_workstation,
        sha256: hashes,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    if manifest_bytes.len() as u64 > MAX_ARCHIVE_ENTRY_BYTES {
        return Err("mcpack manifest exceeds the maximum archive entry size".into());
    }
    if let Some((rel, _)) = staged_files
        .iter()
        .find(|(_, bytes)| bytes.len() as u64 > MAX_ARCHIVE_ENTRY_BYTES)
    {
        return Err(format!("mcpack entry {rel} exceeds the maximum archive entry size").into());
    }
    let staged_bytes =
        staged_files
            .values()
            .try_fold(manifest_bytes.len() as u64, |sum, bytes| {
                sum.checked_add(bytes.len() as u64)
                    .ok_or("mcpack content size overflow")
            })?;
    if staged_files.len() >= MAX_ARCHIVE_FILES || staged_bytes > MAX_ARCHIVE_CONTENT_BYTES {
        return Err("mcpack contents exceed the archive size or file-count limit".into());
    }

    // 6) Compress the complete bundle, then encrypt and authenticate it as one payload.
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut compressed = Vec::new();
    {
        let enc = GzEncoder::new(&mut compressed, Compression::default());
        let mut tar = Builder::new(enc);
        append_tar_bytes(&mut tar, "manifest.json", &manifest_bytes)?;
        for (rel, data) in &staged_files {
            append_tar_bytes(&mut tar, rel, data)?;
        }
        tar.into_inner()?.finish()?;
    }
    let ciphertext = seal_aead(&master, PACK_AAD_V3, &compressed)?;
    let mut pack_bytes = Vec::with_capacity(PACK_MAGIC_V3.len() + SALT_LEN + ciphertext.len());
    pack_bytes.extend_from_slice(PACK_MAGIC_V3);
    pack_bytes.extend_from_slice(&salt);
    pack_bytes.extend_from_slice(&ciphertext);
    if pack_bytes.len() as u64 > MAX_PACK_BYTES {
        return Err(format!("mcpack exceeds the {} byte safety limit", MAX_PACK_BYTES).into());
    }
    atomic_write(out_path, &pack_bytes)?;
    let archive_bytes = fs::metadata(out_path)?.len();

    Ok(ExportReport {
        archive_format: "mcpack v3 — authenticated encryption of the complete archive".into(),
        archive: out_path.to_path_buf(),
        instructions_file: None,
        vaults_exported: key_map.len(),
        ai_programs_captured,
        markdown_files_captured,
        skills_captured,
        mcp_servers_captured,
        plugins_captured,
        projects_mapped,
        secrets_scrubbed,
        archive_bytes,
        includes_models: include_models,
        includes_workstation: include_workstation,
    })
}

pub fn import_pack(
    pack_path: &Path,
    target_home: &Home,
    passphrase: &str,
    remaps: &[(String, String)],
) -> McResult<ImportReport> {
    restore_pack(
        pack_path,
        target_home,
        &RestoreOptions {
            passphrase,
            remaps,
            apply: true,
            restore_workstation: false,
            recreate_project_dirs: false,
            target_user_home: None,
            sync_adapters: false,
        },
    )
}

/// Full single-command restore/reinstall of encrypted vaults + workstation markdown/skills/MCP/plugins/project dirs.
pub fn restore_pack(
    pack_path: &Path,
    target_home: &Home,
    opts: &RestoreOptions<'_>,
) -> McResult<ImportReport> {
    let file = File::open(pack_path)?;
    let file_len = file.metadata()?.len();
    if file_len > MAX_PACK_BYTES {
        return Err(format!("mcpack exceeds the {} byte safety limit", MAX_PACK_BYTES).into());
    }
    let mut reader = file;
    let mut magic = [0u8; PACK_MAGIC_V3.len()];
    let read = reader.read(&mut magic)?;
    let (archive_reader, legacy_v2) = if read == PACK_MAGIC_V3.len() && &magic == PACK_MAGIC_V3 {
        let mut salt = [0u8; SALT_LEN];
        reader.read_exact(&mut salt)?;
        let master = derive_migration_key(opts.passphrase, &salt)?;
        let mut ciphertext = Vec::new();
        reader.read_to_end(&mut ciphertext)?;
        let plaintext = open_aead(&master, PACK_AAD_V3, &ciphertext)?;
        (
            Box::new(PackCursor {
                bytes: plaintext,
                offset: 0,
            }) as Box<dyn Read>,
            false,
        )
    } else {
        let mut legacy_bytes = magic[..read].to_vec();
        reader.read_to_end(&mut legacy_bytes)?;
        (Box::new(Cursor::new(legacy_bytes)) as Box<dyn Read>, true)
    };
    let decoder = GzDecoder::new(archive_reader);
    let mut archive = Archive::new(decoder);
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut unpacked_bytes = 0u64;

    for entry in archive.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            return Err("mcpack contains an unsupported non-file entry".into());
        }
        let raw_rel = entry.path()?.to_string_lossy().replace('\\', "/");
        let rel = normalize_archive_path(&raw_rel)?;
        let declared_size = entry.header().size()?;
        // Defense-in-depth against tar PAX size-header parser differentials (cf. RUSTSEC-2026-0068).
        if let Some(exts) = entry.pax_extensions()? {
            for ext in exts {
                let ext = ext?;
                if ext.key_bytes() == b"size" {
                    let pax_size = std::str::from_utf8(ext.value_bytes())
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                        .ok_or("mcpack contains invalid PAX size header")?;
                    if pax_size != declared_size {
                        return Err(format!("mcpack PAX size mismatch for {rel}").into());
                    }
                }
            }
        }
        unpacked_bytes = unpacked_bytes
            .checked_add(declared_size)
            .ok_or("mcpack content size overflow")?;
        if files.len() >= MAX_ARCHIVE_FILES
            || declared_size > MAX_ARCHIVE_ENTRY_BYTES
            || unpacked_bytes > MAX_ARCHIVE_CONTENT_BYTES
            || files.contains_key(&rel)
        {
            return Err("mcpack contents exceed safety limits or contain duplicate paths".into());
        }
        let mut buf = Vec::new();
        (&mut entry)
            .take(MAX_ARCHIVE_ENTRY_BYTES + 1)
            .read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_ARCHIVE_ENTRY_BYTES || buf.len() as u64 != declared_size {
            return Err(format!("mcpack entry size mismatch for {rel}").into());
        }
        files.insert(rel, buf);
    }

    let manifest_raw = files
        .get("manifest.json")
        .ok_or("mcpack missing manifest.json")?;
    let manifest: PackManifest = serde_json::from_slice(manifest_raw)?;
    let expected_format = if legacy_v2 {
        "memorycore-mcpack-v2"
    } else {
        "memorycore-mcpack-v3"
    };
    if manifest.format != expected_format {
        return Err(format!("unsupported mcpack format: {}", manifest.format).into());
    }

    // 1) Verify SHA-256 of every declared file BEFORE decrypting or writing anything!
    for (rel, expected_hash) in &manifest.sha256 {
        if normalize_archive_path(rel)? != *rel {
            return Err(format!("unsafe path in mcpack manifest: {rel}").into());
        }
        let data = files
            .get(rel)
            .ok_or_else(|| format!("mcpack missing declared file: {rel}"))?;
        if &sha256_bytes(data) != expected_hash {
            return Err(format!("mcpack SHA-256 mismatch for {rel}").into());
        }
    }
    let declared_paths: std::collections::BTreeSet<_> =
        manifest.sha256.keys().map(String::as_str).collect();
    let actual_paths: std::collections::BTreeSet<_> = files
        .keys()
        .filter(|path| path.as_str() != "manifest.json")
        .map(String::as_str)
        .collect();
    if declared_paths != actual_paths {
        return Err("mcpack manifest does not exactly cover its file contents".into());
    }

    // 2) Verify passphrase & decrypt Argon2id + AES-256-GCM vault key bundle
    let salt_vec = B64
        .decode(&manifest.salt_b64)
        .map_err(|_| "invalid salt in mcpack manifest")?;
    let salt: [u8; SALT_LEN] = salt_vec
        .try_into()
        .map_err(|_| "invalid salt length in mcpack manifest")?;
    let master = derive_migration_key(opts.passphrase, &salt)?;
    let keys_enc = files.get("keys.enc").ok_or("mcpack missing keys.enc")?;
    // The outer v3 envelope authenticates the complete archive. The extra inner wrapping of
    // vault keys keeps their dedicated protection when archives are handled in memory.
    let keys_plain = open_aead(&master, PACK_AAD, keys_enc)?;
    let key_map: BTreeMap<String, String> = serde_json::from_slice(&keys_plain)?;

    if key_map.len() != manifest.vault_count {
        return Err("mcpack vault count does not match its encrypted key bundle".into());
    }
    for (vid, key_hex) in &key_map {
        if vid.is_empty()
            || !vid
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            || key_hex.len() != 64
            || hex::decode(key_hex).map_or(true, |key| key.len() != 32)
            || !files.contains_key(&format!("vaults/{vid}/vault.sqlite3"))
        {
            return Err(format!("invalid or incomplete vault entry in mcpack: {vid}").into());
        }
    }
    let bp: Option<WorkstationBlueprint> = files
        .get("workstation_blueprint.json")
        .map(|raw| serde_json::from_slice(raw))
        .transpose()?;
    let mut cfg: Config = files
        .get("config.toml")
        .map(|raw| -> McResult<Config> { Ok(toml::from_str(std::str::from_utf8(raw)?)?) })
        .transpose()?
        .unwrap_or_default();
    let source_workspaces = cfg.workspaces.clone();
    let mut paths_remapped = 0usize;
    for workspace in &mut cfg.workspaces {
        let next = remap_str(workspace, opts.remaps);
        if next != *workspace {
            *workspace = next;
            paths_remapped += 1;
        }
    }
    for project in cfg.projects.values_mut() {
        let next = remap_str(&project.path, opts.remaps);
        if next != project.path {
            project.path = next;
            paths_remapped += 1;
        }
    }

    // Build combined path replacement list (explicit --remap + source_user_home -> target_user_home + source_mc_home -> target_home)
    let user_home = opts
        .target_user_home
        .clone()
        .or_else(dirs::home_dir)
        .unwrap_or_default();
    let mut effective_remaps: Vec<(String, String)> = opts.remaps.to_vec();
    if let Some(ref b) = bp {
        let tgt_mc = target_home.root.to_string_lossy().into_owned();
        if !b.source_memorycore_home.eq_ignore_ascii_case(&tgt_mc) {
            effective_remaps.push((b.source_memorycore_home.clone(), tgt_mc));
        }
        let tgt_user = user_home.to_string_lossy().into_owned();
        if !b.source_user_home.is_empty() && !b.source_user_home.eq_ignore_ascii_case(&tgt_user) {
            effective_remaps.push((b.source_user_home.clone(), tgt_user));
        }
    }

    let target_root = absolute_path(&target_home.root)?;
    let user_root = absolute_path(&user_home)?;
    let workspace_roots = cfg
        .workspaces
        .iter()
        .map(|path| validate_absolute_archive_path(Path::new(path)))
        .collect::<McResult<Vec<_>>>()?;
    let mut permitted_roots = vec![target_root.clone(), user_root.clone()];
    permitted_roots.extend(workspace_roots.iter().cloned());
    for (_, target) in opts.remaps {
        permitted_roots.push(absolute_path(Path::new(target))?);
    }
    cfg.validate_project_bindings()?;
    validate_target_home_paths(target_home, key_map.keys().cloned())?;
    reject_live_sqlite_sidecars(target_home, key_map.keys().cloned())?;
    validate_project_roots(&cfg, &permitted_roots)?;
    if legacy_v2
        && (opts.restore_workstation || opts.recreate_project_dirs)
        && source_workspaces.iter().any(|source| {
            let mapped = remap_str(source, opts.remaps);
            mapped == *source
                && !path_is_within(Path::new(source), &target_root)
                && !path_is_within(Path::new(source), &user_root)
        })
    {
        return Err(
            "legacy mcpack v2 has unauthenticated path metadata; map each workspace with --remap before restoring workstation files".into(),
        );
    }
    let primary_ws = workspace_roots
        .first()
        .cloned()
        .unwrap_or_else(|| target_root.join("workspace"));
    let planned_assets = plan_workstation_writes(
        &files,
        bp.as_ref(),
        opts,
        &user_root,
        &target_root,
        &primary_ws,
        &permitted_roots,
    )?;
    let planned_project_dirs = if opts.recreate_project_dirs {
        bp.as_ref()
            .map(|blueprint| {
                blueprint
                    .projects
                    .iter()
                    .map(|project| {
                        let mapped = PathBuf::from(remap_str(&project.path, opts.remaps));
                        validate_permitted_destination(&mapped, &permitted_roots)
                    })
                    .collect::<McResult<Vec<_>>>()
            })
            .transpose()?
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    if !opts.apply {
        let md_count = planned_assets
            .iter()
            .filter(|p| matches!(p.kind, PlannedAssetKind::Markdown))
            .count();
        let sk_files = planned_assets
            .iter()
            .filter(|p| matches!(p.kind, PlannedAssetKind::Skill))
            .count();
        let cfg_count = planned_assets
            .iter()
            .filter(|p| matches!(p.kind, PlannedAssetKind::Config))
            .count();
        let proj_count = planned_project_dirs.len();
        return Ok(ImportReport {
            archive_format: if legacy_v2 {
                "legacy mcpack v2 — only the vault-key bundle is encrypted".into()
            } else {
                "mcpack v3 — authenticated encryption of the complete archive".into()
            },
            home: target_home.root.clone(),
            dry_run: true,
            vaults_imported: key_map.len(),
            vaults_verified: 0,
            paths_remapped: effective_remaps.len(),
            briefs_compiled: 0,
            markdown_files_restored: if opts.restore_workstation {
                md_count
            } else {
                0
            },
            skills_files_restored: if opts.restore_workstation {
                sk_files
            } else {
                0
            },
            configs_restored: if opts.restore_workstation {
                cfg_count
            } else {
                0
            },
            project_dirs_created: proj_count,
            post_restore_plan: None,
            secrets_to_reenter: bp.map(|b| b.secrets_to_reenter).unwrap_or_default(),
        });
    }

    // Re-bind each key and verify each SQLCipher database before writing to the destination.
    let mut protected_keys = BTreeMap::new();
    let scratch = MigrationScratch::create()?;
    for (vid, key_hex) in &key_map {
        let raw_key = Zeroizing::new(hex::decode(key_hex)?);
        let protected = protect_local_key(&raw_key)?;
        let roundtrip = unprotect_local_key(&protected)?;
        if roundtrip.as_slice() != raw_key.as_slice() {
            return Err("local keyring re-bind verification failed".into());
        }
        protected_keys.insert(vid.clone(), protected);

        let scratch_vault = scratch.0.join(vid);
        fs::create_dir(&scratch_vault)?;
        let db_path = scratch_vault.join("vault.sqlite3");
        let key_path = scratch_vault.join("key.dpapi");
        fs::write(
            &db_path,
            files
                .get(&format!("vaults/{vid}/vault.sqlite3"))
                .ok_or_else(|| format!("mcpack missing vault database for {vid}"))?,
        )?;
        let scope = if vid == "user_preferences" {
            "user_preferences:global".to_owned()
        } else {
            format!("project:{vid}")
        };
        let vault = Vault::open_with_raw_key(scratch_vault, scope, db_path, key_path, raw_key)?;
        if !vault.verify()? {
            return Err(format!("mcpack vault {vid} failed SQLCipher verification").into());
        }
    }

    // 3) Restore config.toml with validated path remapping
    let mut transaction = RestoreTransaction::new();
    transaction.remember_file(&target_home.config_path())?;
    transaction.create_dir_all(&target_home.root)?;
    for sub in ["bin", "models", "vaults", "briefs", "instructions", "state"] {
        transaction.create_dir_all(&target_home.root.join(sub))?;
    }
    let lock_path = validate_permitted_destination(
        &target_home.state_dir().join("daemon.lock"),
        std::slice::from_ref(&target_root),
    )?;
    let _restore_lock = acquire_restore_daemon_lock(&lock_path, &mut transaction)?;
    reject_live_sqlite_sidecars(target_home, key_map.keys().cloned())?;
    target_home.ensure_layout()?;
    target_home.save_config(&cfg)?;

    // 4) Restore instructions & optional models
    for (rel, data) in &files {
        if rel.starts_with("instructions/") || rel.starts_with("models/") {
            let dst = validate_permitted_destination(
                &target_home.root.join(rel),
                std::slice::from_ref(&target_root),
            )?;
            transaction.write(&dst, data)?;
        }
    }

    // 5) Restore & SQLCipher-verify every encrypted vault under THIS device's DPAPI keyring
    let mut vaults_imported = 0usize;
    let mut vaults_verified = 0usize;
    for vid in key_map.keys() {
        let rel_db = format!("vaults/{vid}/vault.sqlite3");
        let db_bytes = files
            .get(&rel_db)
            .ok_or_else(|| format!("mcpack missing vault database {rel_db}"))?;
        let vdir = target_home.vaults_dir().join(vid);
        transaction.create_dir_all(&vdir)?;
        let protected = protected_keys
            .get(vid)
            .ok_or_else(|| format!("mcpack missing verified key for {vid}"))?;
        let key_path = validate_permitted_destination(
            &vdir.join("key.dpapi"),
            std::slice::from_ref(&target_root),
        )?;
        let db_path = validate_permitted_destination(
            &vdir.join("vault.sqlite3"),
            std::slice::from_ref(&target_root),
        )?;
        transaction.write(&key_path, protected)?;
        transaction.write(&db_path, db_bytes)?;
        vaults_imported += 1;

        let scope = if vid == "user_preferences" {
            "user_preferences:global".to_owned()
        } else {
            format!("project:{vid}")
        };
        let vault = Vault::open(vdir, scope)?;
        if !vault.verify()? {
            return Err(format!("imported vault {vid} failed SQLCipher verification").into());
        }
        vaults_verified += 1;
    }

    // 6) Restore full workstation assets (markdown instructions, skills, credential-scrubbed MCP/plugin configs, project dirs)
    let mut markdown_restored = 0usize;
    let mut skills_restored = 0usize;
    let mut configs_restored = 0usize;
    let mut project_dirs_created = 0usize;
    let mut post_restore_plan: Option<PathBuf> = None;
    let mut secrets_to_reenter = Vec::new();

    if let Some(ref b) = bp {
        secrets_to_reenter = b.secrets_to_reenter.clone();

        if opts.recreate_project_dirs {
            for dir in &planned_project_dirs {
                if !dir.exists() {
                    transaction.create_dir_all(dir)?;
                    project_dirs_created += 1;
                }
            }
        }

        if opts.restore_workstation {
            // Restore markdown files (backing up any pre-existing file on the new PC first!)
            for planned in &planned_assets {
                let bytes = files.get(&planned.archive_path).ok_or_else(|| {
                    format!("mcpack missing planned asset {}", planned.archive_path)
                })?;
                let rewritten = if planned.rewrite_paths {
                    rewrite_text_paths(bytes, &effective_remaps)
                } else {
                    bytes.clone()
                };
                let safe_dst = if planned.protect_claude_auth
                    && planned.destination.file_name().and_then(|s| s.to_str())
                        == Some(".claude.json")
                    && planned.destination.is_file()
                {
                    validate_permitted_destination(
                        &planned
                            .destination
                            .with_file_name(".claude.mcp-restore.json"),
                        &permitted_roots,
                    )?
                } else {
                    planned.destination.clone()
                };
                backup_if_different(&mut transaction, &safe_dst, &rewritten)?;
                transaction.write(&safe_dst, &rewritten)?;
                match planned.kind {
                    PlannedAssetKind::Markdown => markdown_restored += 1,
                    PlannedAssetKind::Skill => skills_restored += 1,
                    PlannedAssetKind::Config => configs_restored += 1,
                }
            }
        }

        // Write executable POST_RESTORE_PLAN.md for the user & the new AI agent!
        let plan_md = render_post_restore_plan(
            b,
            target_home,
            opts.remaps,
            vaults_verified,
            markdown_restored,
            skills_restored,
            configs_restored,
            project_dirs_created,
        );
        let plan_path = validate_permitted_destination(
            &target_home.state_dir().join("POST_RESTORE_PLAN.md"),
            std::slice::from_ref(&target_root),
        )?;
        transaction.write(&plan_path, plan_md.as_bytes())?;
        post_restore_plan = Some(plan_path);
    }

    // 7) Recompile non-sensitive briefs & wire global AI pointers
    let compile_cfg = target_home.load_config()?;
    for project in compile_cfg.projects.values() {
        let brief_path = validate_permitted_destination(
            &target_home.brief_path_for_slug(&project.slug),
            std::slice::from_ref(&target_root),
        )?;
        transaction.remember_file(&brief_path)?;
    }
    let prefs_path = validate_permitted_destination(
        &target_home.instructions_dir().join("USER_PREFS.md"),
        std::slice::from_ref(&target_root),
    )?;
    transaction.remember_file(&prefs_path)?;
    let briefs = compile_all_briefs(target_home, &compile_cfg)?;
    let briefs_compiled = briefs.iter().filter(|b| b.path.is_some()).count();
    if opts.sync_adapters && opts.target_user_home.is_none() {
        let _ = sync_global_adapters(target_home, false, None, false);
    }

    let report = ImportReport {
        archive_format: if legacy_v2 {
            "legacy mcpack v2 — only the vault-key bundle is encrypted".into()
        } else {
            "mcpack v3 — authenticated encryption of the complete archive".into()
        },
        home: target_home.root.clone(),
        dry_run: false,
        vaults_imported,
        vaults_verified,
        paths_remapped,
        briefs_compiled,
        markdown_files_restored: markdown_restored,
        skills_files_restored: skills_restored,
        configs_restored,
        project_dirs_created,
        post_restore_plan,
        secrets_to_reenter,
    };
    transaction.commit();
    Ok(report)
}

fn normalize_archive_path(rel: &str) -> McResult<String> {
    let normalized = rel.replace('\\', "/");
    if normalized.is_empty()
        || normalized.len() > 4096
        || normalized.starts_with('/')
        || normalized.contains(':')
        || normalized
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(format!("unsafe relative path in mcpack: {rel}").into());
    }
    Ok(normalized)
}

fn absolute_path(path: &Path) -> McResult<PathBuf> {
    let base = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in base.components() {
        match component {
            std::path::Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            std::path::Component::RootDir => normalized.push(component.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return Err(format!("path escapes its root: {}", path.display()).into());
                }
            }
            std::path::Component::Normal(part) => normalized.push(part),
        }
    }
    if !normalized.is_absolute() {
        return Err(format!("restore root must be absolute: {}", path.display()).into());
    }
    Ok(normalized)
}

fn validate_absolute_archive_path(path: &Path) -> McResult<PathBuf> {
    if !path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
    {
        return Err(format!("unsafe absolute path in mcpack: {}", path.display()).into());
    }
    let normalized = absolute_path(path)?;
    reject_reparse_components(&normalized)?;
    Ok(normalized)
}

fn validate_project_roots(cfg: &Config, permitted_roots: &[PathBuf]) -> McResult<()> {
    for project in cfg.projects.values() {
        let project_path = validate_absolute_archive_path(Path::new(&project.path))?;
        validate_permitted_destination(&project_path, permitted_roots)?;
    }
    Ok(())
}

fn validate_target_home_paths(
    home: &Home,
    vault_ids: impl Iterator<Item = String>,
) -> McResult<()> {
    let mut paths = vec![home.root.clone(), home.config_path()];
    for sub in ["bin", "models", "vaults", "briefs", "instructions", "state"] {
        paths.push(home.root.join(sub));
    }
    for vault_id in vault_ids {
        paths.push(home.vaults_dir().join(vault_id));
    }
    for path in paths {
        validate_absolute_archive_path(&path)?;
    }
    Ok(())
}

fn reject_live_sqlite_sidecars(
    home: &Home,
    vault_ids: impl Iterator<Item = String>,
) -> McResult<()> {
    for vault_id in vault_ids {
        let database = home.vaults_dir().join(vault_id).join("vault.sqlite3");
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = database.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar = PathBuf::from(sidecar);
            if fs::symlink_metadata(&sidecar).is_ok() {
                return Err(format!(
                    "target vault has a SQLite {suffix} sidecar ({}); stop MemoryCore and resolve the journal with SQLite before retrying restore",
                    sidecar.display()
                )
                .into());
            }
        }
    }
    Ok(())
}

fn path_is_within(candidate: &Path, root: &Path) -> bool {
    let candidate = path_comparison_key(candidate);
    let root = path_comparison_key(root);
    candidate == root || candidate.starts_with(&format!("{root}\\"))
}

fn path_comparison_key(path: &Path) -> String {
    let text = path.to_string_lossy().replace('/', "\\");
    let trimmed = text.trim_end_matches('\\');
    #[cfg(windows)]
    {
        trimmed.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        trimmed.to_owned()
    }
}

fn validate_permitted_destination(path: &Path, permitted_roots: &[PathBuf]) -> McResult<PathBuf> {
    let destination = absolute_path(path)?;
    reject_reparse_components(&destination)?;
    if !permitted_roots
        .iter()
        .any(|root| path_is_within(&destination, root))
    {
        return Err(format!(
            "restore destination is outside the permitted roots: {}",
            destination.display()
        )
        .into());
    }
    Ok(destination)
}

fn reject_reparse_components(path: &Path) -> McResult<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        let Ok(metadata) = fs::symlink_metadata(&current) else {
            continue;
        };
        if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
            return Err(format!(
                "restore path crosses a symbolic link or reparse point: {}",
                current.display()
            )
            .into());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_metadata: &fs::Metadata) -> bool {
    false
}

fn plan_workstation_writes(
    files: &BTreeMap<String, Vec<u8>>,
    blueprint: Option<&WorkstationBlueprint>,
    opts: &RestoreOptions<'_>,
    user_home: &Path,
    memorycore_home: &Path,
    primary_workspace: &Path,
    permitted_roots: &[PathBuf],
) -> McResult<Vec<PlannedAssetWrite>> {
    if !opts.restore_workstation {
        return Ok(Vec::new());
    }
    let blueprint = blueprint.ok_or("mcpack workstation restore is missing its blueprint")?;
    let mut planned = Vec::new();
    let mut destinations = std::collections::HashSet::new();

    for (assets, kind, prefix) in [
        (
            &blueprint.markdown_files,
            PlannedAssetKind::Markdown,
            "workstation/markdown/",
        ),
        (
            &blueprint.configs,
            PlannedAssetKind::Config,
            "workstation/configs/",
        ),
    ] {
        for asset in assets {
            let archive_path = normalize_archive_path(&asset.archive_rel)?;
            if !archive_path.starts_with(prefix) {
                return Err(format!(
                    "unexpected archive area for workstation asset {archive_path}"
                )
                .into());
            }
            let bytes = files
                .get(&archive_path)
                .ok_or_else(|| format!("mcpack missing workstation asset {archive_path}"))?;
            if bytes.len() != asset.bytes {
                return Err(format!("workstation asset size mismatch for {archive_path}").into());
            }
            let destination = resolve_asset_destination(
                &asset.target_scope,
                &asset.relative_target,
                user_home,
                memorycore_home,
                primary_workspace,
            )?;
            let destination = validate_permitted_destination(&destination, permitted_roots)?;
            let key = path_comparison_key(&destination);
            if !destinations.insert(key) {
                return Err(format!(
                    "multiple workstation assets target {}",
                    destination.display()
                )
                .into());
            }
            planned.push(PlannedAssetWrite {
                destination,
                archive_path,
                rewrite_paths: true,
                kind,
                protect_claude_auth: kind_is_config(kind) && asset.adapter_id == "claude",
            });
        }
    }

    for skill in &blueprint.skills {
        let prefix = normalize_archive_path(&skill.archive_prefix)?;
        if !prefix.starts_with("workstation/skills/") {
            return Err(format!("unexpected skill archive prefix {prefix}").into());
        }
        let destination_root = resolve_asset_destination(
            &skill.target_scope,
            &skill.relative_target,
            user_home,
            memorycore_home,
            primary_workspace,
        )?;
        let destination_root = validate_permitted_destination(&destination_root, permitted_roots)?;
        let prefix_slash = format!("{prefix}/");
        let mut count = 0usize;
        for archive_path in files.keys().filter(|path| path.starts_with(&prefix_slash)) {
            let suffix = archive_path
                .strip_prefix(&prefix_slash)
                .expect("skill prefix was checked");
            let suffix = normalize_archive_path(suffix)?;
            let destination = validate_permitted_destination(
                &destination_root.join(suffix.replace('/', std::path::MAIN_SEPARATOR_STR)),
                permitted_roots,
            )?;
            let key = path_comparison_key(&destination);
            if !destinations.insert(key) {
                return Err(format!(
                    "multiple workstation assets target {}",
                    destination.display()
                )
                .into());
            }
            planned.push(PlannedAssetWrite {
                destination,
                archive_path: archive_path.clone(),
                rewrite_paths: false,
                kind: PlannedAssetKind::Skill,
                protect_claude_auth: false,
            });
            count += 1;
        }
        if count != skill.file_count || count == 0 {
            return Err(format!("mcpack skill file count mismatch for {prefix}").into());
        }
    }
    Ok(planned)
}

fn kind_is_config(kind: PlannedAssetKind) -> bool {
    matches!(kind, PlannedAssetKind::Config)
}

fn resolve_asset_destination(
    scope: &str,
    rel: &str,
    user_home: &Path,
    mc_home: &Path,
    primary_ws: &Path,
) -> McResult<PathBuf> {
    let clean = normalize_archive_path(rel)?;
    let root = match scope {
        "user_home" => user_home,
        "memorycore_home" => mc_home,
        "workspace" => primary_ws,
        _ => return Err(format!("unsupported workstation target scope: {scope}").into()),
    };
    Ok(root.join(clean.replace('/', std::path::MAIN_SEPARATOR_STR)))
}

fn rewrite_text_paths(bytes: &[u8], remaps: &[(String, String)]) -> Vec<u8> {
    if remaps.is_empty() {
        return bytes.to_vec();
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return bytes.to_vec();
    };
    let mut out = text.to_owned();
    for (from, to) in remaps {
        if from.is_empty() || from.eq_ignore_ascii_case(to) {
            continue;
        }
        // Replace raw, JSON-escaped, and forward-slash path variants cleanly.
        let from_esc = from.replace('\\', "\\\\");
        let to_esc = to.replace('\\', "\\\\");
        let from_fwd = from.replace('\\', "/");
        let to_fwd = to.replace('\\', "/");
        out = out.replace(&from_esc, &to_esc);
        out = out.replace(from, to);
        out = out.replace(&from_fwd, &to_fwd);
    }
    out.into_bytes()
}

fn backup_if_different(
    transaction: &mut RestoreTransaction,
    dst: &Path,
    new_bytes: &[u8],
) -> McResult<()> {
    if dst.is_file()
        && let Ok(existing) = fs::read(dst)
        && existing != new_bytes
    {
        let bak = dst.with_file_name(format!(
            "{}.pre-restore.bak",
            dst.file_name().and_then(|s| s.to_str()).unwrap_or("file")
        ));
        if !bak.exists() {
            transaction.write(&bak, &existing)?;
        }
    }
    Ok(())
}

fn collect_dir_bytes(
    root: &Path,
    prefix: &str,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> McResult<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = format!("{prefix}/{name}");
        if path.is_dir() {
            collect_dir_bytes(&path, &rel, out)?;
        } else if path.is_file() {
            out.insert(rel, fs::read(&path)?);
        }
    }
    Ok(())
}

fn append_tar_bytes<W: std::io::Write>(
    tar: &mut Builder<W>,
    rel_path: &str,
    data: &[u8],
) -> McResult<()> {
    let mut header = Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    tar.append_data(&mut header, rel_path, data)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use crate::semantic::SemanticEngine;
    #[cfg(windows)]
    use crate::workstation::{ArchivedAsset, DiscoveredProject};

    #[cfg(windows)]
    #[test]
    fn restore_refuses_an_active_daemon_lock() {
        use std::os::windows::fs::OpenOptionsExt;

        let tmp =
            std::env::temp_dir().join(format!("mc_restore_busy_{}", uuid::Uuid::new_v4().simple()));
        let lock_path = tmp.join("state").join("daemon.lock");
        fs::create_dir_all(lock_path.parent().unwrap()).unwrap();
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&lock_path)
            .unwrap();
        let mut transaction = RestoreTransaction::new();
        assert!(acquire_restore_daemon_lock(&lock_path, &mut transaction).is_err());
        assert!(!tmp.join("config.toml").exists());
        drop(lock);
        drop(transaction);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn restore_refuses_sqlite_sidecars_before_touching_home() {
        let tmp = std::env::temp_dir().join(format!(
            "mc_restore_sidecar_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = Home { root: tmp.clone() };
        let vault = home.vaults_dir().join("synthetic-vault");
        fs::create_dir_all(&vault).unwrap();
        fs::write(vault.join("vault.sqlite3-wal"), b"synthetic sidecar").unwrap();
        assert!(
            reject_live_sqlite_sidecars(&home, ["synthetic-vault".to_owned()].into_iter()).is_err()
        );
        assert!(!home.config_path().exists());
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn restore_transaction_restores_existing_files_and_removes_new_files() {
        let tmp = std::env::temp_dir().join(format!(
            "mc_restore_rollback_{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let existing = tmp.join("vaults").join("id").join("vault.sqlite3");
        let key = tmp.join("vaults").join("id").join("key.dpapi");
        fs::create_dir_all(existing.parent().unwrap()).unwrap();
        fs::write(&existing, b"old database").unwrap();
        fs::write(&key, b"old key").unwrap();
        let new_asset = tmp.join("workspace").join("project").join("AGENTS.md");
        {
            let mut txn = RestoreTransaction::new();
            txn.write(&existing, b"new database").unwrap();
            txn.write(&key, b"new key").unwrap();
            txn.write(&new_asset, b"new synthetic rules").unwrap();
            // Dropping without commit simulates a later restore step failing.
        }
        assert_eq!(fs::read(&existing).unwrap(), b"old database");
        assert_eq!(fs::read(&key).unwrap(), b"old key");
        assert!(!new_asset.exists());
        assert!(!new_asset.parent().unwrap().exists());
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn legacy_v2_plaintext_archive_remains_importable() {
        let tmp =
            std::env::temp_dir().join(format!("mc_legacy_mig_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let passphrase = "synthetic-legacy-pass";
        let salt = random_bytes::<SALT_LEN>();
        let master = derive_migration_key(passphrase, &salt).unwrap();
        let keys = BTreeMap::<String, String>::new();
        let mut files = BTreeMap::new();
        let synthetic_config = Config {
            workspaces: Vec::new(),
            projects: BTreeMap::new(),
            ..Config::default()
        };
        files.insert(
            "config.toml".to_owned(),
            toml::to_string(&synthetic_config).unwrap().into_bytes(),
        );
        files.insert(
            "keys.enc".to_owned(),
            seal_aead(&master, PACK_AAD, &serde_json::to_vec(&keys).unwrap()).unwrap(),
        );
        let hashes = files
            .iter()
            .map(|(path, bytes)| (path.clone(), sha256_bytes(bytes)))
            .collect();
        let manifest = PackManifest {
            format: "memorycore-mcpack-v2".into(),
            created_at: "2026-12-11T00:00:00Z".into(),
            version: "2.0.0-test".into(),
            salt_b64: B64.encode(salt),
            vault_count: 0,
            includes_models: false,
            includes_workstation: false,
            sha256: hashes,
        };
        let pack = tmp.join("legacy.mcpack");
        let file = File::create(&pack).unwrap();
        let encoder = GzEncoder::new(file, Compression::default());
        let mut tar = Builder::new(encoder);
        append_tar_bytes(
            &mut tar,
            "manifest.json",
            &serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        for (path, bytes) in &files {
            append_tar_bytes(&mut tar, path, bytes).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();

        let target = Home::open(tmp.join("restored")).unwrap();
        let report = import_pack(&pack, &target, passphrase, &[]).unwrap();
        assert_eq!(report.vaults_imported, 0);
        assert!(target.config_path().is_file());

        fs::remove_dir_all(&tmp).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn full_workstation_backup_and_single_command_restore_on_simulated_new_pc() {
        let tmp = std::env::temp_dir().join(format!("mc_mig_{}", uuid::Uuid::new_v4().simple()));
        let old_home = Home::open(tmp.join("old_home")).unwrap();
        let proj_dir = tmp.join("old_ws").join("projects").join("demo-app");
        fs::create_dir_all(&proj_dir).unwrap();
        fs::write(
            proj_dir.join("AGENTS.md"),
            "# Demo App Rules\nUse strict tests.\n",
        )
        .unwrap();

        let mut cfg = old_home.load_config().unwrap();
        cfg.workspaces = vec![tmp.join("old_ws").to_string_lossy().into_owned()];
        old_home
            .ensure_project_registered(&mut cfg, &proj_dir, None)
            .unwrap();

        let (vdir, scope) = old_home.vault_dir_for("project", &proj_dir);
        let vault = Vault::open(vdir, scope).unwrap();
        let mut eng = SemanticEngine::new(old_home.models_dir(), old_home.bin_dir());
        vault
            .save_memory(
                "semantic",
                "Portable migration check",
                "Must survive Argon2id + AES-256-GCM .mcpack full workstation backup and restore.",
                "migration mcpack",
                true,
                "curated",
                Some(&mut eng),
                1,
            )
            .unwrap();
        drop(vault);

        let pack = tmp.join("workstation.mcpack");
        let synthetic_markdown = b"# Synthetic app rules\nUse strict tests.\n".to_vec();
        let synthetic_bp = WorkstationBlueprint {
            schema_version: 1,
            created_at: "2026-12-11T00:00:00Z".into(),
            memorycore_version: "2.0.0-test".into(),
            source_os: "synthetic-test".into(),
            source_user_home: fake_path(&tmp, "source_user"),
            source_memorycore_home: old_home.root.to_string_lossy().into_owned(),
            source_workspaces: vec![tmp.join("old_ws").to_string_lossy().into_owned()],
            ai_programs: Vec::new(),
            markdown_files: vec![ArchivedAsset {
                archive_rel: "workstation/markdown/AGENTS.md".into(),
                target_scope: "workspace".into(),
                relative_target: "projects/demo-app/AGENTS.md".into(),
                adapter_id: "synthetic".into(),
                kind: "markdown".into(),
                bytes: synthetic_markdown.len(),
            }],
            skills: Vec::new(),
            mcp_servers: Vec::new(),
            plugins: Vec::new(),
            harnesses: Vec::new(),
            configs: Vec::new(),
            projects: vec![DiscoveredProject {
                name: "demo-app".into(),
                slug: "demo-app".into(),
                path: proj_dir.to_string_lossy().into_owned(),
                vault_id: old_home
                    .load_config()
                    .unwrap()
                    .projects
                    .values()
                    .next()
                    .unwrap()
                    .vault_id
                    .clone(),
                brief_mode: crate::home::BriefMode::Compiled,
                git_remote: None,
                git_branch: None,
                has_agents_md: true,
                has_handoff_md: false,
                markers: vec![],
            }],
            secrets_to_reenter: Vec::new(),
        };
        let synthetic_files = BTreeMap::from([(
            "workstation/markdown/AGENTS.md".into(),
            synthetic_markdown.clone(),
        )]);
        let fake_user = tmp.join("new_user_home");
        let new_ws = tmp.join("new_ws");
        fs::create_dir_all(&fake_user).unwrap();
        let exp = export_pack_with_workstation(
            &old_home,
            &pack,
            "strong-migration-pass",
            false,
            Some((synthetic_bp, synthetic_files)),
        )
        .unwrap();
        assert_eq!(exp.vaults_exported, 1);
        assert!(exp.includes_workstation);
        assert!(exp.projects_mapped >= 1);
        assert!(exp.instructions_file.is_none());
        let encrypted = fs::read(&pack).unwrap();
        assert!(encrypted.starts_with(PACK_MAGIC_V3));
        assert!(
            !encrypted
                .windows(b"Synthetic app rules".len())
                .any(|w| w == b"Synthetic app rules")
        );
        assert!(
            !pack
                .with_file_name("workstation.mcpack.MIGRATION_INSTRUCTIONS.md")
                .exists()
        );

        // Wrong passphrase must fail cleanly
        let bad_home = Home {
            root: tmp.join("bad_home"),
        };
        assert!(import_pack(&pack, &bad_home, "wrong-migration-pass", &[]).is_err());
        assert!(!bad_home.root.exists());

        let tampered_pack = tmp.join("tampered.mcpack");
        let mut damaged = encrypted.clone();
        *damaged.last_mut().unwrap() ^= 0x40;
        fs::write(&tampered_pack, damaged).unwrap();
        let tampered_home = Home {
            root: tmp.join("tampered_home"),
        };
        assert!(import_pack(&tampered_pack, &tampered_home, "strong-migration-pass", &[]).is_err());
        assert!(!tampered_home.root.exists());

        // Full restore onto a simulated new PC with remapped workspace & isolated fake user home!
        let new_home = Home {
            root: tmp.join("new_home"),
        };
        let remaps = vec![(
            tmp.join("old_ws").to_string_lossy().into_owned(),
            new_ws.to_string_lossy().into_owned(),
        )];

        // Dry run first makes zero writes to new_ws
        let dry = restore_pack(
            &pack,
            &new_home,
            &RestoreOptions {
                passphrase: "strong-migration-pass",
                remaps: &remaps,
                apply: false,
                restore_workstation: true,
                recreate_project_dirs: true,
                target_user_home: Some(fake_user.clone()),
                sync_adapters: false,
            },
        )
        .unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.vaults_imported, 1);
        assert!(dry.archive_format.contains("complete archive"));
        assert!(!new_home.root.exists());
        assert!(!new_ws.join("projects").join("demo-app").exists());

        // Real restore creates project dir, restores AGENTS.md, decrypts SQLCipher vault, writes POST_RESTORE_PLAN.md!
        let imp = restore_pack(
            &pack,
            &new_home,
            &RestoreOptions {
                passphrase: "strong-migration-pass",
                remaps: &remaps,
                apply: true,
                restore_workstation: true,
                recreate_project_dirs: true,
                target_user_home: Some(fake_user),
                sync_adapters: false,
            },
        )
        .unwrap();
        assert!(!imp.dry_run);
        assert_eq!(imp.vaults_imported, 1);
        assert_eq!(imp.vaults_verified, 1);
        assert!(imp.paths_remapped >= 1);
        assert!(imp.project_dirs_created >= 1);
        assert!(imp.post_restore_plan.as_ref().is_some_and(|p| p.is_file()));
        assert!(
            new_ws
                .join("projects")
                .join("demo-app")
                .join("AGENTS.md")
                .is_file()
        );
        assert_eq!(
            fs::read(new_ws.join("projects").join("demo-app").join("AGENTS.md")).unwrap(),
            synthetic_markdown
        );

        let new_cfg = new_home.load_config().unwrap();
        let migrated_proj = new_cfg.projects.values().next().unwrap();
        let (re_dir, re_scope) = new_home.vault_dir_for_entry(migrated_proj);
        let reopened = Vault::open(re_dir, re_scope).unwrap();
        let list = reopened.list_memories(10, 0).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].subject, "Portable migration check");

        drop(reopened);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    fn fake_path(root: &Path, name: &str) -> String {
        root.join(name).to_string_lossy().into_owned()
    }

    #[test]
    fn restore_rejects_mismatched_pax_size_header() {
        let tmp = std::env::temp_dir().join(format!("mc-pax-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let archive_path = tmp.join("forged.mcpack");
        {
            let mut tar_bytes = Vec::new();
            {
                let mut builder = tar::Builder::new(&mut tar_bytes);
                let payload = b"hello";
                // Write a PAX extended header claiming size=999 while the ustar header claims size=5.
                let pax_kv = b"12 size=999\n";
                let mut pax_hdr = tar::Header::new_ustar();
                pax_hdr.set_entry_type(tar::EntryType::XHeader);
                pax_hdr.set_size(pax_kv.len() as u64);
                pax_hdr.set_cksum();
                builder
                    .append_data(&mut pax_hdr, "PaxHeaders.0/a.txt", &pax_kv[..])
                    .unwrap();

                let mut hdr = tar::Header::new_ustar();
                hdr.set_entry_type(tar::EntryType::Regular);
                hdr.set_size(payload.len() as u64);
                hdr.set_cksum();
                builder
                    .append_data(&mut hdr, "a.txt", &payload[..])
                    .unwrap();
                builder.finish().unwrap();
            }
            let file = fs::File::create(&archive_path).unwrap();
            let mut gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            gz.write_all(&tar_bytes).unwrap();
            gz.finish().unwrap();
        }
        let target = Home::open(tmp.join("dest")).unwrap();
        let err = restore_pack(
            &archive_path,
            &target,
            &RestoreOptions {
                passphrase: "synthetic-passphrase",
                remaps: &[],
                apply: false,
                restore_workstation: false,
                recreate_project_dirs: false,
                target_user_home: None,
                sync_adapters: false,
            },
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.to_lowercase().contains("pax size")
                || err.to_lowercase().contains("size mismatch")
                || err.to_lowercase().contains("unexpected")
                || err.to_lowercase().contains("eof"),
            "unexpected error: {err}"
        );
        let _ = fs::remove_dir_all(&tmp);
    }
}
