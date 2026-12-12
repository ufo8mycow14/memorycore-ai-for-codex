//! Single central MemoryCore v2 home (`C:\MemoryCore`), config, project resolution, and privacy modes.
use crate::McResult;
use crate::crypto::{atomic_write, harden_private_dir, sha256_str};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BriefMode {
    /// Compile a static Markdown brief under the configured estimated-token budget.
    #[default]
    Compiled,
    /// Strict zero-plaintext mode for sensitive projects (NDIS, ART, Family Tree, legal, FOI, medical, tax).
    /// Only a 1-line `mc recall` pointer is ever placed in markdown; zero project memory text touches plaintext files.
    PointerOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectEntry {
    pub slug: String,
    pub path: String,
    #[serde(default)]
    pub vault_id: String,
    #[serde(default)]
    pub brief_mode: BriefMode,
    #[serde(default = "yes")]
    pub capture_enabled: bool,
    #[serde(default = "yes")]
    pub consolidation_enabled: bool,
    #[serde(default = "yes")]
    pub disable_on_external_context: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "schema_ver")]
    pub schema_version: u32,
    #[serde(default = "default_workspaces")]
    pub workspaces: Vec<String>,
    #[serde(default = "default_brief_tokens")]
    pub brief_max_tokens: usize,
    #[serde(default = "default_idle_hours")]
    pub consolidation_idle_hours: u64,
    #[serde(default = "default_min_quota")]
    pub consolidation_min_quota_percent: f64,
    #[serde(default = "default_max_backups")]
    pub max_rolling_backups: usize,
    #[serde(default)]
    pub sensitive_keywords: Vec<String>,
    #[serde(default)]
    pub projects: BTreeMap<String, ProjectEntry>,
}

fn schema_ver() -> u32 {
    2
}
fn default_workspaces() -> Vec<String> {
    Vec::new()
}
fn default_brief_tokens() -> usize {
    crate::DEFAULT_BRIEF_TOKENS
}
fn default_idle_hours() -> u64 {
    24
}
fn default_min_quota() -> f64 {
    crate::MIN_QUOTA_PERCENT
}
fn default_max_backups() -> usize {
    3
}

pub fn default_sensitive_keywords() -> Vec<String> {
    [
        "ndis",
        "art-",
        "art_",
        "family-tree",
        "family_tree",
        "family tree",
        "genealogy",
        "familytree",
        "financial",
        "finance",
        "gramps",
        "foi",
        "legal",
        "litigation",
        "complaint",
        "evidence",
        "support-coordination",
        "hrc",
        "court",
        "medical",
        "clinical",
        "dentist",
        "dental",
        "health",
        "hospital",
        "doctor",
        "tax",
        "banking",
        "evidence-portal",
        "parental",
        "privacy",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn valid_storage_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        && !matches!(
            lower.as_str(),
            "con" | "nul" | "aux" | "prn" | "user_preferences"
        )
        && !(lower.len() == 4
            && (lower.starts_with("com") || lower.starts_with("lpt"))
            && lower.as_bytes()[3].is_ascii_digit())
}

impl Config {
    pub(crate) fn validate_project_bindings(&self) -> McResult<()> {
        let mut slugs = BTreeSet::new();
        let mut paths = BTreeSet::new();
        let mut vaults = BTreeSet::new();
        for (slug, entry) in &self.projects {
            let path = Path::new(&entry.path);
            let vault_id = if entry.vault_id.is_empty() {
                Home::canonical_project_id("project", path)
            } else {
                entry.vault_id.to_ascii_lowercase()
            };
            if slug != &entry.slug
                || !valid_storage_name(slug)
                || !valid_storage_name(&vault_id)
                || !path.is_absolute()
                || !slugs.insert(slug.to_ascii_lowercase())
                || !paths.insert(normalize_path_key(path))
                || !vaults.insert(vault_id)
            {
                return Err("invalid or ambiguous project storage binding".into());
            }
        }
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: 2,
            workspaces: default_workspaces(),
            brief_max_tokens: default_brief_tokens(),
            consolidation_idle_hours: 24,
            consolidation_min_quota_percent: crate::MIN_QUOTA_PERCENT,
            max_rolling_backups: 3,
            sensitive_keywords: default_sensitive_keywords(),
            projects: BTreeMap::new(),
        }
    }
}

/// The single self-contained central directory (`C:\MemoryCore` by default).
#[derive(Debug, Clone)]
pub struct Home {
    pub root: PathBuf,
}

impl Home {
    pub fn resolve(override_home: Option<PathBuf>) -> PathBuf {
        if let Some(p) = override_home {
            return p;
        }
        if let Ok(env_p) = std::env::var("MEMORYCORE_HOME") {
            let trimmed = env_p.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        #[cfg(windows)]
        {
            PathBuf::from(r"C:\MemoryCore")
        }
        #[cfg(not(windows))]
        {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".memorycore")
        }
    }

    pub fn open(root: PathBuf) -> McResult<Self> {
        let home = Self { root };
        home.ensure_layout()?;
        Ok(home)
    }

    pub fn ensure_layout(&self) -> McResult<()> {
        harden_private_dir(&self.root)?;
        for sub in ["bin", "models", "vaults", "briefs", "instructions", "state"] {
            fs::create_dir_all(self.root.join(sub))?;
        }
        if !self.config_path().is_file() {
            self.save_config(&Config::default())?;
        }
        Ok(())
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.root.join("bin")
    }
    pub fn models_dir(&self) -> PathBuf {
        self.root.join("models")
    }
    pub fn vaults_dir(&self) -> PathBuf {
        self.root.join("vaults")
    }
    pub fn briefs_dir(&self) -> PathBuf {
        self.root.join("briefs")
    }
    pub fn instructions_dir(&self) -> PathBuf {
        self.root.join("instructions")
    }
    pub fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }
    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    pub fn load_config(&self) -> McResult<Config> {
        if !self.config_path().is_file() {
            return Ok(Config::default());
        }
        let raw = fs::read_to_string(self.config_path())?;
        let mut cfg: Config = toml::from_str(&raw)?;
        cfg.validate_project_bindings()?;
        if cfg.sensitive_keywords.is_empty() {
            cfg.sensitive_keywords = default_sensitive_keywords();
        }
        Ok(cfg)
    }

    pub fn save_config(&self, cfg: &Config) -> McResult<()> {
        let _lock = self.lock_config()?;
        let latest = self.load_config()?;
        let merged = merge_config_snapshot(latest, cfg);
        self.write_config_if_changed(&merged)
    }

    pub fn canonical_project_id(namespace: &str, canonical_path: &Path) -> String {
        let norm = normalize_path_key(canonical_path);
        let scope_hash = sha256_str(&format!("{namespace}\0{norm}"));
        scope_hash[..32].to_owned()
    }

    pub fn vault_dir_for(&self, namespace: &str, canonical_path: &Path) -> (PathBuf, String) {
        let id = Self::canonical_project_id(namespace, canonical_path);
        let scope = format!("{namespace}:{id}");
        (self.vaults_dir().join(&id), scope)
    }

    /// Resolve a registered project's stable vault directory and scope (survives cross-device path remaps!).
    pub fn vault_dir_for_entry(&self, entry: &ProjectEntry) -> (PathBuf, String) {
        let id = if !entry.vault_id.is_empty() {
            entry.vault_id.clone()
        } else {
            Self::canonical_project_id("project", Path::new(&entry.path))
        };
        let scope = format!("project:{id}");
        (self.vaults_dir().join(&id), scope)
    }

    pub(crate) fn current_registration<'config>(
        &self,
        cfg: &'config Config,
        bound: &ProjectEntry,
    ) -> McResult<&'config ProjectEntry> {
        cfg.projects
            .get(&bound.slug)
            .filter(|current| {
                normalize_path_key(Path::new(&current.path))
                    == normalize_path_key(Path::new(&bound.path))
                    && self.vault_dir_for_entry(current) == self.vault_dir_for_entry(bound)
            })
            .ok_or_else(|| "project registration changed; reopen the project before writing".into())
    }

    pub fn prefs_vault_dir(&self) -> (PathBuf, String) {
        let id = "user_preferences".to_owned();
        (
            self.vaults_dir().join(&id),
            "user_preferences:global".to_owned(),
        )
    }

    pub fn brief_path_for_slug(&self, slug: &str) -> PathBuf {
        self.briefs_dir().join(format!("{slug}.md"))
    }

    /// Resolve a target path to its canonical project root (git root, marker root, or project dir).
    pub fn resolve_project_root(&self, raw_path: &Path, cfg: &Config) -> McResult<PathBuf> {
        let canonical = fs::canonicalize(raw_path)?;
        let canonical = strip_win_verbatim(&canonical);
        if !canonical.is_dir() {
            return Err("project path must be an existing directory".into());
        }
        // Resolve workspace boundaries first so workspace containers (<ws> or <ws>/projects)
        // never prefix-hijack distinct child projects underneath them.
        let workspace_roots: Vec<PathBuf> = cfg
            .workspaces
            .iter()
            .filter_map(|w| fs::canonicalize(w).ok().map(|p| strip_win_verbatim(&p)))
            .collect();
        let is_container = |p: &Path| -> bool {
            let np = normalize_path_key(p);
            workspace_roots.iter().any(|w| {
                normalize_path_key(w) == np || normalize_path_key(&w.join("projects")) == np
            })
        };
        // Check registered projects first (deepest matching non-container prefix, or exact match).
        let norm_target = normalize_path_key(&canonical);
        let mut best_reg: Option<(usize, PathBuf)> = None;
        for entry in cfg.projects.values() {
            let p = PathBuf::from(&entry.path);
            let norm_p = normalize_path_key(&p);
            let is_exact = norm_target == norm_p;
            let is_child = norm_target.starts_with(&format!("{norm_p}\\"))
                || norm_target.starts_with(&format!("{norm_p}/"));
            if is_exact || (is_child && !is_container(&p)) {
                let len = norm_p.len();
                if best_reg.as_ref().is_none_or(|(b, _)| len > *b) {
                    best_reg = Some((len, p));
                }
            }
        }
        if let Some((_, p)) = best_reg {
            return Ok(p);
        }
        // Walk up looking for `.git` or project markers within configured workspace boundaries.
        let mut cur = canonical.as_path();
        loop {
            if is_container(cur) {
                break;
            }
            if cur.join(".git").exists()
                || cur.join("AGENTS.md").is_file()
                || cur.join("Cargo.toml").is_file()
                || cur.join("pyproject.toml").is_file()
                || cur.join("package.json").is_file()
            {
                return Ok(cur.to_path_buf());
            }
            match cur.parent() {
                Some(p) if p != cur => cur = p,
                _ => break,
            }
        }
        Ok(canonical)
    }

    /// Classify whether a project path must stay `PointerOnly` (zero plaintext brief) for privacy.
    pub fn classify_brief_mode(path: &Path, cfg: &Config) -> BriefMode {
        let lowered = path.to_string_lossy().to_lowercase();
        let mut keywords = default_sensitive_keywords()
            .into_iter()
            .chain(cfg.sensitive_keywords.iter().cloned());
        if lowered
            .split(|ch: char| !ch.is_alphanumeric())
            .any(|word| word == "art")
            || keywords.any(|kw| lowered.contains(&kw.to_lowercase()))
        {
            BriefMode::PointerOnly
        } else {
            BriefMode::Compiled
        }
    }

    pub fn slug_for_path(path: &Path) -> String {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("project");
        let mut slug: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        while slug.contains("--") {
            slug = slug.replace("--", "-");
        }
        let trimmed = slug.trim_matches('-');
        let base = if trimmed.is_empty() {
            "project"
        } else {
            trimmed
        };
        let short_hash = &sha256_str(&normalize_path_key(path))[..6];
        format!("{base}-{short_hash}")
    }

    pub fn ensure_project_registered(
        &self,
        cfg: &mut Config,
        project_root: &Path,
        override_mode: Option<BriefMode>,
    ) -> McResult<ProjectEntry> {
        let clean = strip_win_verbatim(&fs::canonicalize(project_root)?);
        let norm = normalize_path_key(&clean);
        let _lock = self.lock_config()?;
        let mut latest = self.load_config()?;
        // Registration can be the first operation after a caller has configured its
        // in-memory workspace list. Preserve those additions while retaining newer
        // registrations and privacy settings already written by another process.
        merge_registration_settings(&mut latest, cfg);
        let path_mode = Self::classify_brief_mode(&clean, &latest);
        if let Some(existing) = latest
            .projects
            .values_mut()
            .find(|p| normalize_path_key(Path::new(&p.path)) == norm)
        {
            let effective_mode = if path_mode == BriefMode::PointerOnly
                || existing.brief_mode == BriefMode::PointerOnly
                || override_mode == Some(BriefMode::PointerOnly)
            {
                BriefMode::PointerOnly
            } else {
                BriefMode::Compiled
            };
            if existing.brief_mode != effective_mode {
                existing.brief_mode = effective_mode;
            }
            let entry = existing.clone();
            self.write_config_if_changed(&latest)?;
            *cfg = latest;
            return Ok(entry);
        }
        let mut slug = Self::slug_for_path(&clean);
        let vault_id = Self::canonical_project_id("project", &clean);
        if latest.projects.contains_key(&slug) {
            slug.push('-');
            slug.push_str(&vault_id);
            if latest.projects.contains_key(&slug) {
                return Err("project slug already belongs to another project".into());
            }
        }
        let mode =
            if Self::effective_brief_mode(&clean, &latest, BriefMode::Compiled, override_mode)
                == BriefMode::PointerOnly
            {
                BriefMode::PointerOnly
            } else {
                BriefMode::Compiled
            };
        let entry = ProjectEntry {
            slug: slug.clone(),
            path: clean.to_string_lossy().into_owned(),
            vault_id,
            brief_mode: mode,
            capture_enabled: true,
            consolidation_enabled: true,
            disable_on_external_context: true,
        };
        latest.projects.insert(slug, entry.clone());
        self.write_config_if_changed(&latest)?;
        *cfg = latest;
        Ok(entry)
    }

    /// Keep pointer-only sticky and prevent explicit compiled overrides from bypassing classification.
    pub fn effective_brief_mode(
        path: &Path,
        cfg: &Config,
        existing_mode: BriefMode,
        override_mode: Option<BriefMode>,
    ) -> BriefMode {
        if Self::classify_brief_mode(path, cfg) == BriefMode::PointerOnly
            || existing_mode == BriefMode::PointerOnly
            || override_mode == Some(BriefMode::PointerOnly)
        {
            BriefMode::PointerOnly
        } else {
            BriefMode::Compiled
        }
    }

    pub(crate) fn with_config_lock<T>(&self, action: impl FnOnce() -> McResult<T>) -> McResult<T> {
        let _lock = self.lock_config()?;
        action()
    }

    fn write_config_if_changed(&self, cfg: &Config) -> McResult<()> {
        cfg.validate_project_bindings()?;
        for entry in cfg.projects.values().filter(|entry| {
            Self::effective_brief_mode(Path::new(&entry.path), cfg, entry.brief_mode, None)
                == BriefMode::PointerOnly
        }) {
            let brief_path = self.brief_path_for_slug(&entry.slug);
            if let Err(error) = fs::remove_file(&brief_path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(format!(
                    "cannot remove plaintext brief for pointer-only project {} at {}: {error}",
                    entry.slug,
                    brief_path.display()
                )
                .into());
            }
        }
        let rendered = toml::to_string_pretty(cfg)?;
        if fs::read_to_string(self.config_path()).ok().as_deref() != Some(rendered.as_str()) {
            atomic_write(&self.config_path(), rendered.as_bytes())?;
        }
        Ok(())
    }

    fn lock_config(&self) -> McResult<File> {
        fs::create_dir_all(self.state_dir())?;
        let lock_path = self.state_dir().join("config.lock");

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            loop {
                match OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .read(true)
                    .write(true)
                    .share_mode(0)
                    .open(&lock_path)
                {
                    Ok(file) => return Ok(file),
                    Err(error) if matches!(error.raw_os_error(), Some(32 | 33)) => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }

        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;

            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&lock_path)?;
            // SAFETY: the file remains open for the lifetime of this guard.
            let result = unsafe { flock(file.as_raw_fd(), 2) };
            if result == -1 {
                return Err(io::Error::last_os_error().into());
            }
            Ok(file)
        }

        #[cfg(not(any(windows, unix)))]
        {
            let _ = (lock_path, OpenOptions::new());
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "interprocess config locking is unavailable on this platform",
            )
            .into())
        }
    }
}

fn merge_config_snapshot(mut latest: Config, requested: &Config) -> Config {
    latest.schema_version = requested.schema_version;
    latest.workspaces = requested.workspaces.clone();
    latest.brief_max_tokens = requested.brief_max_tokens;
    latest.consolidation_idle_hours = requested.consolidation_idle_hours;
    latest.consolidation_min_quota_percent = requested.consolidation_min_quota_percent;
    latest.max_rolling_backups = requested.max_rolling_backups;

    let mut keywords = BTreeSet::new();
    for keyword in latest
        .sensitive_keywords
        .into_iter()
        .chain(requested.sensitive_keywords.iter().cloned())
    {
        keywords.insert(keyword.to_lowercase());
    }
    latest.sensitive_keywords = keywords.into_iter().collect();

    let mut merged_projects = latest.projects.clone();
    for (slug, requested_entry) in &requested.projects {
        let prior = latest.projects.get(slug).or_else(|| {
            latest
                .projects
                .values()
                .find(|entry| same_project(entry, requested_entry))
        });
        let prior_mode = prior.map(|entry| entry.brief_mode).unwrap_or_default();
        let prior_slug = prior.map(|entry| entry.slug.clone());
        let mut entry = requested_entry.clone();
        entry.brief_mode = Home::effective_brief_mode(
            Path::new(&entry.path),
            &latest,
            prior_mode,
            Some(entry.brief_mode),
        );
        if let Some(prior_slug) = prior_slug.filter(|prior_slug| prior_slug != slug) {
            merged_projects.remove(&prior_slug);
        }
        merged_projects.insert(slug.clone(), entry);
    }
    latest.projects = merged_projects;
    latest
}

fn merge_registration_settings(latest: &mut Config, requested: &Config) {
    let mut workspaces: BTreeMap<String, String> = latest
        .workspaces
        .iter()
        .chain(requested.workspaces.iter())
        .map(|path| (normalize_path_key(Path::new(path)), path.clone()))
        .collect();
    latest.workspaces = std::mem::take(&mut workspaces).into_values().collect();

    let mut keywords: BTreeSet<String> = latest
        .sensitive_keywords
        .iter()
        .chain(requested.sensitive_keywords.iter())
        .map(|keyword| keyword.to_lowercase())
        .collect();
    latest.sensitive_keywords = std::mem::take(&mut keywords).into_iter().collect();
}

fn same_project(left: &ProjectEntry, right: &ProjectEntry) -> bool {
    (!left.vault_id.is_empty() && left.vault_id == right.vault_id)
        || normalize_path_key(Path::new(&left.path)) == normalize_path_key(Path::new(&right.path))
}

#[cfg(unix)]
#[link(name = "c")]
unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

pub fn normalize_path_key(path: &Path) -> String {
    let s = strip_win_verbatim(path).to_string_lossy().into_owned();
    let trimmed = s.trim_end_matches(['\\', '/']);
    #[cfg(windows)]
    {
        trimmed.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        trimmed.to_owned()
    }
}

pub fn strip_win_verbatim(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_sensitive_projects_as_pointer_only() {
        let cfg = Config::default();
        for name in [
            "genealogy",
            "familytree",
            "Financial records",
            "finance",
            "ART case",
            "ART",
        ] {
            assert_eq!(
                Home::classify_brief_mode(Path::new(name), &cfg),
                BriefMode::PointerOnly
            );
        }
        assert_eq!(
            Home::classify_brief_mode(Path::new(r"C:\Work\projects\medical-records"), &cfg),
            BriefMode::PointerOnly
        );
        assert_eq!(
            Home::classify_brief_mode(Path::new(r"C:\Work\projects\family-tree"), &cfg),
            BriefMode::PointerOnly
        );
        assert_eq!(
            Home::classify_brief_mode(Path::new(r"C:\Work\projects\legal-foi-case"), &cfg),
            BriefMode::PointerOnly
        );
        assert_eq!(
            Home::classify_brief_mode(Path::new(r"C:\Work\projects\open-source-app"), &cfg),
            BriefMode::Compiled
        );
    }

    #[test]
    fn invalid_storage_bindings_fail_before_any_brief_or_vault_access() {
        let mut cfg = Config::default();
        let path = std::env::temp_dir().join("sample");
        let entry = ProjectEntry {
            slug: "sample-1".into(),
            path: path.to_string_lossy().into_owned(),
            vault_id: "vault-1".into(),
            brief_mode: BriefMode::Compiled,
            capture_enabled: true,
            consolidation_enabled: true,
            disable_on_external_context: true,
        };
        cfg.projects.insert(entry.slug.clone(), entry.clone());
        cfg.validate_project_bindings().unwrap();
        for bad in [
            "..",
            "../sibling",
            "other/child",
            "C:drive",
            "a:b",
            "user_preferences",
            "NUL",
        ] {
            let mut invalid = cfg.clone();
            invalid.projects.get_mut(&entry.slug).unwrap().vault_id = bad.to_owned();
            assert!(invalid.validate_project_bindings().is_err());
            let mut other = entry.clone();
            other.slug = bad.to_owned();
            invalid.projects.clear();
            invalid.projects.insert(other.slug.clone(), other);
            assert!(invalid.validate_project_bindings().is_err());
        }
        let mut other = entry;
        other.slug = "sample-2".into();
        other.path.push_str("-2");
        cfg.projects.insert(other.slug.clone(), other);
        assert!(cfg.validate_project_bindings().is_err());
    }

    #[test]
    fn sensitive_classification_overrides_compiled_registration() {
        let tmp = std::env::temp_dir().join(format!("mc-home-sensitive-{}", std::process::id()));
        let home = Home::open(tmp.join("home")).unwrap();
        let path = tmp.join("clinical-project");
        fs::create_dir_all(&path).unwrap();

        let mut cfg = home.load_config().unwrap();
        let entry = home
            .ensure_project_registered(&mut cfg, &path, Some(BriefMode::Compiled))
            .unwrap();

        assert_eq!(entry.brief_mode, BriefMode::PointerOnly);
        assert_eq!(
            Home::effective_brief_mode(&path, &cfg, entry.brief_mode, Some(BriefMode::Compiled)),
            BriefMode::PointerOnly
        );
    }

    #[test]
    fn custom_sensitive_keywords_cannot_disable_builtin_protection() {
        let cfg = Config {
            sensitive_keywords: vec!["custom-private".into()],
            ..Config::default()
        };

        assert_eq!(
            Home::classify_brief_mode(Path::new("projects/ndis-case"), &cfg),
            BriefMode::PointerOnly
        );
    }

    #[test]
    fn registration_and_stale_config_saves_keep_latest_projects_and_privacy() {
        let tmp =
            std::env::temp_dir().join(format!("mc-home-merge-{}", uuid::Uuid::new_v4().simple()));
        let home_a = Home::open(tmp.join("home")).unwrap();
        let home_b = home_a.clone();
        let protected_path = tmp.join("projects").join("private-project");
        let second_path = tmp.join("projects").join("second-project");
        let third_path = tmp.join("projects").join("third-project");
        fs::create_dir_all(&protected_path).unwrap();
        fs::create_dir_all(&second_path).unwrap();
        fs::create_dir_all(&third_path).unwrap();
        let stale_config = home_a.load_config().unwrap();

        let mut current = home_b.load_config().unwrap();
        home_b
            .ensure_project_registered(&mut current, &protected_path, None)
            .unwrap();
        home_b
            .ensure_project_registered(&mut current, &protected_path, Some(BriefMode::PointerOnly))
            .unwrap();
        home_b
            .ensure_project_registered(&mut current, &second_path, None)
            .unwrap();

        home_a.save_config(&stale_config).unwrap();
        let mut stale_config = stale_config;
        let third = home_a
            .ensure_project_registered(&mut stale_config, &third_path, None)
            .unwrap();
        let config_file = home_a.config_path();
        let modified_before = fs::metadata(&config_file).unwrap().modified().unwrap();
        home_a
            .ensure_project_registered(&mut stale_config, &third_path, None)
            .unwrap();
        let modified_after = fs::metadata(&config_file).unwrap().modified().unwrap();

        let latest = home_a.load_config().unwrap();
        assert_eq!(
            latest.projects[&Home::slug_for_path(&protected_path)].brief_mode,
            BriefMode::PointerOnly
        );
        assert!(
            latest
                .projects
                .contains_key(&Home::slug_for_path(&second_path))
        );
        assert!(latest.projects.contains_key(&third.slug));
        assert_eq!(modified_before, modified_after);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn concurrent_registrations_do_not_overwrite_each_other() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let tmp = std::env::temp_dir().join(format!(
            "mc-home-concurrent-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = Home::open(tmp.join("home")).unwrap();
        let home_a = home.clone();
        let home_b = home.clone();
        let first_path = tmp.join("projects").join("first-project");
        let second_path = tmp.join("projects").join("second-project");
        let first_slug = Home::slug_for_path(&first_path);
        let second_slug = Home::slug_for_path(&second_path);
        fs::create_dir_all(&first_path).unwrap();
        fs::create_dir_all(&second_path).unwrap();
        let barrier = Arc::new(Barrier::new(3));

        let first_barrier = Arc::clone(&barrier);
        let first = thread::spawn(move || {
            let mut cfg = home_a.load_config().unwrap();
            first_barrier.wait();
            home_a
                .ensure_project_registered(&mut cfg, &first_path, None)
                .unwrap();
        });
        let second_barrier = Arc::clone(&barrier);
        let second = thread::spawn(move || {
            let mut cfg = home_b.load_config().unwrap();
            second_barrier.wait();
            home_b
                .ensure_project_registered(&mut cfg, &second_path, None)
                .unwrap();
        });

        barrier.wait();
        first.join().unwrap();
        second.join().unwrap();

        let latest = home.load_config().unwrap();
        assert!(latest.projects.contains_key(&first_slug));
        assert!(latest.projects.contains_key(&second_slug));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pointer_only_classification_survives_re_registration_and_restore_override() {
        let tmp = std::env::temp_dir().join(format!("mc-home-sticky-{}", std::process::id()));
        let home = Home::open(tmp.join("home")).unwrap();
        let path = tmp.join("ordinary-project");
        fs::create_dir_all(&path).unwrap();

        let mut cfg = home.load_config().unwrap();
        let initial = home
            .ensure_project_registered(&mut cfg, &path, Some(BriefMode::PointerOnly))
            .unwrap();
        let restored = home
            .ensure_project_registered(&mut cfg, &path, Some(BriefMode::Compiled))
            .unwrap();

        assert_eq!(initial.brief_mode, BriefMode::PointerOnly);
        assert_eq!(restored.brief_mode, BriefMode::PointerOnly);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn workspace_container_registration_never_hijacks_child_projects() {
        let base =
            std::env::temp_dir().join(format!("mc-home-container-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = Home::open(base.join("mc-home")).unwrap();
        let ws = base.join("workspace");
        let projects_dir = ws.join("projects");
        let child_app = projects_dir.join("child-app");
        let child_sub = child_app.join("src");
        fs::create_dir_all(&child_sub).unwrap();

        let mut cfg = home.load_config().unwrap();
        cfg.workspaces = vec![ws.to_string_lossy().into_owned()];
        // Simulate legacy registration of the `<ws>/projects` container folder itself
        home.ensure_project_registered(&mut cfg, &projects_dir, Some(BriefMode::PointerOnly))
            .unwrap();

        // Exact path to container still resolves to container
        let r_container = home.resolve_project_root(&projects_dir, &cfg).unwrap();
        assert_eq!(
            normalize_path_key(&r_container),
            normalize_path_key(&projects_dir)
        );

        // Unregistered child project MUST NOT collapse into `<ws>/projects`!
        let r_child = home.resolve_project_root(&child_app, &cfg).unwrap();
        assert_eq!(normalize_path_key(&r_child), normalize_path_key(&child_app));

        // Once child project is registered, its nested subdirs still resolve to child project
        home.ensure_project_registered(&mut cfg, &child_app, Some(BriefMode::Compiled))
            .unwrap();
        let r_sub = home.resolve_project_root(&child_sub, &cfg).unwrap();
        assert_eq!(normalize_path_key(&r_sub), normalize_path_key(&child_app));
        let _ = fs::remove_dir_all(&base);
    }
}
