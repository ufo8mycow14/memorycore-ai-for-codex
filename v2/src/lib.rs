//! Project-scoped encrypted memory for local AI applications.
#[cfg(all(not(debug_assertions), not(feature = "sqlcipher")))]
compile_error!("MemoryCore release builds require SQLCipher vault encryption");
pub mod adapters;
pub mod brief;
pub mod capture;
pub mod chat_policy;
pub mod crypto;
pub mod evidence;
pub mod format;
pub mod home;
pub mod mcp;
pub mod migrate;
pub mod policy;
pub mod review;
pub mod rollover;
pub mod semantic;
pub mod upgrade_v1;
pub mod vault;
pub mod workstation;

use std::error::Error;

pub type McResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROFILE_NAME: &str = "memorycore-v2-encrypted-local";
pub const MIN_IDLE_SECONDS: u64 = 24 * 60 * 60;
pub const MIN_QUOTA_PERCENT: f64 = 25.0;
pub const DEFAULT_BRIEF_TOKENS: usize = 320;
pub const DEFAULT_RECALL_TOKENS: usize = 500;
pub const EMBEDDING_DIMS: usize = 384;

pub fn utc_now() -> String {
    utc_string(jiff::Timestamp::now())
}

fn utc_string(timestamp: jiff::Timestamp) -> String {
    timestamp.to_string().replace('Z', "+00:00")
}
