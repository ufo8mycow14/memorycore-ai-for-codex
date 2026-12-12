//! In-process semantic embeddings (pure-Rust WordPiece + optional ONNX Runtime bge-small-en-v1.5-int8)
//! paired with TurboVec 4-bit quantized vector search and deterministic subword fallback.
#[cfg(feature = "onnx")]
use crate::crypto::sha256_file;
use crate::{EMBEDDING_DIMS, McResult};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use turbovec::TurboQuantIndex;

#[cfg(feature = "onnx")]
use ort::{
    environment::Environment,
    session::{Session, builder::GraphOptimizationLevel},
    value::Tensor,
};

pub const BGE_QUERY_PREFIX: &str = "Represent this sentence for searching relevant passages: ";

/// Minimal pure-Rust BERT WordPiece tokenizer reading standard HuggingFace `tokenizer.json`.
pub struct WordPieceTokenizer {
    vocab: HashMap<String, i64>,
    cls_id: i64,
    sep_id: i64,
    unk_id: i64,
    max_len: usize,
}

impl WordPieceTokenizer {
    pub fn from_tokenizer_json(path: &Path, max_len: usize) -> McResult<Self> {
        let raw = fs::read_to_string(path)?;
        let val: serde_json::Value = serde_json::from_str(&raw)?;
        let vocab_obj = val
            .get("model")
            .and_then(|m| m.get("vocab"))
            .and_then(|v| v.as_object())
            .ok_or("tokenizer.json missing model.vocab")?;
        let mut vocab = HashMap::with_capacity(vocab_obj.len());
        for (k, v) in vocab_obj {
            if let Some(id) = v.as_i64() {
                vocab.insert(k.clone(), id);
            }
        }
        let cls_id = *vocab.get("[CLS]").unwrap_or(&101);
        let sep_id = *vocab.get("[SEP]").unwrap_or(&102);
        let unk_id = *vocab.get("[UNK]").unwrap_or(&100);
        Ok(Self {
            vocab,
            cls_id,
            sep_id,
            unk_id,
            max_len: max_len.max(16),
        })
    }

    pub fn encode(&self, text: &str) -> (Vec<i64>, Vec<i64>, Vec<i64>) {
        let mut ids = Vec::with_capacity(64);
        ids.push(self.cls_id);
        for word in basic_tokenize(&text.to_lowercase()) {
            if ids.len() + 1 >= self.max_len {
                break;
            }
            if word.chars().count() > 100 {
                ids.push(self.unk_id);
                continue;
            }
            let chars: Vec<char> = word.chars().collect();
            let mut start = 0usize;
            let mut sub_ids = Vec::new();
            let mut unknown = false;
            while start < chars.len() {
                let mut end = chars.len();
                let mut matched = None;
                while start < end {
                    let mut candidate = String::new();
                    if start > 0 {
                        candidate.push_str("##");
                    }
                    for &c in &chars[start..end] {
                        candidate.push(c);
                    }
                    if let Some(&id) = self.vocab.get(&candidate) {
                        matched = Some((id, end));
                        break;
                    }
                    end -= 1;
                }
                if let Some((id, next_start)) = matched {
                    sub_ids.push(id);
                    start = next_start;
                } else {
                    unknown = true;
                    break;
                }
            }
            if unknown {
                ids.push(self.unk_id);
            } else {
                for id in sub_ids {
                    if ids.len() + 1 >= self.max_len {
                        break;
                    }
                    ids.push(id);
                }
            }
        }
        ids.push(self.sep_id);
        let n = ids.len();
        (ids, vec![1i64; n], vec![0i64; n])
    }
}

fn basic_tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_whitespace() || ch.is_control() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else if is_punctuation(ch) {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            out.push(ch.to_string());
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn is_punctuation(ch: char) -> bool {
    let cp = ch as u32;
    (33..=47).contains(&cp)
        || (58..=64).contains(&cp)
        || (91..=96).contains(&cp)
        || (123..=126).contains(&cp)
        || ch.is_ascii_punctuation()
}

/// Deterministic zero-dependency 384-dim subword + word hashed random-projection vector.
/// Works identically across all platforms even without ONNX Runtime or model weights.
pub fn fallback_embed(text: &str) -> Vec<f32> {
    let mut vec = vec![0.0f32; EMBEDDING_DIMS];
    let lower = text.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 2)
        .take(256)
        .collect();
    for w in &words {
        accumulate_feature(&mut vec, w.as_bytes(), 1.5);
        let bytes = w.as_bytes();
        if bytes.len() >= 4 {
            for win in bytes.windows(4) {
                accumulate_feature(&mut vec, win, 0.6);
            }
        }
    }
    for pair in words.windows(2) {
        let bi = format!("{}|{}", pair[0], pair[1]);
        accumulate_feature(&mut vec, bi.as_bytes(), 1.0);
    }
    l2_normalize(&mut vec);
    vec
}

fn accumulate_feature(vec: &mut [f32], feature: &[u8], weight: f32) {
    let digest = Sha256::digest(feature);
    for slot in 0..4 {
        let off = slot * 4;
        let idx = u16::from_le_bytes([digest[off], digest[off + 1]]) as usize % EMBEDDING_DIMS;
        let sign = if digest[off + 2] & 1 == 0 { 1.0 } else { -1.0 };
        vec[idx] += sign * weight;
    }
}

pub fn l2_normalize(vec: &mut [f32]) {
    let norm = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 1e-12 {
        for v in vec.iter_mut() {
            *v /= norm;
        }
    }
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

pub fn encode_vector(vec: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vec.len() * 4);
    for &v in vec {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn decode_vector(bytes: &[u8]) -> Option<Vec<f32>> {
    if bytes.len() != EMBEDDING_DIMS * 4 {
        return None;
    }
    let mut out = Vec::with_capacity(EMBEDDING_DIMS);
    for chunk in bytes.as_chunks::<4>().0 {
        out.push(f32::from_le_bytes(*chunk));
    }
    out.iter().all(|value| value.is_finite()).then_some(out)
}

/// Rank candidate vectors against a query vector using TurboVec 4-bit quantized search.
pub fn turbovec_rank(
    query: &[f32],
    candidates: &[(String, Vec<f32>)],
    top_k: usize,
) -> Vec<(String, f32)> {
    if candidates.is_empty() || query.len() != EMBEDDING_DIMS || top_k == 0 {
        return Vec::new();
    }
    let k = top_k.min(candidates.len());
    if let Ok(mut idx) = TurboQuantIndex::new(EMBEDDING_DIMS, 4) {
        let mut flat = Vec::with_capacity(candidates.len() * EMBEDDING_DIMS);
        for (_, v) in candidates {
            if v.len() == EMBEDDING_DIMS {
                flat.extend_from_slice(v);
            } else {
                flat.extend(std::iter::repeat_n(0.0f32, EMBEDDING_DIMS));
            }
        }
        idx.add(&flat);
        let res = idx.search(query, k);
        if !res.indices.is_empty() {
            return res
                .indices
                .iter()
                .zip(res.scores.iter())
                .filter_map(|(&row_idx, &score)| {
                    usize::try_from(row_idx)
                        .ok()
                        .and_then(|i| candidates.get(i))
                        .map(|(id, _)| (id.clone(), score))
                })
                .collect();
        }
    }
    // Exact cosine fallback if TurboVec declines degenerate inputs.
    let mut scored: Vec<(String, f32)> = candidates
        .iter()
        .map(|(id, v)| (id.clone(), cosine_similarity(query, v)))
        .collect();
    scored.sort_by(|a, b| b.1.total_cmp(&a.1));
    scored.truncate(k);
    scored
}

pub struct SemanticEngine {
    models_dir: PathBuf,
    bin_dir: PathBuf,
    #[cfg(feature = "onnx")]
    onnx_state: Option<OnnxEmbedder>,
    attempted_onnx: bool,
    onnx_failed: bool,
    identity: Option<String>,
}

#[cfg(feature = "onnx")]
struct OnnxEmbedder {
    session: Session,
    tokenizer: WordPieceTokenizer,
}

#[cfg(feature = "onnx")]
fn shared_ort_env(dll: &Path) -> Option<Environment> {
    use std::sync::OnceLock;
    static ENV: OnceLock<Option<Environment>> = OnceLock::new();
    ENV.get_or_init(|| {
        let builder = ort::init_from(dll).ok()?;
        builder.with_name("memorycore-v2").build().ok()
    })
    .clone()
}

impl SemanticEngine {
    pub fn new(models_dir: PathBuf, bin_dir: PathBuf) -> Self {
        Self {
            models_dir,
            bin_dir,
            #[cfg(feature = "onnx")]
            onnx_state: None,
            attempted_onnx: false,
            onnx_failed: false,
            identity: None,
        }
    }

    pub fn onnx_files_present(&self) -> Option<(PathBuf, PathBuf, PathBuf)> {
        let model = self
            .models_dir
            .join("bge-small-en-v1.5-int8")
            .join("onnx")
            .join("model_int8.onnx");
        let tok = self
            .models_dir
            .join("bge-small-en-v1.5-int8")
            .join("tokenizer.json");
        let dll_name = if cfg!(windows) {
            "onnxruntime.dll"
        } else if cfg!(target_os = "macos") {
            "libonnxruntime.dylib"
        } else {
            "libonnxruntime.so"
        };
        let dll = [
            self.bin_dir.join(dll_name),
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join(dll_name)))
                .unwrap_or_default(),
        ]
        .into_iter()
        .find(|p| p.is_file())?;
        if model.is_file() && tok.is_file() {
            Some((dll, model, tok))
        } else {
            None
        }
    }

    /// Return a content-addressed identity for the embedding implementation that is ready to run.
    /// The vector store must use this identity rather than infer the producer from file presence.
    pub fn model_identity(&mut self) -> String {
        #[cfg(feature = "onnx")]
        if !self.onnx_failed && self.ensure_onnx().is_some() {
            if let Some(identity) = self.identity.as_ref() {
                return identity.clone();
            }
            if let Some((dll, model, tokenizer)) = self.onnx_files_present()
                && let (Ok(model_hash), Ok(tokenizer_hash), Ok(runtime_hash)) = (
                    sha256_file(&model),
                    sha256_file(&tokenizer),
                    sha256_file(&dll),
                )
            {
                let query_prefix_hash =
                    format!("{:x}", Sha256::digest(BGE_QUERY_PREFIX.as_bytes()));
                let identity = format!(
                    "bge-small-en-v1.5-int8:{model_hash}:{tokenizer_hash}:{runtime_hash}:{query_prefix_hash}:wordpiece-256-cls-l2-v1"
                );
                self.identity = Some(identity.clone());
                return identity;
            }
            self.fail_onnx();
        }
        "turbovec-subword-384-v1".to_owned()
    }

    /// Describe the engine currently selected for new embeddings.
    pub fn actual_mode(&mut self) -> &'static str {
        if self.model_identity().starts_with("bge-small-en-v1.5-int8:") {
            "onnx_bge_small_en_v1_5_int8"
        } else {
            "deterministic_subword_fallback"
        }
    }

    pub fn mode_label(&mut self) -> String {
        let identity = self.model_identity();
        if let Some(rest) = identity.strip_prefix("bge-small-en-v1.5-int8:") {
            let fingerprint = rest.chars().take(12).collect::<String>();
            format!("onnx-bge/{fingerprint}")
        } else {
            "deterministic-subword".to_owned()
        }
    }

    #[cfg(feature = "onnx")]
    fn ensure_onnx(&mut self) -> Option<&mut OnnxEmbedder> {
        if !self.attempted_onnx {
            self.attempted_onnx = true;
            if let Some((dll, model, tok_path)) = self.onnx_files_present()
                && let Ok(tokenizer) = WordPieceTokenizer::from_tokenizer_json(&tok_path, 256)
                && let Some(env) = shared_ort_env(&dll)
                && let Ok(sb) = Session::builder(&env)
                && let Ok(sb) = sb.with_optimization_level(GraphOptimizationLevel::Level1)
                && let Ok(sb) = sb.with_intra_threads(1)
                && let Ok(mut sb) = sb.with_memory_pattern(false)
                && let Ok(session) = sb.commit_from_file(&model)
            {
                self.onnx_state = Some(OnnxEmbedder { session, tokenizer });
            }
        }
        self.onnx_state.as_mut()
    }

    /// Release ONNX session memory immediately after batch work so daemon RAM stays minimal.
    pub fn unload(&mut self) {
        #[cfg(feature = "onnx")]
        {
            self.onnx_state = None;
        }
        self.attempted_onnx = false;
        self.onnx_failed = false;
        self.identity = None;
    }

    pub fn embed_passage(&mut self, text: &str) -> Vec<f32> {
        self.embed_raw(text)
    }

    pub fn embed_query(&mut self, query: &str) -> Vec<f32> {
        let use_onnx = self.model_identity().starts_with("bge-small-en-v1.5-int8:");
        if use_onnx {
            let vector = self.embed_raw(&format!("{BGE_QUERY_PREFIX}{query}"));
            if self.model_identity().starts_with("bge-small-en-v1.5-int8:") {
                vector
            } else {
                fallback_embed(query)
            }
        } else {
            self.embed_raw(query)
        }
    }

    fn embed_raw(&mut self, text: &str) -> Vec<f32> {
        #[cfg(feature = "onnx")]
        if !self.onnx_failed {
            let onnx_ready = self.ensure_onnx().is_some();
            if onnx_ready && let Some(embedding) = self.embed_onnx(text) {
                return embedding;
            }
            if onnx_ready {
                self.fail_onnx();
            }
        }
        fallback_embed(text)
    }

    #[cfg(feature = "onnx")]
    fn embed_onnx(&mut self, text: &str) -> Option<Vec<f32>> {
        let onnx = self.onnx_state.as_mut()?;
        let (ids, mask, ttype) = onnx.tokenizer.encode(text);
        let seq = ids.len();
        let t_ids = Tensor::from_array(([1usize, seq], ids)).ok()?;
        let t_mask = Tensor::from_array(([1usize, seq], mask)).ok()?;
        let t_type = Tensor::from_array(([1usize, seq], ttype)).ok()?;
        let outputs = onnx
            .session
            .run(ort::inputs![
                "input_ids" => t_ids,
                "attention_mask" => t_mask,
                "token_type_ids" => t_type,
            ])
            .ok()?;
        let (_, value) = outputs.iter().next()?;
        let (shape, data) = value.try_extract_tensor::<f32>().ok()?;
        if shape.len() != 3 || shape[2] as usize != EMBEDDING_DIMS || data.len() < EMBEDDING_DIMS {
            return None;
        }
        let mut embedding = data[..EMBEDDING_DIMS].to_vec();
        if embedding.iter().any(|value| !value.is_finite()) {
            return None;
        }
        l2_normalize(&mut embedding);
        Some(embedding)
    }

    #[cfg(feature = "onnx")]
    fn fail_onnx(&mut self) {
        self.onnx_state = None;
        self.onnx_failed = true;
        self.identity = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_embed_and_turbovec_rank_prefer_matching_topic() {
        let q = fallback_embed("encrypted sqlcipher backup verification");
        let c1 = fallback_embed("Verify encrypted SQLCipher backup before vault writes.");
        let c2 = fallback_embed("Recipe for banana bread with walnuts and cinnamon.");
        let ranked = turbovec_rank(&q, &[("m1".into(), c1), ("m2".into(), c2)], 2);
        assert_eq!(ranked[0].0, "m1");
        assert!(ranked[0].1 > ranked[1].1);
    }

    #[test]
    fn missing_onnx_assets_report_the_deterministic_producer() {
        let mut engine = SemanticEngine::new(
            std::env::temp_dir().join("memorycore-missing-models"),
            std::env::temp_dir().join("memorycore-missing-bin"),
        );
        assert_eq!(engine.model_identity(), "turbovec-subword-384-v1");
        assert_eq!(engine.actual_mode(), "deterministic_subword_fallback");
        assert_eq!(engine.mode_label(), "deterministic-subword");
        assert_eq!(
            engine.embed_passage("test producer mode"),
            fallback_embed("test producer mode")
        );
    }
}
