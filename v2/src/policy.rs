//! Credential, secret, private key, cookie, and sensitive-token screening and redaction.
use crate::McResult;
use regex::Regex;
use std::sync::OnceLock;

struct Rule {
    name: &'static str,
    regex: Regex,
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            Rule {
                name: "pem_private_key",
                regex: Regex::new(r"(?is)-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----.*?-----END\s+[A-Z0-9 ]*PRIVATE KEY-----").unwrap(),
            },
            Rule {
                name: "pem_header",
                regex: Regex::new(r"(?i)-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED)?\s*PRIVATE KEY-----").unwrap(),
            },
            Rule {
                name: "openai_or_anthropic_key",
                regex: Regex::new(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b").unwrap(),
            },
            Rule {
                name: "github_token",
                regex: Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b").unwrap(),
            },
            Rule {
                name: "aws_access_key",
                regex: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
            },
            Rule {
                name: "google_api_key",
                regex: Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap(),
            },
            Rule {
                name: "slack_token",
                regex: Regex::new(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b").unwrap(),
            },
            Rule {
                name: "jwt",
                regex: Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b").unwrap(),
            },
            Rule {
                name: "bearer_auth",
                regex: Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b").unwrap(),
            },
            Rule {
                name: "secret_assignment",
                regex: Regex::new(r#"(?i)\b(?:password|passphrase|passwd|api[_ -]?key|client[_ -]?secret|access[_ -]?token|refresh[_ -]?token|id[_ -]?token|auth[_ -]?token|private[_ -]?key|secret[_ -]?key|session[_ -]?(?:cookie|token)|cookie|authorization|secret|token|credentials?)\s*["']?\s*[:=]\s*["']?[^\s"',;}{]{6,}"#).unwrap(),
            },
            Rule {
                name: "url_credentials",
                regex: Regex::new(r"(?i)\bhttps?://[^/\s:@]{1,64}:[^/\s@]{4,128}@").unwrap(),
            },
        ]
    })
}

/// Rejects any text containing prohibited secrets, credentials, control characters, or excessive length.
pub fn check_curated_text(text: &str, max_len: usize) -> McResult<()> {
    if text.len() > max_len {
        return Err(format!("text exceeds maximum bound of {max_len} bytes").into());
    }
    if text.bytes().any(|b| b == 0) {
        return Err("null bytes are not permitted".into());
    }
    for rule in rules() {
        if rule
            .regex
            .find_iter(text)
            .any(|m| !m.as_str().contains("[REDACTED"))
        {
            return Err(format!("rejected by secret screening ({})", rule.name).into());
        }
    }
    if has_luhn_card_number(text) {
        return Err("rejected by secret screening (payment_card)".into());
    }
    Ok(())
}

/// Redact credentials from captured conversation text; returns `(clean_text, redaction_count)`.
pub fn redact_text(input: &str, max_len: usize) -> (String, usize) {
    let truncated: String = if input.len() > max_len {
        let mut end = max_len;
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        input[..end].to_owned()
    } else {
        input.to_owned()
    };
    let mut current = truncated.replace('\0', "");
    let mut count = 0usize;
    for rule in rules() {
        let mut matched_any = false;
        let replaced = rule
            .regex
            .replace_all(&current, |caps: &regex::Captures<'_>| {
                let s = &caps[0];
                if s.contains("[REDACTED") {
                    s.to_owned()
                } else {
                    count += 1;
                    matched_any = true;
                    format!("[REDACTED:{}]", rule.name)
                }
            });
        if matched_any {
            current = replaced.into_owned();
        }
    }
    if has_luhn_card_number(&current) {
        static CARD_RE: OnceLock<Regex> = OnceLock::new();
        let re = CARD_RE.get_or_init(|| Regex::new(r"\b(?:\d[ -]?){13,19}\b").unwrap());
        current = re
            .replace_all(&current, |caps: &regex::Captures<'_>| {
                let s = &caps[0];
                let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
                if (13..=19).contains(&digits.len()) && luhn_valid(&digits) {
                    count += 1;
                    "[REDACTED:payment_card]".to_owned()
                } else {
                    s.to_owned()
                }
            })
            .into_owned();
    }
    (current, count)
}

fn has_luhn_card_number(text: &str) -> bool {
    static CARD_RE: OnceLock<Regex> = OnceLock::new();
    let re = CARD_RE.get_or_init(|| Regex::new(r"\b(?:\d[ -]?){13,19}\b").unwrap());
    for m in re.find_iter(text) {
        let digits: Vec<u32> = m.as_str().chars().filter_map(|c| c.to_digit(10)).collect();
        if (13..=19).contains(&digits.len()) && luhn_valid(&digits) {
            return true;
        }
    }
    false
}

fn luhn_valid(digits: &[u32]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = d;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screens_and_redacts_secrets_cleanly() {
        assert!(check_curated_text("Normal architectural decision.", 512).is_ok());
        assert!(check_curated_text("api_key=sk-proj-1234567890abcdefghij12345", 512).is_err());
        assert!(check_curated_text("-----BEGIN OPENSSH PRIVATE KEY-----", 512).is_err());
        let (clean, n) = redact_text("Use token=supersecret123456 for login", 512);
        assert!(n >= 1);
        assert!(!clean.contains("supersecret123456"));
        assert!(clean.contains("[REDACTED:"));
    }
}
