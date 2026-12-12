//! Native engine components; each port is checked against the reference engine.
pub mod admin;
mod answerability;
pub mod backup;
pub mod chat_lifecycle;
mod checkpoint;
pub mod codec;
pub mod database;
pub mod exact;
pub mod generation;
pub mod graph;
pub mod knowledge;
pub mod policy;
pub mod portable;
pub mod recovery;
pub mod retention;
pub mod routing;
pub mod service;
pub mod vectors;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub fn ensure(condition: bool, message: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}

pub fn canonical(value: &serde_json::Value, ascii: bool) -> Result<String> {
    let text = serde_json::to_string(value)?;
    if !ascii {
        return Ok(text);
    }
    let mut out = String::new();
    for c in text.chars() {
        if c <= '\u{007e}' {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    Ok(out)
}

pub fn json(raw: &str) -> Result<serde_json::Value> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let value = crate::unique_arguments(&mut de)?;
    de.end()?;
    Ok(value)
}

pub fn sha(raw: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(raw).to_vec()
}

fn parse_instant(text: &str) -> Result<jiff::Timestamp> {
    static WIRE_TIME: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$").unwrap()
    });
    ensure(WIRE_TIME.is_match(text), "invalid timestamp")?;
    Ok(text.parse()?)
}

fn wire_time(instant: jiff::Timestamp) -> String {
    instant.strftime("%Y-%m-%dT%H:%M:%S+00:00").to_string()
}

pub fn now() -> String {
    wire_time(jiff::Timestamp::now())
}

pub fn timestamp(text: &str) -> Result<String> {
    Ok(wire_time(parse_instant(text)?))
}

pub fn after_days(days: i64, base: &str) -> Result<String> {
    let seconds = days.checked_mul(86_400).ok_or("invalid interval")?;
    let duration = jiff::SignedDuration::from_secs(seconds);
    Ok(wire_time(parse_instant(base)?.checked_add(duration)?))
}

#[cfg(test)]
mod time_tests {
    use super::*;

    #[test]
    fn normalises_offsets_and_fractional_seconds_before_date_arithmetic() {
        let base = "2024-03-01T00:30:01.999999999+10:30";
        assert_eq!(timestamp(base).unwrap(), "2024-02-29T14:00:01+00:00");
        assert_eq!(after_days(1, base).unwrap(), "2024-03-01T14:00:01+00:00");
        assert_eq!(after_days(-1, base).unwrap(), "2024-02-28T14:00:01+00:00");
        assert_eq!(
            timestamp("1969-12-31T23:59:59.9Z").unwrap(),
            "1969-12-31T23:59:59+00:00"
        );
        assert_eq!(now().len(), 25);
    }

    #[test]
    fn rejects_ambiguous_clocks_and_overflow() {
        for text in [
            "2024-02-30T12:00:00Z",
            "2024-01-01T12:00",
            "2024-01-01T00:00:00+24:00",
            "2024-01-01T00:00:00Z[UTC]",
        ] {
            assert!(timestamp(text).is_err());
        }
        for days in [i64::MIN, i64::MAX, 5_000_000] {
            assert!(after_days(days, "2024-02-29T00:00:00Z").is_err());
        }
    }
}
