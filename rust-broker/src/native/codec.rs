use super::{Result, ensure};
use std::collections::BTreeSet;
use std::io::Write;
pub const MAX_DECOMPRESSED: usize = 8 * 1024 * 1024 + 65536;

pub fn compress(raw: &[u8]) -> Result<Vec<u8>> {
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(raw)?;
    let zipped = z.finish()?;
    let (marker, data) = if zipped.len() < raw.len() {
        (b'Z', zipped.as_slice())
    } else {
        (b'N', raw)
    };
    let mut result = vec![marker];
    result.extend_from_slice(data);
    Ok(result)
}

pub fn decompress(blob: &[u8]) -> Result<Vec<u8>> {
    if blob.is_empty() {
        return Ok(Vec::new());
    }
    match blob[0] {
        b'N' => {
            ensure(blob.len() - 1 <= MAX_DECOMPRESSED, "decompression limit")?;
            Ok(blob[1..].to_vec())
        }
        b'Z' => {
            let data = &blob[1..];
            let mut decompressor = flate2::Decompress::new(true);
            let mut output = Vec::with_capacity(data.len().saturating_mul(2).min(64 * 1024));
            let mut buf = [0u8; 8192];
            loop {
                let before_in = decompressor.total_in() as usize;
                let before_out = decompressor.total_out();
                let status = decompressor.decompress(
                    &data[before_in..],
                    &mut buf,
                    flate2::FlushDecompress::None,
                )?;
                let produced = (decompressor.total_out() - before_out) as usize;
                ensure(
                    output.len().saturating_add(produced) <= MAX_DECOMPRESSED,
                    "invalid compressed boundaries",
                )?;
                output.extend_from_slice(&buf[..produced]);
                match status {
                    flate2::Status::StreamEnd => {
                        ensure(
                            decompressor.total_in() == data.len() as u64,
                            "invalid compressed boundaries",
                        )?;
                        return Ok(output);
                    }
                    flate2::Status::Ok | flate2::Status::BufError => {
                        if decompressor.total_in() as usize == before_in && produced == 0 {
                            return Err("incomplete compressed stream".into());
                        }
                    }
                }
            }
        }
        _ => Err("unknown compression marker".into()),
    }
}

pub fn varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let b = (value & 127) as u8;
        value >>= 7;
        out.push(b | if value != 0 { 128 } else { 0 });
        if value == 0 {
            break;
        }
    }
}

pub fn read_varint(raw: &[u8], offset: &mut usize) -> Result<u64> {
    let mut result = 0u64;
    for shift in (0..=63).step_by(7) {
        let b = *raw.get(*offset).ok_or("truncated varint")?;
        *offset += 1;
        ensure(shift != 63 || b <= 1, "varint overflow")?;
        result |= u64::from(b & 127) << shift;
        if b & 128 == 0 {
            return Ok(result);
        }
    }
    Err("invalid varint".into())
}

pub fn encode_raw(fields: [&str; 5]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(
        3 + fields
            .iter()
            .map(|f| f.trim().len() + 2)
            .sum::<usize>(),
    );
    raw.extend_from_slice(b"BM1");
    for f in fields {
        let f = f.trim().as_bytes();
        varint(f.len() as u64, &mut raw);
        raw.extend_from_slice(f);
    }
    raw
}

pub fn encode(fields: [&str; 5]) -> Result<Vec<u8>> {
    compress(&encode_raw(fields))
}

pub fn decode_raw(raw: &[u8]) -> Result<[String; 5]> {
    ensure(raw.starts_with(b"BM1"), "invalid wire version")?;
    let mut offset = 3;
    let mut fields = Vec::with_capacity(5);
    for _ in 0..5 {
        let len = usize::try_from(read_varint(raw, &mut offset)?)?;
        let end = offset.checked_add(len).ok_or("invalid field length")?;
        fields
            .push(std::str::from_utf8(raw.get(offset..end).ok_or("truncated field")?)?.to_owned());
        offset = end;
    }
    ensure(offset == raw.len(), "trailing wire data")?;
    fields.try_into().map_err(|_| "invalid wire fields".into())
}

pub fn decode(blob: &[u8]) -> Result<[String; 5]> {
    decode_raw(&decompress(blob)?)
}

pub fn tokenize(value: &str) -> BTreeSet<String> {
    let mut clean = String::with_capacity(value.len());
    for c in value.chars() {
        if c.is_alphanumeric() {
            clean.extend(c.to_lowercase());
        } else {
            clean.push(' ');
        }
    }
    let mut words: BTreeSet<String> = clean
        .split_whitespace()
        .filter(|s| s.chars().count() > 1)
        .map(str::to_owned)
        .collect();
    for word in words.clone() {
        if word.len() > 4 && word.is_ascii() && word.chars().all(char::is_alphabetic) {
            if let Some(stem) = word.strip_suffix("ies") {
                words.insert(format!("{stem}y"));
            } else if word.ends_with('s') && !["ss", "us", "is"].iter().any(|s| word.ends_with(s)) {
                words.insert(word[..word.len() - 1].into());
            }
        }
    }
    for stop in [
        "the", "and", "for", "with", "from", "this", "that", "what", "where", "does", "are", "is",
        "of", "to", "in",
    ] {
        words.remove(stop);
    }
    words
}

pub fn term_hash(token: &str) -> Vec<u8> {
    blake2b_simd::Params::new()
        .hash_length(8)
        .personal(b"BMemTerm")
        .hash(token.as_bytes())
        .as_bytes()
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrips_and_strict_boundaries() {
        for summary in ["short".into(), "long summary ".repeat(100)] {
            let value = encode(["subject", &summary, "detail", "keys", "source"]).unwrap();
            assert_eq!(decode(&value).unwrap()[1], summary.trim());
            let mut trailing = value.clone();
            trailing.push(1);
            assert!(decode(&trailing).is_err());
            assert!(decode(&value[..value.len() - 1]).is_err());
        }
        let mut offset = 0;
        assert!(read_varint(&[255; 11], &mut offset).is_err());
    }
    #[test]
    fn bounded_decompression() {
        let blob = compress(&vec![b'a'; MAX_DECOMPRESSED + 1]).unwrap();
        assert!(decompress(&blob).is_err());
        // Multi-chunk valid compressed payload (> 8192 byte internal buffer) round-trips cleanly.
        let large = b"Synthetic repeating content for multi-chunk zlib verification. ".repeat(400);
        let compressed = compress(&large).unwrap();
        assert_eq!(compressed[0], b'Z');
        assert_eq!(decompress(&compressed).unwrap(), large);
        // Truncation inside payload or footer must fail cleanly.
        assert!(decompress(&compressed[..compressed.len() - 1]).is_err());
        assert!(decompress(&compressed[..compressed.len() / 2]).is_err());
        // Trailing bytes after valid zlib stream must fail cleanly.
        let mut with_trailing = compressed.clone();
        with_trailing.push(0);
        assert!(decompress(&with_trailing).is_err());
        // Unicode lowercasing in tokenize matches expectations.
        let tokens = tokenize("Deployments: Stra\u{00df}e & POLICIES!");
        assert!(tokens.contains("deployment"));
        assert!(tokens.contains("policy"));
        assert!(tokens.contains("stra\u{00df}e"));
    }
}
