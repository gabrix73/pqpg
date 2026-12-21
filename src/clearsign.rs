use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{SigningKey, VerifyingKey};
use thiserror::Error;

use crate::crypto::{sign_data, verify_data};

pub const CLEARSIGN_BEGIN: &str = "-----BEGIN PQPG SIGNED MESSAGE-----";
pub const CLEARSIGN_SIG_BEGIN: &str = "-----BEGIN PQPG SIGNATURE-----";
pub const CLEARSIGN_SIG_END: &str = "-----END PQPG SIGNATURE-----";
pub const CLEARSIGN_HASH_VALUE: &str = "Ed25519";

#[derive(Error, Debug)]
pub enum ClearsignError {
    #[error("missing clearsign begin header")]
    MissingBeginHeader,
    #[error("missing blank separator line after clearsign headers")]
    MissingHeaderSeparator,
    #[error("unsupported or missing Hash header (expected Ed25519)")]
    InvalidHashHeader,
    #[error("missing signature begin header")]
    MissingSignatureBegin,
    #[error("missing signature end footer")]
    MissingSignatureEnd,
    #[error("multiple clearsign signature blocks are not allowed")]
    MultipleBlocks,
    #[error("unexpected trailing data after signature footer")]
    TrailingData,
    #[error("invalid base64 in signature block: {0}")]
    Base64Error(#[from] base64::DecodeError),
    #[error("invalid signature length: expected 64 bytes, got {0}")]
    InvalidSignatureLength(usize),
    #[error("invalid header line inside clearsign header block")]
    InvalidHeaderLine,
    #[error("unexpected line inside signature block")]
    InvalidSignatureLine,
    #[error("signature verification failed")]
    VerificationFailed,
}

/// Normalize line endings to LF, strip trailing newlines, and trim trailing
/// ASCII spaces/tabs from every line so SMTP/MIME/Usenet transport preserves signatures.
pub fn canonicalize_clearsign_text(text: &str) -> String {
    let lf = text.replace("\r\n", "\n").replace('\r', "\n");
    let stripped = lf.trim_end_matches('\n');
    stripped
        .split('\n')
        .map(|line| line.trim_end_matches(|c| c == ' ' || c == '\t'))
        .collect::<Vec<_>>()
        .join("\n")
}

fn dash_escape(canonical_text: &str) -> String {
    if canonical_text.is_empty() {
        return String::new();
    }
    canonical_text
        .split('\n')
        .map(|line| {
            if line.starts_with('-') {
                format!("- {}", line)
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn dash_unescape(raw_body: &str) -> String {
    raw_body
        .split('\n')
        .map(|line| line.strip_prefix("- ").unwrap_or(line))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Produce a PQPG Ed25519 clearsigned ASCII armor block.
pub fn encode_clearsign(text: &str, sig_bytes: &[u8]) -> Result<String, ClearsignError> {
    if sig_bytes.len() != 64 {
        return Err(ClearsignError::InvalidSignatureLength(sig_bytes.len()));
    }

    let canonical = canonicalize_clearsign_text(text);
    let escaped = dash_escape(&canonical);
    let b64 = B64.encode(sig_bytes);

    let mut out = String::with_capacity(escaped.len() + b64.len() + 160);
    out.push_str(CLEARSIGN_BEGIN);
    out.push('\n');
    out.push_str("Hash: ");
    out.push_str(CLEARSIGN_HASH_VALUE);
    out.push_str("\n\n");
    if !escaped.is_empty() {
        out.push_str(&escaped);
        out.push('\n');
    }
    out.push_str(CLEARSIGN_SIG_BEGIN);
    out.push_str("\n\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(CLEARSIGN_SIG_END);
    out.push('\n');
    Ok(out)
}

/// Sign UTF-8 text and return a clearsigned PQPG message.
pub fn clearsign_text(signing_key: &SigningKey, text: &str) -> Result<String, ClearsignError> {
    let canonical = canonicalize_clearsign_text(text);
    let sig = sign_data(signing_key, canonical.as_bytes());
    encode_clearsign(&canonical, &sig)
}

/// Parse a clearsigned PQPG message and return (canonical_plaintext, signature_bytes).
pub fn decode_clearsign(armored: &str) -> Result<(String, Vec<u8>), ClearsignError> {
    let lf = armored.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = lf.split('\n').collect();

    let begin_matches: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| **l == CLEARSIGN_BEGIN)
        .map(|(i, _)| i)
        .collect();
    if begin_matches.is_empty() {
        return Err(ClearsignError::MissingBeginHeader);
    }
    if begin_matches.len() > 1 {
        return Err(ClearsignError::MultipleBlocks);
    }
    let begin_idx = begin_matches[0];
    if lines[..begin_idx].iter().any(|l| !l.trim().is_empty()) {
        return Err(ClearsignError::MissingBeginHeader);
    }

    let sig_begin_matches: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| **l == CLEARSIGN_SIG_BEGIN)
        .map(|(i, _)| i)
        .collect();
    if sig_begin_matches.is_empty() {
        return Err(ClearsignError::MissingSignatureBegin);
    }
    if sig_begin_matches.len() > 1 {
        return Err(ClearsignError::MultipleBlocks);
    }
    let sig_begin_idx = sig_begin_matches[0];

    let sig_end_matches: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| **l == CLEARSIGN_SIG_END)
        .map(|(i, _)| i)
        .collect();
    if sig_end_matches.is_empty() {
        return Err(ClearsignError::MissingSignatureEnd);
    }
    if sig_end_matches.len() > 1 {
        return Err(ClearsignError::MultipleBlocks);
    }
    let sig_end_idx = sig_end_matches[0];

    if !(begin_idx < sig_begin_idx && sig_begin_idx < sig_end_idx) {
        return Err(ClearsignError::MissingSignatureBegin);
    }

    if lines[sig_end_idx + 1..].iter().any(|l| !l.trim().is_empty()) {
        return Err(ClearsignError::TrailingData);
    }

    // Parse header section between CLEARSIGN_BEGIN and the first blank line
    let header_slice = &lines[begin_idx + 1..sig_begin_idx];
    let sep_rel = header_slice
        .iter()
        .position(|l| l.is_empty())
        .ok_or(ClearsignError::MissingHeaderSeparator)?;

    let mut found_hash = false;
    for hline in &header_slice[..sep_rel] {
        if let Some(val) = hline.strip_prefix("Hash:") {
            if val.trim() != CLEARSIGN_HASH_VALUE {
                return Err(ClearsignError::InvalidHashHeader);
            }
            found_hash = true;
        } else if !hline.contains(':') {
            return Err(ClearsignError::InvalidHeaderLine);
        }
    }
    if !found_hash {
        return Err(ClearsignError::InvalidHashHeader);
    }

    // Body section: lines after separator up to CLEARSIGN_SIG_BEGIN
    let body_lines = &header_slice[sep_rel + 1..];
    let raw_body = body_lines.join("\n");
    let unescaped = dash_unescape(&raw_body);
    let canonical = canonicalize_clearsign_text(&unescaped);

    // Signature section
    let mut clean_b64 = String::new();
    for line in &lines[sig_begin_idx + 1..sig_end_idx] {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains(':') {
            return Err(ClearsignError::InvalidSignatureLine);
        }
        clean_b64.push_str(trimmed);
    }

    let sig_bytes = B64.decode(clean_b64)?;
    if sig_bytes.len() != 64 {
        return Err(ClearsignError::InvalidSignatureLength(sig_bytes.len()));
    }

    Ok((canonical, sig_bytes))
}

/// Verify a clearsigned PQPG message against a verifying key and return canonical plaintext.
pub fn verify_clearsign(
    verifying_key: &VerifyingKey,
    armored: &str,
) -> Result<String, ClearsignError> {
    let (canonical, sig_bytes) = decode_clearsign(armored)?;
    verify_data(verifying_key, canonical.as_bytes(), &sig_bytes)
        .map_err(|_| ClearsignError::VerificationFailed)?;
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::PrivateKey;

    #[test]
    fn test_clearsign_roundtrip_and_dash_escape() {
        let (sk, pk) = PrivateKey::generate();
        let text = "Hello Usenet!\n- item one\n-----BEGIN FAKE-----\n\n-- \nGab Virebent\n";
        let signed = clearsign_text(&sk.ed25519_sk, text).expect("clearsign failed");

        assert!(signed.contains(CLEARSIGN_BEGIN));
        assert!(signed.contains("Hash: Ed25519"));
        assert!(signed.contains("\n- - item one\n"));
        assert!(signed.contains("\n- -----BEGIN FAKE-----\n"));
        assert!(signed.contains("\n- --\n"));
        assert!(signed.contains(CLEARSIGN_SIG_BEGIN));
        assert!(signed.contains(CLEARSIGN_SIG_END));

        let recovered = verify_clearsign(&pk.ed25519_pk, &signed).expect("verify failed");
        assert_eq!(recovered, canonicalize_clearsign_text(text));
    }

    #[test]
    fn test_clearsign_crlf_and_trailing_whitespace_normalization() {
        let (sk, pk) = PrivateKey::generate();
        let text = "Line one   \nLine two\t\n\n";
        let signed = clearsign_text(&sk.ed25519_sk, text).expect("clearsign failed");
        let crlf_signed = signed.replace('\n', "\r\n") + "\r\n";

        let recovered = verify_clearsign(&pk.ed25519_pk, &crlf_signed).expect("verify CRLF failed");
        assert_eq!(recovered, "Line one\nLine two");
    }

    #[test]
    fn test_clearsign_empty_body() {
        let (sk, pk) = PrivateKey::generate();
        let signed = clearsign_text(&sk.ed25519_sk, "").expect("empty clearsign failed");
        let recovered = verify_clearsign(&pk.ed25519_pk, &signed).expect("empty verify failed");
        assert_eq!(recovered, "");
    }

    #[test]
    fn test_clearsign_tamper_and_wrong_key_rejected() {
        let (sk1, pk1) = PrivateKey::generate();
        let (_sk2, pk2) = PrivateKey::generate();
        let signed = clearsign_text(&sk1.ed25519_sk, "Approve payment 100 EUR\n")
            .expect("clearsign failed");

        let tampered = signed.replace("100 EUR", "900 EUR");
        assert!(verify_clearsign(&pk1.ed25519_pk, &tampered).is_err());
        assert!(verify_clearsign(&pk2.ed25519_pk, &signed).is_err());
    }

    #[test]
    fn test_clearsign_rejects_malformed_and_trailing_garbage() {
        let (sk, pk) = PrivateKey::generate();
        let signed = clearsign_text(&sk.ed25519_sk, "hello").expect("clearsign failed");

        let with_trailing = format!("{}evil extra text\n", signed);
        assert!(verify_clearsign(&pk.ed25519_pk, &with_trailing).is_err());

        let bad_hash = signed.replace("Hash: Ed25519", "Hash: SHA256");
        assert!(verify_clearsign(&pk.ed25519_pk, &bad_hash).is_err());

        let doubled = format!("{}\n{}", signed, signed);
        assert!(verify_clearsign(&pk.ed25519_pk, &doubled).is_err());

        let missing_footer = signed.replace(CLEARSIGN_SIG_END, "");
        assert!(verify_clearsign(&pk.ed25519_pk, &missing_footer).is_err());
    }
}
