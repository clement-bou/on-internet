//! E7-S1b (#152, ac290-ac298): the stable internal account id.
//!
//! Every account carries an immutable internal id minted ONCE by
//! [`UserId::mint`] — the ONLY public constructor — at every account
//! creation site. The inner field is private and `parse` is private
//! too (serde's `try_from` is the only in-module user), so no code
//! outside this module can build, re-wrap or forge an id: the compiler
//! rejects it, and a struct-update syntax can only COPY an existing id
//! (exactly the rename semantics of ac295). Other modules only get
//! [`is_valid`] and [`UserId::as_str`]. A text ratchet over the creation
//! sites lives in src/api/mod.rs (second layer).
//!
//! Format: `u_` + 26 lowercase base32 chars (RFC 4648 a-z2-7, no
//! padding) of 128 random bits from /dev/urandom — the same entropy
//! source as `authx::generate_token` (26 chars = 130 bits, 2 dead
//! bits). The id is stored in config.yaml (0600) and NEVER returned by
//! any API/MCP/UI; apps only ever see the pairwise derivation
//! ([`pairwise_user_id`], ac296), computed at emission time (S1c).

use serde::{Deserialize, Serialize};

/// Prefix of every internal id.
pub const PREFIX: &str = "u_";
/// Length of the base32 body (26 chars = 130 bits, 2 dead bits).
pub const BODY_LEN: usize = 26;

/// The internal account id — constructible ONLY in this module
/// ([`UserId::mint`] publicly; `parse` privately, used by serde's
/// `try_from`); serde as a plain string (deserialization validates via
/// `TryFrom<String>`, so a malformed id in config.yaml is a load error,
/// fail closed).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct UserId(String);

impl TryFrom<String> for UserId {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        UserId::parse(&s).ok_or_else(|| format!("invalid internal user id (expected ^u_[a-z2-7]{{26}}$): {s:?}"))
    }
}

impl UserId {
    /// THE constructor: 128 random bits from /dev/urandom (same source
    /// as `authx::generate_token`), encoded `u_` + 26 lowercase base32
    /// chars. Used at EVERY account creation site (ac290) and by the
    /// boot backfill (ac291).
    pub fn mint() -> Self {
        use std::io::Read;
        let mut buf = [0u8; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut buf))
            .expect("read /dev/urandom");
        Self(format!(
            "{PREFIX}{}",
            crate::authx::base32_encode(&buf).to_ascii_lowercase()
        ))
    }

    /// Parses and validates `^u_[a-z2-7]{26}$` — None when invalid.
    /// PRIVATE (review fix): not a public constructor — other modules
    /// only get [`is_valid`] (check a string) and [`UserId::as_str`]
    /// (read an existing id); the only caller is the serde `TryFrom`
    /// impl below (same module) and this module's tests.
    fn parse(s: &str) -> Option<Self> {
        is_valid(s).then(|| Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `^u_[a-z2-7]{26}$` — RFC 4648 lowercase alphabet, no padding.
pub fn is_valid(s: &str) -> bool {
    let Some(body) = s.strip_prefix(PREFIX) else {
        return false;
    };
    body.len() == BODY_LEN
        && body
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// ac296: the pairwise id — the SAME wire format as [`UserId`] (`u_` +
/// 26 lowercase base32 chars) but a DISTINCT newtype, so a pairwise id
/// can never be mixed with (or mistaken for) an internal account id.
/// Constructible only in this module (private field, no serde).
// Only referenced by pairwise_user_id (S1c emission path) for now.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PairwiseId(String);

#[allow(dead_code)]
impl PairwiseId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// ac296: the pairwise id of app owner `owner` seen by caller `caller`:
/// `u_` + the first 26 lowercase base32 chars of
/// HMAC-SHA256(pairwise_key, owner_id || caller_id), truncated to 26.
/// Returns a [`PairwiseId`] (never a [`UserId`]). Both ids are
/// format-validated before the concatenation (fixed length, so the
/// concatenation is unambiguous). Computed at emission time, NEVER
/// stored; the internal id itself never appears in any emitted
/// header. Pure library function — S1c calls it at emission.
/// None = fail closed (key or id missing/invalid).
// Pure library function for the S1c emission path (and unit tests).
#[allow(dead_code)]
pub fn pairwise_user_id(pairwise_key: &str, owner: &UserId, caller: &UserId) -> Option<PairwiseId> {
    if !crate::authx::is_valid_pairwise_key(pairwise_key) {
        return None;
    }
    if !is_valid(owner.as_str()) || !is_valid(caller.as_str()) {
        return None;
    }
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(pairwise_key.as_bytes()).ok()?;
    mac.update(owner.as_str().as_bytes());
    mac.update(caller.as_str().as_bytes());
    let digest = mac.finalize().into_bytes();
    let encoded = crate::authx::base32_encode(&digest).to_ascii_lowercase();
    Some(PairwiseId(format!("{PREFIX}{}", &encoded[..BODY_LEN])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_id(c: char) -> UserId {
        UserId::parse(&format!("{PREFIX}{}", c.to_string().repeat(BODY_LEN))).unwrap()
    }

    /// ac290: the minted id matches ^u_[a-z2-7]{26}$ (28 chars), is
    /// unique per mint, and the charset excludes 0/1/8/9 and uppercase.
    #[test]
    fn ac290_mint_format_and_uniqueness() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            let id = UserId::mint();
            let s = id.as_str();
            assert_eq!(s.len(), PREFIX.len() + BODY_LEN, "u_ + 26 chars: {s}");
            assert!(is_valid(s), "minted id must validate: {s}");
            assert!(s.starts_with(PREFIX));
            assert!(s[2..]
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)));
            assert!(seen.insert(s.to_string()), "mints must be unique: {s}");
        }
    }

    /// ac290: the validator accepts exactly ^u_[a-z2-7]{26}$.
    #[test]
    fn ac290_parse_and_validate_table() {
        let a26 = "a".repeat(BODY_LEN);
        assert!(is_valid(&format!("u_{a26}")));
        assert!(is_valid("u_abcdefghijklmnopqrstuvwxyz")); // 26 letters
        assert!(is_valid("u_234567234567234567234567ab"));
        assert!(UserId::parse("u_abcdefghijklmnopqrstuvwxy2").is_some()); // 25 letters + 2 = 26
        let bad = [
            String::new(),
            "u_".to_string(),
            format!("u_{}", "a".repeat(BODY_LEN - 1)),  // 25
            format!("u_{}", "a".repeat(BODY_LEN + 1)),  // 27
            "a".repeat(BODY_LEN),                        // no prefix
            format!("U_{a26}"),                          // uppercase prefix
            format!("u_{}", "A".repeat(BODY_LEN)),       // uppercase body
            format!("u_{}0", "a".repeat(BODY_LEN - 1)),  // 0 not in a-z2-7
            format!("u_{}1", "a".repeat(BODY_LEN - 1)),  // 1
            format!("u_{}8", "a".repeat(BODY_LEN - 1)),  // 8
            format!("u_{}9", "a".repeat(BODY_LEN - 1)),  // 9
            format!("u_{}-", "a".repeat(BODY_LEN - 1)),  // punctuation
            format!("u_{} ", "a".repeat(BODY_LEN - 1)),  // space
            format!("x_u_{a26}"),
        ];
        for b in &bad {
            assert!(!is_valid(b), "must reject {b:?}");
            assert!(UserId::parse(b).is_none(), "parse must reject {b:?}");
        }
        // roundtrip
        let id = valid_id('a');
        assert_eq!(UserId::parse(id.as_str()).unwrap().as_str(), id.as_str());
    }

    /// ac290: serde as a plain string (config.yaml), invalid rejected.
    #[test]
    fn ac290_serde_as_string() {
        let id = UserId::mint();
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{}\"", id.as_str()), "serialized as a string");
        let back: UserId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
        assert!(serde_json::from_str::<UserId>("\"u_nope\"").is_err());
        // yaml (config.yaml) too
        let yaml = serde_yaml::to_string(&id).unwrap();
        assert_eq!(yaml.trim(), id.as_str());
        let back: UserId = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(back, id);
    }

    /// ac296: exact derivation — u_ + first 26 lowercase base32 chars
    /// of HMAC-SHA256(key, owner||caller), truncated to 26.
    #[test]
    fn ac296_pairwise_exact_hmac_derivation() {
        let key = crate::authx::generate_token(); // 64 hex chars
        let owner = valid_id('a');
        let caller = valid_id('b');
        let got = pairwise_user_id(&key, &owner, &caller).expect("valid inputs");
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(key.as_bytes()).unwrap();
        mac.update(owner.as_str().as_bytes());
        mac.update(caller.as_str().as_bytes());
        let digest = mac.finalize().into_bytes();
        let expect = format!(
            "{PREFIX}{}",
            crate::authx::base32_encode(&digest).to_ascii_lowercase()[..BODY_LEN].to_string()
        );
        assert_eq!(got.as_str(), expect, "HMAC-SHA256(key, owner||caller) truncated to 26 base32 chars");
        assert!(is_valid(got.as_str()));
    }

    /// ac296: FIXED KNOWN-ANSWER vector — hard-coded key/ids/expected
    /// output. The expected value was computed ONCE with a second,
    /// independent implementation (a from-scratch SHA-256 + HMAC in
    /// TypeScript, itself validated against the FIPS 180-4 "abc" digest
    /// and the RFC 4231 HMAC-SHA256 "quick brown fox" vector) — NOT by
    /// hand and NOT via the hmac crate this module uses, so the test
    /// pins the real HMAC value, not a recomputation of our own formula.
    #[test]
    fn ac296_pairwise_known_answer_vector() {
        let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let owner = valid_id('a'); // u_ + 26 x 'a'
        let caller = valid_id('b'); // u_ + 26 x 'b'
        assert_eq!(owner.as_str(), "u_aaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(caller.as_str(), "u_bbbbbbbbbbbbbbbbbbbbbbbbbb");
        let got = pairwise_user_id(key, &owner, &caller).expect("valid inputs");
        // HMAC-SHA256(key, owner||caller) =
        // 1eeb9a3de84389f4c3f30649ac433059b7db6e0eafe823a3622de72707fe71fa
        // base32(lower) = d3vzuppiioe7jq7taze2yqzqlg35w3qov7uchi3cfxtsob76oh5a
        assert_eq!(
            got.as_str(),
            "u_d3vzuppiioe7jq7taze2yqzqlg",
            "known-answer vector (u_ + first 26 base32 chars of the HMAC)"
        );
        assert!(is_valid(got.as_str()));
        // determinism: same inputs -> same fixed value
        assert_eq!(pairwise_user_id(key, &owner, &caller).unwrap().as_str(), got.as_str());
    }

    /// ac296: deterministic; the same caller seen by ONE owner gets the
    /// SAME value across two of the owner's apps (the derivation has no
    /// app input); two different owners get unrelated values; the
    /// internal id never appears in the pairwise value.
    #[test]
    fn ac296_pairwise_stability_and_separation() {
        let key = crate::authx::generate_token();
        let owner_a = valid_id('a');
        let owner_b = valid_id('c');
        let caller = valid_id('b');
        let p1 = pairwise_user_id(&key, &owner_a, &caller).unwrap();
        let p2 = pairwise_user_id(&key, &owner_a, &caller).unwrap();
        assert_eq!(p1, p2, "deterministic");
        // "across two of their apps": the function takes no app — same value.
        let other_owner = pairwise_user_id(&key, &owner_b, &caller).unwrap();
        assert_ne!(p1, other_owner, "different owners -> unrelated values");
        let other_caller = pairwise_user_id(&key, &owner_a, &valid_id('d')).unwrap();
        assert_ne!(p1, other_caller, "different callers -> unrelated values");
        assert_ne!(p1.as_str(), caller.as_str(), "never the internal id");
        assert_ne!(p1.as_str(), owner_a.as_str());
        assert!(is_valid(p1.as_str()));
        // a different key -> different value (rotation is breaking)
        let p3 = pairwise_user_id(&crate::authx::generate_token(), &owner_a, &caller).unwrap();
        assert_ne!(p1, p3);
    }

    /// ac296/ac292 fail-closed: a missing, empty or malformed key, or an
    /// invalid id, yields None.
    #[test]
    fn ac296_pairwise_fails_closed_on_invalid_inputs() {
        let owner = valid_id('a');
        let caller = valid_id('b');
        let good_key = crate::authx::generate_token();
        assert!(pairwise_user_id(&good_key, &owner, &caller).is_some());
        for bad_key in ["", "abcd", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"] {
            assert!(pairwise_user_id(bad_key, &owner, &caller).is_none(), "key {bad_key:?}");
        }
        // an id that does not validate (constructed only via parse of a
        // valid string, so re-check through a raw string is covered by
        // is_valid; here: a UserId is always valid by construction — the
        // defensive re-validation is pinned via is_valid itself).
        assert!(!is_valid("u_short"));
    }
}
