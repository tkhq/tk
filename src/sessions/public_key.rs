//! API key identifiers as the CLI accepts and prints them.

use std::{
    fmt::{self, Display, Formatter},
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use turnkey_api_key_stamper::{TurnkeyApiKey, TurnkeyP256ApiKey};
use turnkey_client::generated::external::data::v1::ApiKey;

use crate::{errors::InvalidInput, path_segment::PathSegment};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct CompressedPublicKey(String);

impl CompressedPublicKey {
    pub(crate) fn matches(&self, key: &ApiKey) -> bool {
        key.credential
            .as_ref()
            .is_some_and(|credential| credential.public_key.eq_ignore_ascii_case(&self.0))
    }
}

impl FromStr for CompressedPublicKey {
    type Err = InvalidInput;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let key = text.trim().to_ascii_lowercase();
        let valid = key.len() == 66
            && (key.starts_with("02") || key.starts_with("03"))
            && key.chars().all(|c| c.is_ascii_hexdigit());
        if valid {
            Ok(Self(key))
        } else {
            Err(InvalidInput(
                "must be a compressed P256 public key: 66 hex characters starting with 02 or 03"
                    .into(),
            ))
        }
    }
}

impl TryFrom<String> for CompressedPublicKey {
    type Error = InvalidInput;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<&TurnkeyP256ApiKey> for CompressedPublicKey {
    fn from(key: &TurnkeyP256ApiKey) -> Self {
        Self(hex::encode(key.compressed_public_key()))
    }
}

impl Display for CompressedPublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PathSegment for CompressedPublicKey {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) enum ApiKeyId {
    P256(CompressedPublicKey),
    MlDsa44(MlDsa44KeyId),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MlDsa44KeyId(String);

impl ApiKeyId {
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::P256(CompressedPublicKey(key)) => key,
            Self::MlDsa44(MlDsa44KeyId(id)) => id,
        }
    }

    pub(crate) fn matches(&self, key: &ApiKey) -> bool {
        key.credential
            .as_ref()
            .is_some_and(|credential| credential.public_key.eq_ignore_ascii_case(self.as_str()))
    }

    pub(crate) fn registration(&self) -> String {
        match self {
            Self::P256(key) => format!("public key {key} (API_KEY_CURVE_P256)"),
            Self::MlDsa44(MlDsa44KeyId(id)) => {
                format!("the ML-DSA-44 public key with key ID {id} (API_KEY_CURVE_ML_DSA_44)")
            }
        }
    }
}

impl From<&TurnkeyApiKey> for ApiKeyId {
    fn from(key: &TurnkeyApiKey) -> Self {
        match key {
            TurnkeyApiKey::P256(key) => Self::P256(CompressedPublicKey(hex::encode(
                key.compressed_public_key(),
            ))),
            TurnkeyApiKey::MlDsa44(key) => Self::MlDsa44(MlDsa44KeyId(hex::encode(key.key_id()))),
            // The credential loader builds only P256 and ML-DSA-44 keys; the upstream enum is non-exhaustive.
            other => Self::P256(CompressedPublicKey(hex::encode(other.public_key()))),
        }
    }
}

impl FromStr for ApiKeyId {
    type Err = InvalidInput;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Ok(key) = text.parse() {
            return Ok(Self::P256(key));
        }
        let id = text.trim().to_ascii_lowercase();
        if id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit()) {
            Ok(Self::MlDsa44(MlDsa44KeyId(id)))
        } else {
            Err(InvalidInput(
                "must be a compressed P256 public key or a 64-character ML-DSA-44 key ID".into(),
            ))
        }
    }
}

impl TryFrom<String> for ApiKeyId {
    type Error = InvalidInput;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<ApiKeyId> for String {
    fn from(id: ApiKeyId) -> Self {
        match id {
            ApiKeyId::P256(CompressedPublicKey(key)) => key,
            ApiKeyId::MlDsa44(MlDsa44KeyId(id)) => id,
        }
    }
}

impl Display for ApiKeyId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PathSegment for ApiKeyId {}

#[cfg(test)]
mod tests {
    use turnkey_api_key_stamper::TurnkeyMlDsa44ApiKey;

    use super::*;

    #[test]
    fn a_p256_key_id_serializes_as_its_compressed_public_key() {
        let key = TurnkeyP256ApiKey::generate();
        let compressed = hex::encode(key.compressed_public_key());
        let id = ApiKeyId::from(&TurnkeyApiKey::P256(key));
        assert_eq!(
            serde_json::to_string(&id).unwrap(),
            format!(r#""{compressed}""#)
        );
        assert_eq!(compressed.parse::<ApiKeyId>().unwrap(), id);
    }

    #[test]
    fn an_ml_dsa_44_key_id_is_the_sha256_of_its_public_key() {
        let key = TurnkeyMlDsa44ApiKey::generate();
        let key_id = hex::encode(key.key_id());
        let id = ApiKeyId::from(&TurnkeyApiKey::MlDsa44(key));
        assert_eq!(id.to_string(), key_id);
        assert_eq!(
            serde_json::from_str::<ApiKeyId>(&format!(r#""{key_id}""#)).unwrap(),
            id
        );
    }

    #[test]
    fn an_api_key_id_rejects_other_shapes() {
        let InvalidInput(message) = "abcd".parse::<ApiKeyId>().unwrap_err();
        assert_eq!(
            message,
            "must be a compressed P256 public key or a 64-character ML-DSA-44 key ID"
        );
    }

    const KEY: &str = "02ABCDEFabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123";

    #[test]
    fn normalizes_to_trimmed_lowercase_hex() {
        let key: CompressedPublicKey = format!(" {KEY}\n").parse().unwrap();
        assert_eq!(key.to_string(), KEY.to_ascii_lowercase());
    }

    #[test]
    fn rejects_wrong_length_prefix_and_non_hex() {
        for bad in [
            &KEY[..64],
            &format!("04{}", &KEY[2..]),
            &format!("0g{}", &KEY[2..]),
            "",
        ] {
            let InvalidInput(message) = bad.parse::<CompressedPublicKey>().unwrap_err();
            assert_eq!(
                message,
                "must be a compressed P256 public key: 66 hex characters starting with 02 or 03"
            );
        }
    }

    #[test]
    fn serializes_as_the_hex_string_and_rejects_malformed_json() {
        let key: CompressedPublicKey = KEY.parse().unwrap();
        let json = serde_json::to_string(&key).unwrap();
        assert_eq!(json, format!(r#""{}""#, KEY.to_ascii_lowercase()));
        assert_eq!(
            serde_json::from_str::<CompressedPublicKey>(&json).unwrap(),
            key
        );
        let error = serde_json::from_str::<CompressedPublicKey>(r#""02ab""#).unwrap_err();
        assert_eq!(
            error.to_string(),
            "must be a compressed P256 public key: 66 hex characters starting with 02 or 03"
        );
    }
}
