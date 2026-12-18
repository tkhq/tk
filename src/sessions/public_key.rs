//! API key identifiers as the CLI accepts and prints them.

use std::{
    fmt::{self, Display, Formatter},
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use turnkey_api_key_stamper::{TurnkeyApiKey, TurnkeyP256ApiKey};
use turnkey_client::generated::external::data::v1::ApiKey;

use crate::{errors::InvalidInput, path_segment::PathSegment};

pub(crate) const P256_COMPRESSED_HEX_LEN: usize = 66;
pub(crate) const P256_UNCOMPRESSED_HEX_LEN: usize = 130;
pub(crate) const ML_DSA_44_PUBLIC_HEX_LEN: usize = 2624;
const ML_DSA_44_KEY_ID_HEX_LEN: usize = 64;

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
        let valid = key.len() == P256_COMPRESSED_HEX_LEN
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

impl CompressedPublicKey {
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for CompressedPublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PathSegment for CompressedPublicKey {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) enum ApiKeyId {
    P256(CompressedPublicKey),
    MlDsa44(MlDsa44KeyId),
}

#[derive(Debug, Clone)]
pub(crate) struct MlDsa44KeyId {
    id: String,
    // Parsed ids only have the key id. The hex public key is present when this
    // was built from the signing key.
    public_key: Option<String>,
}

impl PartialEq for MlDsa44KeyId {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl MlDsa44KeyId {
    fn id(&self) -> &str {
        &self.id
    }
}

impl ApiKeyId {
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::P256(key) => key.as_str(),
            Self::MlDsa44(id) => id.id(),
        }
    }

    pub(crate) fn record_public_key(&self) -> &str {
        match self {
            Self::P256(key) => key.as_str(),
            Self::MlDsa44(MlDsa44KeyId {
                id: _,
                public_key: Some(public_key),
            }) => public_key,
            Self::MlDsa44(MlDsa44KeyId {
                id,
                public_key: None,
            }) => id,
        }
    }

    pub(crate) fn key_id(&self) -> Option<&str> {
        match self {
            Self::P256(_) => None,
            Self::MlDsa44(id) => Some(id.id()),
        }
    }

    pub(crate) fn insert_key_id(&self, record: &mut Value) {
        let Some(key_id) = self.key_id() else {
            return;
        };
        let Some(object) = record.as_object_mut() else {
            return;
        };
        object.insert("keyId".to_owned(), key_id.into());
    }

    pub(crate) fn matches(&self, key: &ApiKey) -> bool {
        key.credential
            .as_ref()
            .is_some_and(|credential| credential.public_key.eq_ignore_ascii_case(self.as_str()))
    }

    pub(crate) fn registration(&self) -> String {
        match self {
            Self::P256(key) => format!("public key {key} (API_KEY_CURVE_P256)"),
            Self::MlDsa44(_) => {
                format!(
                    "public key {} (API_KEY_CURVE_ML_DSA_44)",
                    self.record_public_key()
                )
            }
        }
    }
}

impl TryFrom<&TurnkeyApiKey> for ApiKeyId {
    type Error = InvalidInput;

    fn try_from(key: &TurnkeyApiKey) -> Result<Self, Self::Error> {
        match key {
            TurnkeyApiKey::P256(key) => Ok(Self::P256(CompressedPublicKey::from(key))),
            TurnkeyApiKey::MlDsa44(key) => Ok(Self::MlDsa44(MlDsa44KeyId {
                id: hex::encode(key.key_id()),
                public_key: Some(hex::encode(key.public_key())),
            })),
            other => Err(InvalidInput(format!(
                "{} API keys are not supported",
                other.algorithm().api_name()
            ))),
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
        if id.len() == ML_DSA_44_KEY_ID_HEX_LEN && id.chars().all(|c| c.is_ascii_hexdigit()) {
            Ok(Self::MlDsa44(MlDsa44KeyId {
                id,
                public_key: None,
            }))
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
            ApiKeyId::MlDsa44(MlDsa44KeyId { id, public_key: _ }) => id,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MlDsa44PublicKey {
    public_key: String,
    key_id: String,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RegisterablePublicKey {
    P256(CompressedPublicKey),
    MlDsa44(MlDsa44PublicKey),
}

impl RegisterablePublicKey {
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::P256(key) => key.as_str(),
            Self::MlDsa44(MlDsa44PublicKey {
                public_key,
                key_id: _,
            }) => public_key,
        }
    }

    pub(crate) fn key_id(&self) -> Option<&str> {
        match self {
            Self::P256(_) => None,
            Self::MlDsa44(MlDsa44PublicKey {
                public_key: _,
                key_id,
            }) => Some(key_id),
        }
    }

    pub(crate) fn matches(&self, key: &ApiKey) -> bool {
        let expected = match self {
            Self::P256(public_key) => return public_key.matches(key),
            Self::MlDsa44(MlDsa44PublicKey {
                public_key: _,
                key_id,
            }) => key_id,
        };
        key.credential
            .as_ref()
            .is_some_and(|credential| credential.public_key.eq_ignore_ascii_case(expected))
    }

    pub(crate) fn insert_key_id(&self, record: &mut Value) {
        let Some(key_id) = self.key_id() else {
            return;
        };
        let Some(object) = record.as_object_mut() else {
            return;
        };
        object.insert("keyId".to_owned(), key_id.into());
    }
}

impl FromStr for RegisterablePublicKey {
    type Err = InvalidInput;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Ok(key) = text.parse() {
            return Ok(Self::P256(key));
        }
        let public_key = text.trim().to_ascii_lowercase();
        if public_key.len() == ML_DSA_44_PUBLIC_HEX_LEN
            && public_key.chars().all(|c| c.is_ascii_hexdigit())
        {
            let Ok(bytes) = hex::decode(&public_key) else {
                return Err(InvalidInput(
                    "must be a compressed P256 public key or an ML-DSA-44 public key".into(),
                ));
            };
            Ok(Self::MlDsa44(MlDsa44PublicKey {
                key_id: hex::encode(Sha256::digest(bytes)),
                public_key,
            }))
        } else {
            Err(InvalidInput(
                "must be a compressed P256 public key or an ML-DSA-44 public key".into(),
            ))
        }
    }
}

impl Display for RegisterablePublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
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
    use turnkey_api_key_stamper::{ApiKeyAlgorithm, TurnkeyMlDsa44ApiKey};

    use super::*;

    #[test]
    fn a_p256_key_id_serializes_as_its_compressed_public_key() {
        let key = TurnkeyP256ApiKey::generate();
        let compressed = hex::encode(key.compressed_public_key());
        let id = ApiKeyId::try_from(&TurnkeyApiKey::P256(key)).unwrap();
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
        let public_key = hex::encode(key.public_key());
        let id = ApiKeyId::try_from(&TurnkeyApiKey::MlDsa44(key)).unwrap();
        assert_eq!(id.to_string(), key_id);
        assert_eq!(id.record_public_key(), public_key);
        assert_eq!(
            id.registration(),
            format!("public key {public_key} (API_KEY_CURVE_ML_DSA_44)")
        );
        assert_eq!(
            serde_json::from_str::<ApiKeyId>(&format!(r#""{key_id}""#)).unwrap(),
            id
        );
    }

    #[test]
    fn an_unsupported_algorithm_is_not_labelled_p256() {
        let key = TurnkeyApiKey::generate(ApiKeyAlgorithm::Secp256k1);
        let InvalidInput(message) = ApiKeyId::try_from(&key).unwrap_err();
        assert_eq!(
            message,
            "API_KEY_CURVE_SECP256K1 API keys are not supported"
        );
    }

    #[test]
    fn a_registerable_public_key_accepts_compressed_p256_and_ml_dsa_44() {
        let p256 = TurnkeyP256ApiKey::generate();
        let compressed = hex::encode(p256.compressed_public_key());
        assert!(matches!(
            compressed.parse::<RegisterablePublicKey>().unwrap(),
            RegisterablePublicKey::P256(_)
        ));
        let ml = TurnkeyMlDsa44ApiKey::generate();
        let public_key = hex::encode(ml.public_key());
        let parsed: RegisterablePublicKey = public_key.parse().unwrap();
        let key_id = hex::encode(ml.key_id());
        assert_eq!(parsed.as_str(), public_key);
        assert_eq!(parsed.key_id(), Some(key_id.as_str()));
        let InvalidInput(message) = "abcd".parse::<RegisterablePublicKey>().unwrap_err();
        assert_eq!(
            message,
            "must be a compressed P256 public key or an ML-DSA-44 public key"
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
