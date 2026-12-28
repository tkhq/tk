//! API key public keys and identifiers as the CLI accepts and prints them.

use std::{
    fmt::{self, Display, Formatter},
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use turnkey_api_key_stamper::{TurnkeyMlDsa44ApiKey, TurnkeyP256ApiKey};
use turnkey_client::generated::{external::data::v1::ApiKey, immutable::common::v1::ApiKeyCurve};

use crate::{auth::KeyAlgorithm, errors::InvalidInput, path_segment::PathSegment};

pub(crate) const P256_COMPRESSED_HEX_LEN: usize = 66;
pub(crate) const P256_UNCOMPRESSED_HEX_LEN: usize = 130;
pub(crate) const ML_DSA_44_PUBLIC_HEX_LEN: usize = 2624;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct CompressedPublicKey([u8; 33]);

impl FromStr for CompressedPublicKey {
    type Err = InvalidInput;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        let mut key = [0_u8; 33];
        match hex::decode_to_slice(text, &mut key) {
            Ok(()) if matches!(key[0], 2 | 3) => Ok(Self(key)),
            _ => Err(InvalidInput(
                "must be a compressed P256 public key: 66 hex characters starting with 02 or 03"
                    .into(),
            )),
        }
    }
}

impl TryFrom<String> for CompressedPublicKey {
    type Error = InvalidInput;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<CompressedPublicKey> for String {
    fn from(key: CompressedPublicKey) -> Self {
        key.to_string()
    }
}

impl From<&TurnkeyP256ApiKey> for CompressedPublicKey {
    fn from(key: &TurnkeyP256ApiKey) -> Self {
        // A compressed SEC1 P256 point is always 33 bytes.
        let mut bytes = [0_u8; 33];
        for (byte, source) in bytes.iter_mut().zip(key.compressed_public_key()) {
            *byte = source;
        }
        Self(bytes)
    }
}

impl Display for CompressedPublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl PathSegment for CompressedPublicKey {}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MlDsa44KeyId([u8; 32]);

impl Display for MlDsa44KeyId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RegisterablePublicKey {
    P256(CompressedPublicKey),
    MlDsa44 {
        public_key: Vec<u8>,
        key_id: MlDsa44KeyId,
    },
}

impl RegisterablePublicKey {
    fn ml_dsa_44(public_key: Vec<u8>) -> Self {
        Self::MlDsa44 {
            key_id: MlDsa44KeyId(Sha256::digest(&public_key).into()),
            public_key,
        }
    }

    pub(crate) fn key_id(&self) -> Option<&MlDsa44KeyId> {
        match self {
            Self::P256(_) => None,
            Self::MlDsa44 {
                public_key: _,
                key_id,
            } => Some(key_id),
        }
    }

    pub(crate) fn to_id(&self) -> ApiKeyId {
        match self {
            Self::P256(key) => ApiKeyId::P256(key.clone()),
            Self::MlDsa44 {
                public_key: _,
                key_id,
            } => ApiKeyId::MlDsa44(key_id.clone()),
        }
    }

    pub(crate) fn curve(&self) -> KeyAlgorithm {
        match self {
            Self::P256(_) => KeyAlgorithm::P256,
            Self::MlDsa44 { .. } => KeyAlgorithm::MlDsa44,
        }
    }

    pub(crate) fn curve_type(&self) -> ApiKeyCurve {
        match self {
            Self::P256(_) => ApiKeyCurve::P256,
            Self::MlDsa44 { .. } => ApiKeyCurve::MlDsa44,
        }
    }

    // Turnkey lists an ML-DSA-44 key's credential under its key ID, not its public key.
    pub(crate) fn matches(&self, key: &ApiKey) -> bool {
        let registered: &[u8] = match self {
            Self::P256(CompressedPublicKey(key)) => key,
            Self::MlDsa44 {
                public_key: _,
                key_id: MlDsa44KeyId(key_id),
            } => key_id,
        };
        key.credential.as_ref().is_some_and(|credential| {
            hex::decode(&credential.public_key).is_ok_and(|listed| listed == registered)
        })
    }

    pub(crate) fn insert_key_id(&self, record: &mut Value) {
        if let (Some(key_id), Some(object)) = (self.key_id(), record.as_object_mut()) {
            object.insert("keyId".to_owned(), key_id.to_string().into());
        }
    }

    pub(crate) fn registration(&self) -> String {
        format!("public key {self} ({})", self.curve_type().as_str_name())
    }
}

impl From<&TurnkeyP256ApiKey> for RegisterablePublicKey {
    fn from(key: &TurnkeyP256ApiKey) -> Self {
        Self::P256(key.into())
    }
}

impl From<&TurnkeyMlDsa44ApiKey> for RegisterablePublicKey {
    fn from(key: &TurnkeyMlDsa44ApiKey) -> Self {
        Self::ml_dsa_44(key.public_key())
    }
}

impl FromStr for RegisterablePublicKey {
    type Err = InvalidInput;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Ok(key) = text.parse() {
            return Ok(Self::P256(key));
        }
        let text = text.trim();
        match hex::decode(text) {
            Ok(public_key) if text.len() == ML_DSA_44_PUBLIC_HEX_LEN => {
                Ok(Self::ml_dsa_44(public_key))
            }
            _ => Err(InvalidInput(
                "must be a compressed P256 public key or an ML-DSA-44 public key".into(),
            )),
        }
    }
}

impl Display for RegisterablePublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::P256(key) => key.fmt(f),
            Self::MlDsa44 {
                public_key,
                key_id: _,
            } => f.write_str(&hex::encode(public_key)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) enum ApiKeyId {
    P256(CompressedPublicKey),
    MlDsa44(MlDsa44KeyId),
}

impl FromStr for ApiKeyId {
    type Err = InvalidInput;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Ok(key) = text.parse() {
            return Ok(Self::P256(key));
        }
        let mut id = [0_u8; 32];
        match hex::decode_to_slice(text.trim(), &mut id) {
            Ok(()) => Ok(Self::MlDsa44(MlDsa44KeyId(id))),
            Err(_) => Err(InvalidInput(
                "must be a compressed P256 public key or a 64-character ML-DSA-44 key ID".into(),
            )),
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
        id.to_string()
    }
}

impl Display for ApiKeyId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::P256(key) => key.fmt(f),
            Self::MlDsa44(id) => id.fmt(f),
        }
    }
}

impl PathSegment for ApiKeyId {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_p256_key_id_serializes_as_its_compressed_public_key() {
        let key = TurnkeyP256ApiKey::generate();
        let compressed = hex::encode(key.compressed_public_key());
        let id = RegisterablePublicKey::from(&key).to_id();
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
        let registerable = RegisterablePublicKey::from(&key);
        let id = registerable.to_id();
        assert_eq!(id.to_string(), key_id);
        assert_eq!(registerable.to_string(), public_key);
        assert_eq!(
            registerable.registration(),
            format!("public key {public_key} (API_KEY_CURVE_ML_DSA_44)")
        );
        assert_eq!(
            serde_json::from_str::<ApiKeyId>(&format!(r#""{key_id}""#)).unwrap(),
            id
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
        assert_eq!(parsed, RegisterablePublicKey::from(&ml));
        assert_eq!(parsed.to_string(), public_key);
        assert_eq!(parsed.key_id().map(ToString::to_string), Some(key_id));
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
