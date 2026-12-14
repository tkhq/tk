//! The name of a saved profile.

use std::{
    borrow::Borrow,
    fmt::{self, Display, Formatter},
    str::FromStr,
};

use serde::{Deserialize, Serialize};

use crate::{errors::InvalidInput, path_segment::PathSegment};

const MAX_LEN: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct ProfileName(String);

impl ProfileName {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ProfileName {
    type Err = InvalidInput;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.to_owned().try_into()
    }
}

impl TryFrom<String> for ProfileName {
    type Error = InvalidInput;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let valid = (1..=MAX_LEN).contains(&text.len())
            && !text.starts_with('.')
            && text.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.')
            });
        if valid {
            Ok(Self(text))
        } else {
            Err(InvalidInput(format!(
                "profile name {text:?} must be 1 to {MAX_LEN} lowercase ASCII letters, digits, `-`, `_`, or `.`, and must not start with `.`"
            )))
        }
    }
}

impl Borrow<str> for ProfileName {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl Display for ProfileName {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PathSegment for ProfileName {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn accepts_plain_names() {
        for name in ["default", "agent", "tk-e2e-0b6c-agent", "ci_2.prod", "a"] {
            assert_eq!(name.parse::<ProfileName>().unwrap().as_str(), name);
        }
    }

    #[test]
    fn rejects_names_that_are_not_one_path_component() {
        let too_long = "a".repeat(MAX_LEN + 1);
        for name in [
            "",
            ".",
            "..",
            "../escaped",
            "../../../escaped",
            "a/b",
            "/abs/path",
            r"a\b",
            ".hidden",
            "has space",
            "nul\0",
            "näme",
            "A",
            "Agent",
            too_long.as_str(),
        ] {
            name.parse::<ProfileName>().expect_err(name);
        }
    }

    #[test]
    fn registry_keys_are_parsed() {
        let parsed: BTreeMap<ProfileName, u8> = toml::from_str("agent = 1").unwrap();
        assert_eq!(parsed, BTreeMap::from([("agent".parse().unwrap(), 1)]));
        toml::from_str::<BTreeMap<ProfileName, u8>>(r#""../x" = 1"#).unwrap_err();
    }
}
