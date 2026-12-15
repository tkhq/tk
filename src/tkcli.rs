//! Reads API keys saved by the Go `turnkey` CLI (tkcli), whose key store
//! writes `NAME.private` (hex, optionally suffixed `:curve`), `NAME.public`,
//! and `NAME.meta` side by side.

use std::{
    ffi::OsString,
    fmt::{self, Display, Formatter},
    io::ErrorKind,
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::{Context, Result};
use serde::Deserialize;
use tokio::fs;
use turnkey_api_key_stamper::TurnkeyP256ApiKey;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    auth::parse_key,
    errors::{InvalidInput, Malformed, MissingCredentialFile},
    path_segment::{PathSegment, child},
};

/// A tkcli P-256 API key and the organization its metadata names, if exactly one.
pub(crate) struct TkcliKey {
    pub(crate) key: TurnkeyP256ApiKey,
    pub(crate) organization_id: Option<Uuid>,
}

#[derive(Deserialize)]
struct Metadata {
    organizations: Option<Vec<Uuid>>,
}

/// A key as tkcli's `-k` flag names it: a value containing `/` is a path,
/// with or without `.private`; anything else is a name in tkcli's key directory.
#[derive(Clone, Debug)]
pub(crate) enum KeyRef {
    Path(PathBuf),
    Name(KeyName),
}

/// A key name in tkcli's key directory; always exactly one path component.
#[derive(Clone, Debug)]
pub(crate) struct KeyName(String);

impl FromStr for KeyRef {
    type Err = InvalidInput;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.contains('/') {
            return Ok(Self::Path(PathBuf::from(
                text.strip_suffix(".private").unwrap_or(text),
            )));
        }
        if matches!(text, "" | "." | "..") || text.contains(['\\', '\0']) {
            return Err(InvalidInput(format!(
                "{text:?} is neither a tkcli key name nor a path"
            )));
        }
        Ok(Self::Name(KeyName(text.to_owned())))
    }
}

impl Display for KeyName {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PathSegment for KeyName {}

/// Loads the key tkcli's `-k` flag would.
pub(crate) async fn load(key: KeyRef) -> Result<TkcliKey> {
    let base = match key {
        KeyRef::Path(path) => path,
        KeyRef::Name(name) => child(&keys_dir()?, &name),
    };
    let private_path = with_extension(&base, "private");
    let private = Zeroizing::new(read(&private_path).await?);
    let public = read(&with_extension(&base, "public")).await?;
    let private = private.trim();
    let (private_hex, curve) = private.split_once(':').unwrap_or((private, "p256"));
    if curve != "p256" {
        return Err(InvalidInput(format!(
            "tkcli key {} uses curve {curve}; tk supports only P-256 API keys, so create one with tk profile create",
            private_path.display()
        ))
        .into());
    }
    let key = parse_key(private_hex, public.trim())
        .with_context(|| format!("load tkcli key {}", private_path.display()))?;
    let meta_path = with_extension(&base, "meta");
    let organization_id = match fs::read(&meta_path).await {
        Ok(bytes) => {
            let Metadata { organizations } = serde_json::from_slice(&bytes).map_err(|error| {
                Malformed::new(
                    format!("invalid tkcli metadata {}", meta_path.display()),
                    error,
                )
            })?;
            match organizations.as_deref() {
                Some([organization_id]) => Some(*organization_id),
                Some(_) | None => None,
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", meta_path.display()));
        }
    };
    Ok(TkcliKey {
        key,
        organization_id,
    })
}

// tkcli resolves its config directory with Go's os.UserConfigDir on Linux and
// $XDG_CONFIG_HOME or ~/.config on macOS; both reduce to this.
fn keys_dir() -> Result<PathBuf> {
    let var = |name| std::env::var_os(name).filter(|value| !value.is_empty());
    let config = match var("XDG_CONFIG_HOME") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(var("HOME").context("HOME is required")?).join(".config"),
    };
    Ok(config.join("turnkey/keys"))
}

fn with_extension(base: &Path, extension: &str) -> PathBuf {
    let mut path = OsString::from(base.as_os_str());
    path.push(".");
    path.push(extension);
    path.into()
}

async fn read(path: &Path) -> Result<String> {
    match fs::read_to_string(path).await {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == ErrorKind::NotFound => Err(MissingCredentialFile {
            path: path.to_owned(),
        }
        .into()),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

#[cfg(test)]
mod tests;
