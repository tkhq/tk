//! Joins data-derived names onto directories without leaving them.

use std::{
    fmt::Display,
    path::{Component, Path, PathBuf},
};

use uuid::Uuid;

// Implementors guarantee their `Display` text is always exactly one normal path component.
pub(crate) trait PathSegment: Display {}

impl PathSegment for Uuid {}

pub(crate) fn child(dir: &Path, segment: &impl PathSegment) -> PathBuf {
    contained(dir, segment.to_string())
}

pub(crate) fn json_file(dir: &Path, stem: &impl PathSegment) -> PathBuf {
    contained(dir, format!("{stem}.json"))
}

fn contained(dir: &Path, name: String) -> PathBuf {
    debug_assert!(
        matches!(
            Path::new(&name).components().collect::<Vec<_>>().as_slice(),
            [Component::Normal(_)]
        ),
        "a PathSegment rendered {name:?}, which is not one path component"
    );
    dir.join(name)
}
