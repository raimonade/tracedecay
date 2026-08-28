//! Durable, coalesced last-use evidence for code-index scope eviction.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracedecay_private_fs::framed_log::{DirectorySyncPolicy, atomic_write};

use super::code_index_generations::try_acquire_code_generation_store_lock;

pub const CODE_INDEX_SCOPE_ACCESS_FILE_V1: &str = "code-index-scope-access-v1.json";
pub const DEFAULT_CODE_INDEX_SCOPE_ACCESS_COALESCE_MICROS_V1: i64 = 60 * 60 * 1_000_000;
const CODE_INDEX_SCOPE_ACCESS_REVISION_V1: u32 = 1;
const MAX_CODE_INDEX_SCOPE_ACCESS_BYTES_V1: u64 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeIndexScopeAccessRecordOutcomeV1 {
    Recorded { last_used_at_micros: i64 },
    Coalesced { last_used_at_micros: i64 },
    Busy,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CodeIndexScopeRecencyErrorV1 {
    #[error(
        "code-index scope recency requires nonnegative time and a positive coalescing interval"
    )]
    InvalidTime,
    #[error("code-index scope recency is unavailable at {path}: {message}")]
    Unavailable { path: PathBuf, message: String },
    #[error("code-index scope recency is unsafe at {path}: {message}")]
    UnsafeState { path: PathBuf, message: String },
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct CodeIndexScopeAccessWireV1 {
    revision: u32,
    last_used_at_micros: i64,
}

/// Read durable last-use evidence. Missing evidence is `None`; malformed,
/// oversized, linked, or non-file evidence fails closed for eviction callers.
pub fn read_code_index_scope_last_used(
    scope_store_root: &Path,
) -> Result<Option<i64>, CodeIndexScopeRecencyErrorV1> {
    validate_scope_root(scope_store_root)?;
    read_access_file(scope_store_root)
}

/// Record a non-regressing scope access while holding the canonical generation
/// store lock. A busy writer is skipped rather than blocking retrieval.
pub fn record_code_index_scope_access(
    scope_store_root: &Path,
    now_micros: i64,
    minimum_interval_micros: i64,
) -> Result<CodeIndexScopeAccessRecordOutcomeV1, CodeIndexScopeRecencyErrorV1> {
    if now_micros < 0 || minimum_interval_micros <= 0 {
        return Err(CodeIndexScopeRecencyErrorV1::InvalidTime);
    }
    validate_scope_root(scope_store_root)?;
    let Some(_store_lock) = try_acquire_code_generation_store_lock(scope_store_root)
        .map_err(|error| unavailable(scope_store_root, error.to_string()))?
    else {
        return Ok(CodeIndexScopeAccessRecordOutcomeV1::Busy);
    };
    if let Some(previous) = read_access_file(scope_store_root)?
        && (previous >= now_micros || now_micros.saturating_sub(previous) < minimum_interval_micros)
    {
        return Ok(CodeIndexScopeAccessRecordOutcomeV1::Coalesced {
            last_used_at_micros: previous,
        });
    }

    let wire = CodeIndexScopeAccessWireV1 {
        revision: CODE_INDEX_SCOPE_ACCESS_REVISION_V1,
        last_used_at_micros: now_micros,
    };
    let bytes = serde_json::to_vec(&wire)
        .map_err(|error| unsafe_state(scope_store_root, error.to_string()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CODE_INDEX_SCOPE_ACCESS_BYTES_V1 {
        return Err(unsafe_state(
            scope_store_root,
            "serialized access evidence exceeds its byte bound",
        ));
    }
    let access_path = scope_store_root.join(CODE_INDEX_SCOPE_ACCESS_FILE_V1);
    atomic_write(
        &access_path,
        "code-index-scope-access",
        &bytes,
        DirectorySyncPolicy::Strict,
    )
    .map_err(|error| unavailable(&access_path, error.to_string()))?;
    Ok(CodeIndexScopeAccessRecordOutcomeV1::Recorded {
        last_used_at_micros: now_micros,
    })
}

fn validate_scope_root(scope_store_root: &Path) -> Result<(), CodeIndexScopeRecencyErrorV1> {
    let metadata = std::fs::symlink_metadata(scope_store_root)
        .map_err(|error| unavailable(scope_store_root, error.to_string()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(unsafe_state(
            scope_store_root,
            "scope root is not a direct directory",
        ));
    }
    Ok(())
}

fn read_access_file(scope_store_root: &Path) -> Result<Option<i64>, CodeIndexScopeRecencyErrorV1> {
    let access_path = scope_store_root.join(CODE_INDEX_SCOPE_ACCESS_FILE_V1);
    let metadata = match std::fs::symlink_metadata(&access_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(unavailable(&access_path, error.to_string())),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(unsafe_state(
            &access_path,
            "access evidence is not a direct regular file",
        ));
    }
    if metadata.len() > MAX_CODE_INDEX_SCOPE_ACCESS_BYTES_V1 {
        return Err(unsafe_state(
            &access_path,
            "access evidence exceeds its byte bound",
        ));
    }
    let bytes = std::fs::read(&access_path)
        .map_err(|error| unavailable(&access_path, error.to_string()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CODE_INDEX_SCOPE_ACCESS_BYTES_V1 {
        return Err(unsafe_state(
            &access_path,
            "access evidence changed beyond its byte bound while reading",
        ));
    }
    let wire: CodeIndexScopeAccessWireV1 = serde_json::from_slice(&bytes)
        .map_err(|error| unsafe_state(&access_path, error.to_string()))?;
    if wire.revision != CODE_INDEX_SCOPE_ACCESS_REVISION_V1 || wire.last_used_at_micros < 0 {
        return Err(unsafe_state(
            &access_path,
            "access evidence has an unsupported revision or timestamp",
        ));
    }
    Ok(Some(wire.last_used_at_micros))
}

fn unavailable(path: &Path, message: impl Into<String>) -> CodeIndexScopeRecencyErrorV1 {
    CodeIndexScopeRecencyErrorV1::Unavailable {
        path: path.to_path_buf(),
        message: message.into(),
    }
}

fn unsafe_state(path: &Path, message: impl Into<String>) -> CodeIndexScopeRecencyErrorV1 {
    CodeIndexScopeRecencyErrorV1::UnsafeState {
        path: path.to_path_buf(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention::code_index_generations::acquire_code_generation_store_lock;

    #[test]
    fn records_then_coalesces_without_regressing_time() {
        let scope = tempfile::tempdir().unwrap();
        assert_eq!(
            record_code_index_scope_access(scope.path(), 1_000, 100).unwrap(),
            CodeIndexScopeAccessRecordOutcomeV1::Recorded {
                last_used_at_micros: 1_000
            }
        );
        assert_eq!(
            record_code_index_scope_access(scope.path(), 1_050, 100).unwrap(),
            CodeIndexScopeAccessRecordOutcomeV1::Coalesced {
                last_used_at_micros: 1_000
            }
        );
        assert_eq!(
            record_code_index_scope_access(scope.path(), 900, 100).unwrap(),
            CodeIndexScopeAccessRecordOutcomeV1::Coalesced {
                last_used_at_micros: 1_000
            }
        );
        assert_eq!(
            read_code_index_scope_last_used(scope.path()).unwrap(),
            Some(1_000)
        );
    }

    #[test]
    fn records_again_after_the_coalescing_interval() {
        let scope = tempfile::tempdir().unwrap();
        record_code_index_scope_access(scope.path(), 1_000, 100).unwrap();
        assert_eq!(
            record_code_index_scope_access(scope.path(), 1_100, 100).unwrap(),
            CodeIndexScopeAccessRecordOutcomeV1::Recorded {
                last_used_at_micros: 1_100
            }
        );
        assert_eq!(
            read_code_index_scope_last_used(scope.path()).unwrap(),
            Some(1_100)
        );
    }

    #[test]
    fn busy_generation_store_never_blocks_or_writes() {
        let scope = tempfile::tempdir().unwrap();
        let held = acquire_code_generation_store_lock(scope.path()).unwrap();
        assert_eq!(
            record_code_index_scope_access(scope.path(), 1_000, 100).unwrap(),
            CodeIndexScopeAccessRecordOutcomeV1::Busy
        );
        drop(held);
        assert_eq!(read_code_index_scope_last_used(scope.path()).unwrap(), None);
    }

    #[test]
    fn malformed_evidence_fails_closed() {
        let scope = tempfile::tempdir().unwrap();
        std::fs::write(scope.path().join(CODE_INDEX_SCOPE_ACCESS_FILE_V1), b"{}").unwrap();
        assert!(matches!(
            read_code_index_scope_last_used(scope.path()),
            Err(CodeIndexScopeRecencyErrorV1::UnsafeState { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn linked_evidence_fails_closed() {
        use std::os::unix::fs::symlink;

        let scope = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        symlink(
            outside.path(),
            scope.path().join(CODE_INDEX_SCOPE_ACCESS_FILE_V1),
        )
        .unwrap();
        assert!(matches!(
            read_code_index_scope_last_used(scope.path()),
            Err(CodeIndexScopeRecencyErrorV1::UnsafeState { .. })
        ));
    }

    #[test]
    fn generation_lock_is_released_after_recording() {
        let scope = tempfile::tempdir().unwrap();
        record_code_index_scope_access(scope.path(), 1_000, 100).unwrap();
        let lock = acquire_code_generation_store_lock(scope.path()).unwrap();
        drop(lock);
    }
}
