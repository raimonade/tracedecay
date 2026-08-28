//! Bounded, read-only profile storage census for code-index admission.
//!
//! Every regular file is charged exactly once: either to one canonical
//! `projects/<project-id>/code-index-v1/<scope-hash>` scope or to profile
//! non-scope storage. The census follows no symlinks and fails closed when the
//! tree cannot be represented completely.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{DirEntry, Metadata};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};
use thiserror::Error;

const PROJECTS_DIRECTORY: &str = "projects";
const CODE_INDEX_DIRECTORY: &str = "code-index-v1";
const SCOPE_HASH_HEX_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileStorageCensusLimitsV1 {
    pub max_entries: usize,
    pub max_depth: usize,
}

impl Default for ProfileStorageCensusLimitsV1 {
    fn default() -> Self {
        Self {
            max_entries: 1_000_000,
            max_depth: 128,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileCodeIndexScopeCensusV1 {
    pub project_id: String,
    pub scope_hash: String,
    pub path: PathBuf,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileStorageCensusV1 {
    pub observed_bytes: u64,
    pub non_scope_bytes: u64,
    pub observed_entries: usize,
    pub scopes: Vec<ProfileCodeIndexScopeCensusV1>,
    pub revision_sha256: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProfileStorageCensusErrorV1 {
    #[error("profile storage census requires positive entry and depth limits")]
    InvalidLimits,
    #[error("profile storage census root is unavailable: {path}: {message}")]
    RootUnavailable { path: PathBuf, message: String },
    #[error("profile storage census cannot read {path}: {message}")]
    ReadFailed { path: PathBuf, message: String },
    #[error("profile storage census rejects symbolic link {path}")]
    SymbolicLink { path: PathBuf },
    #[error("profile storage census rejects unsupported filesystem entry {path}")]
    UnsupportedEntry { path: PathBuf },
    #[error("profile storage census exceeds its {maximum}-entry bound")]
    EntryLimitExceeded { maximum: usize },
    #[error("profile storage census exceeds its {maximum}-component depth at {path}")]
    DepthLimitExceeded { path: PathBuf, maximum: usize },
    #[error("profile storage census found noncanonical project layout at {path}: {message}")]
    NoncanonicalProjectLayout { path: PathBuf, message: String },
    #[error("profile storage census byte total overflowed")]
    ByteOverflow,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ScopeIdentityV1 {
    project_id: String,
    scope_hash: String,
}

struct CensusStateV1 {
    hasher: Sha256,
    observed_bytes: u64,
    non_scope_bytes: u64,
    observed_entries: usize,
    scopes: BTreeMap<ScopeIdentityV1, ProfileCodeIndexScopeCensusV1>,
}

/// Measure one complete profile tree without following links or reading file
/// contents. Stable relative paths, entry kinds, lengths, and modification
/// timestamps form the revalidation revision.
pub fn census_profile_storage(
    profile_root: &Path,
    limits: ProfileStorageCensusLimitsV1,
) -> Result<ProfileStorageCensusV1, ProfileStorageCensusErrorV1> {
    if limits.max_entries == 0 || limits.max_depth == 0 {
        return Err(ProfileStorageCensusErrorV1::InvalidLimits);
    }
    let root_metadata = std::fs::symlink_metadata(profile_root).map_err(|error| {
        ProfileStorageCensusErrorV1::RootUnavailable {
            path: profile_root.to_path_buf(),
            message: error.to_string(),
        }
    })?;
    if root_metadata.file_type().is_symlink() {
        return Err(ProfileStorageCensusErrorV1::SymbolicLink {
            path: profile_root.to_path_buf(),
        });
    }
    if !root_metadata.is_dir() {
        return Err(ProfileStorageCensusErrorV1::RootUnavailable {
            path: profile_root.to_path_buf(),
            message: "root is not a directory".to_owned(),
        });
    }

    let mut state = CensusStateV1 {
        hasher: Sha256::new(),
        observed_bytes: 0,
        non_scope_bytes: 0,
        observed_entries: 0,
        scopes: BTreeMap::new(),
    };
    census_directory(profile_root, profile_root, 0, limits, &mut state)?;

    Ok(ProfileStorageCensusV1 {
        observed_bytes: state.observed_bytes,
        non_scope_bytes: state.non_scope_bytes,
        observed_entries: state.observed_entries,
        scopes: state.scopes.into_values().collect(),
        revision_sha256: hex::encode(state.hasher.finalize()),
    })
}

fn census_directory(
    profile_root: &Path,
    directory: &Path,
    depth: usize,
    limits: ProfileStorageCensusLimitsV1,
    state: &mut CensusStateV1,
) -> Result<(), ProfileStorageCensusErrorV1> {
    if depth > limits.max_depth {
        return Err(ProfileStorageCensusErrorV1::DepthLimitExceeded {
            path: directory.to_path_buf(),
            maximum: limits.max_depth,
        });
    }
    let mut entries = std::fs::read_dir(directory)
        .map_err(|error| read_failed(directory, error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| read_failed(directory, error))?;
    entries.sort_by(|left, right| {
        os_str_sort_key(&left.file_name()).cmp(&os_str_sort_key(&right.file_name()))
    });

    for entry in entries {
        state.observed_entries = state.observed_entries.checked_add(1).ok_or(
            ProfileStorageCensusErrorV1::EntryLimitExceeded {
                maximum: limits.max_entries,
            },
        )?;
        if state.observed_entries > limits.max_entries {
            return Err(ProfileStorageCensusErrorV1::EntryLimitExceeded {
                maximum: limits.max_entries,
            });
        }
        census_entry(profile_root, entry, depth + 1, limits, state)?;
    }
    Ok(())
}

fn census_entry(
    profile_root: &Path,
    entry: DirEntry,
    depth: usize,
    limits: ProfileStorageCensusLimitsV1,
    state: &mut CensusStateV1,
) -> Result<(), ProfileStorageCensusErrorV1> {
    let path = entry.path();
    if depth > limits.max_depth {
        return Err(ProfileStorageCensusErrorV1::DepthLimitExceeded {
            path,
            maximum: limits.max_depth,
        });
    }
    let metadata = std::fs::symlink_metadata(&path).map_err(|error| read_failed(&path, error))?;
    let file_type = metadata.file_type();
    let relative = path.strip_prefix(profile_root).map_err(|_| {
        ProfileStorageCensusErrorV1::NoncanonicalProjectLayout {
            path: path.clone(),
            message: "entry escaped the profile root".to_owned(),
        }
    })?;
    if file_type.is_symlink() {
        if is_projects_path(relative) {
            return Err(ProfileStorageCensusErrorV1::SymbolicLink { path });
        }
        hash_entry(&mut state.hasher, b'L', relative, &metadata);
        let target = std::fs::read_link(&path).map_err(|error| read_failed(&path, error))?;
        let target_bytes = os_str_sort_key(target.as_os_str());
        state
            .hasher
            .update((target_bytes.len() as u64).to_be_bytes());
        state.hasher.update(target_bytes);
        return Ok(());
    }
    if !file_type.is_dir() && !file_type.is_file() {
        if is_projects_path(relative) {
            return Err(ProfileStorageCensusErrorV1::UnsupportedEntry { path });
        }
        hash_entry(&mut state.hasher, b'S', relative, &metadata);
        return Ok(());
    }
    let scope = scope_identity(relative, file_type.is_dir())?;

    if file_type.is_dir() {
        hash_entry(&mut state.hasher, b'D', relative, &metadata);
        if let Some(identity) = scope {
            state
                .scopes
                .entry(identity.clone())
                .or_insert_with(|| ProfileCodeIndexScopeCensusV1 {
                    project_id: identity.project_id,
                    scope_hash: identity.scope_hash,
                    path: path.clone(),
                    bytes: 0,
                });
        }
        return census_directory(profile_root, &path, depth, limits, state);
    }
    if !file_type.is_file() {
        return Err(ProfileStorageCensusErrorV1::UnsupportedEntry { path });
    }

    let bytes = metadata.len();
    hash_entry(&mut state.hasher, b'F', relative, &metadata);
    state.observed_bytes = state
        .observed_bytes
        .checked_add(bytes)
        .ok_or(ProfileStorageCensusErrorV1::ByteOverflow)?;
    if let Some(identity) = scope {
        let scope = state.scopes.get_mut(&identity).ok_or_else(|| {
            ProfileStorageCensusErrorV1::NoncanonicalProjectLayout {
                path: path.clone(),
                message: "scope file was observed before its scope directory".to_owned(),
            }
        })?;
        scope.bytes = scope
            .bytes
            .checked_add(bytes)
            .ok_or(ProfileStorageCensusErrorV1::ByteOverflow)?;
    } else {
        state.non_scope_bytes = state
            .non_scope_bytes
            .checked_add(bytes)
            .ok_or(ProfileStorageCensusErrorV1::ByteOverflow)?;
    }
    Ok(())
}

fn is_projects_path(relative: &Path) -> bool {
    relative
        .components()
        .next()
        .and_then(|component| component.as_os_str().to_str())
        == Some(PROJECTS_DIRECTORY)
}

fn scope_identity(
    relative: &Path,
    is_directory: bool,
) -> Result<Option<ScopeIdentityV1>, ProfileStorageCensusErrorV1> {
    let components = relative
        .components()
        .map(|component| component.as_os_str())
        .collect::<Vec<_>>();
    if components.first().and_then(|part| part.to_str()) != Some(PROJECTS_DIRECTORY) {
        return Ok(None);
    }
    if components.len() == 1 && !is_directory {
        return Err(noncanonical(
            relative,
            "projects authority is not a directory",
        ));
    }
    if components.len() >= 2 {
        let project_id = components[1]
            .to_str()
            .ok_or_else(|| noncanonical(relative, "project identity is not UTF-8"))?;
        tracedecay_runtime_core::storage::validate_project_id(project_id)
            .map_err(|message| noncanonical(relative, message))?;
        if components.len() == 2 && !is_directory {
            return Err(noncanonical(relative, "project entry is not a directory"));
        }
    }
    if components.get(2).and_then(|part| part.to_str()) != Some(CODE_INDEX_DIRECTORY) {
        return Ok(None);
    }
    if components.len() == 3 {
        if !is_directory {
            return Err(noncanonical(relative, "code-index-v1 is not a directory"));
        }
        return Ok(None);
    }

    let scope_hash = components[3]
        .to_str()
        .ok_or_else(|| noncanonical(relative, "scope hash is not UTF-8"))?;
    if is_known_code_index_authority_entry(scope_hash) {
        return Ok(None);
    }
    if scope_hash.len() != SCOPE_HASH_HEX_BYTES
        || !scope_hash
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(noncanonical(
            relative,
            "scope identity is not 64 lowercase hexadecimal bytes",
        ));
    }
    if components.len() == 4 && !is_directory {
        return Err(noncanonical(relative, "scope entry is not a directory"));
    }
    Ok(Some(ScopeIdentityV1 {
        project_id: components[1].to_string_lossy().into_owned(),
        scope_hash: scope_hash.to_owned(),
    }))
}

fn is_known_code_index_authority_entry(name: &str) -> bool {
    matches!(
        name,
        ".code-index-scope-retention.lock"
            | ".code-index-scope-retention-transaction-v1.json"
            | ".code-index-scope-retention-quarantine-v1"
            | ".code-index-scope-binding-cleanup-intent-v1.json"
            | "code-index-scope-retention-receipts-v1"
            | ".code-index-budget-eviction-transaction-v1.json"
            | "code-index-budget-eviction-receipts-v1"
    )
}

fn hash_entry(hasher: &mut Sha256, kind: u8, relative: &Path, metadata: &Metadata) {
    hasher.update([kind]);
    for component in relative.components() {
        let bytes = os_str_sort_key(component.as_os_str());
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }
    hasher.update(metadata.len().to_be_bytes());
    let modified_nanos = metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    hasher.update(modified_nanos.to_be_bytes());
}

#[cfg(unix)]
fn os_str_sort_key(value: &OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    value.as_bytes().to_vec()
}

#[cfg(windows)]
fn os_str_sort_key(value: &OsStr) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    value.encode_wide().flat_map(u16::to_be_bytes).collect()
}

fn read_failed(path: &Path, error: std::io::Error) -> ProfileStorageCensusErrorV1 {
    ProfileStorageCensusErrorV1::ReadFailed {
        path: path.to_path_buf(),
        message: error.to_string(),
    }
}

fn noncanonical(relative: &Path, message: impl Into<String>) -> ProfileStorageCensusErrorV1 {
    ProfileStorageCensusErrorV1::NoncanonicalProjectLayout {
        path: relative.to_path_buf(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROJECT: &str = "proj_51de3d0863c27117";
    const SCOPE_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SCOPE_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn scope(root: &Path, hash: &str) -> PathBuf {
        root.join(PROJECT).join(CODE_INDEX_DIRECTORY).join(hash)
    }

    #[test]
    fn complete_census_charges_each_file_to_scope_or_non_scope() {
        let profile = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(scope(&profile.path().join(PROJECTS_DIRECTORY), SCOPE_A)).unwrap();
        std::fs::create_dir_all(scope(&profile.path().join(PROJECTS_DIRECTORY), SCOPE_B)).unwrap();
        std::fs::write(
            scope(&profile.path().join(PROJECTS_DIRECTORY), SCOPE_A).join("artifact.db"),
            b"scope-a",
        )
        .unwrap();
        std::fs::write(
            scope(&profile.path().join(PROJECTS_DIRECTORY), SCOPE_B).join("artifact.db-wal"),
            b"scope-bb",
        )
        .unwrap();
        std::fs::write(profile.path().join("global.db"), b"global").unwrap();
        std::fs::write(profile.path().join("global.db-wal"), b"wal").unwrap();

        let census =
            census_profile_storage(profile.path(), ProfileStorageCensusLimitsV1::default())
                .unwrap();

        assert_eq!(census.observed_bytes, 7 + 8 + 6 + 3);
        assert_eq!(census.non_scope_bytes, 9);
        assert_eq!(census.scopes.len(), 2);
        assert_eq!(census.scopes[0].scope_hash, SCOPE_A);
        assert_eq!(census.scopes[0].bytes, 7);
        assert_eq!(census.scopes[1].scope_hash, SCOPE_B);
        assert_eq!(census.scopes[1].bytes, 8);
        assert_eq!(
            census.observed_bytes,
            census.non_scope_bytes + census.scopes.iter().map(|scope| scope.bytes).sum::<u64>()
        );
    }

    #[test]
    fn revision_is_stable_and_changes_with_file_metadata() {
        let profile = tempfile::tempdir().unwrap();
        std::fs::write(profile.path().join("global.db"), b"one").unwrap();
        let first = census_profile_storage(profile.path(), ProfileStorageCensusLimitsV1::default())
            .unwrap();
        let repeated =
            census_profile_storage(profile.path(), ProfileStorageCensusLimitsV1::default())
                .unwrap();
        assert_eq!(first.revision_sha256, repeated.revision_sha256);

        std::fs::write(profile.path().join("global.db"), b"longer").unwrap();
        let changed =
            census_profile_storage(profile.path(), ProfileStorageCensusLimitsV1::default())
                .unwrap();
        assert_ne!(first.revision_sha256, changed.revision_sha256);
    }

    #[test]
    fn entry_limit_fails_closed_instead_of_returning_a_partial_total() {
        let profile = tempfile::tempdir().unwrap();
        std::fs::write(profile.path().join("one"), b"1").unwrap();
        std::fs::write(profile.path().join("two"), b"2").unwrap();
        assert_eq!(
            census_profile_storage(
                profile.path(),
                ProfileStorageCensusLimitsV1 {
                    max_entries: 1,
                    max_depth: 8
                }
            ),
            Err(ProfileStorageCensusErrorV1::EntryLimitExceeded { maximum: 1 })
        );
    }

    #[test]
    fn known_scope_authority_artifacts_are_counted_as_non_scope_bytes() {
        let profile = tempfile::tempdir().unwrap();
        let code_index = profile
            .path()
            .join(PROJECTS_DIRECTORY)
            .join(PROJECT)
            .join(CODE_INDEX_DIRECTORY);
        std::fs::create_dir_all(code_index.join("code-index-budget-eviction-receipts-v1")).unwrap();
        std::fs::write(code_index.join(".code-index-scope-retention.lock"), b"lock").unwrap();
        std::fs::write(
            code_index
                .join("code-index-budget-eviction-receipts-v1")
                .join("receipt.json"),
            b"receipt",
        )
        .unwrap();

        let census =
            census_profile_storage(profile.path(), ProfileStorageCensusLimitsV1::default())
                .unwrap();

        assert_eq!(census.non_scope_bytes, 11);
        assert!(census.scopes.is_empty());
    }

    #[test]
    fn noncanonical_scope_identity_fails_closed() {
        let profile = tempfile::tempdir().unwrap();
        let invalid = profile
            .path()
            .join(PROJECTS_DIRECTORY)
            .join(PROJECT)
            .join(CODE_INDEX_DIRECTORY)
            .join("not-a-scope");
        std::fs::create_dir_all(&invalid).unwrap();
        assert!(matches!(
            census_profile_storage(profile.path(), ProfileStorageCensusLimitsV1::default()),
            Err(ProfileStorageCensusErrorV1::NoncanonicalProjectLayout { path, .. }) if path.ends_with("not-a-scope")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn non_project_symbolic_links_are_hashed_but_never_followed() {
        use std::os::unix::fs::symlink;

        let profile = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("bytes"), b"outside").unwrap();
        symlink(outside.path(), profile.path().join("linked")).unwrap();
        let census =
            census_profile_storage(profile.path(), ProfileStorageCensusLimitsV1::default())
                .unwrap();
        assert_eq!(census.observed_bytes, 0);
        assert_eq!(census.observed_entries, 1);
    }

    #[cfg(unix)]
    #[test]
    fn profile_runtime_socket_is_hashed_without_payload_bytes() {
        let profile = tempfile::tempdir().unwrap();
        let _socket =
            std::os::unix::net::UnixListener::bind(profile.path().join("daemon.sock")).unwrap();
        let census =
            census_profile_storage(profile.path(), ProfileStorageCensusLimitsV1::default())
                .unwrap();
        assert_eq!(census.observed_bytes, 0);
        assert_eq!(census.observed_entries, 1);
    }

    #[cfg(unix)]
    #[test]
    fn project_symbolic_links_fail_closed() {
        use std::os::unix::fs::symlink;

        let profile = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(profile.path().join(PROJECTS_DIRECTORY)).unwrap();
        symlink(
            outside.path(),
            profile.path().join(PROJECTS_DIRECTORY).join(PROJECT),
        )
        .unwrap();
        assert!(matches!(
            census_profile_storage(profile.path(), ProfileStorageCensusLimitsV1::default()),
            Err(ProfileStorageCensusErrorV1::SymbolicLink { .. })
        ));
    }
}
