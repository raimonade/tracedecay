//! Safe whole-scope cache eviction under a profile storage budget.
//!
//! Budget eviction is intentionally distinct from stranded-scope retention: a
//! live Git worktree may be an idle, reconstructible cache candidate. The
//! daemon proves liveness authorities and replans under its profile lock; this
//! executor compare-and-swaps exact physical and durable-recency evidence.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracedecay_domain::UtcMicros;
use tracedecay_private_fs::framed_log::{DirectorySyncPolicy, atomic_write};

use super::scope_quarantine::{ScopeDirectoryIdentityV1, ScopeQuarantineAuthority};
use super::{
    CodeGenerationRetentionErrorV1, CodeGenerationRetentionModeV1, StrandedCodeIndexScopeV1,
    TRANSACTION_FILE, acquire_code_generation_store_lock, acquire_scope_retention_lock,
    is_code_index_scope_hash, measure_scope_tree, scope_directory_exists, scope_root_path, storage,
    sync_directory,
};
use crate::retention::code_index_scope_recency::read_code_index_scope_last_used;
use crate::retention::code_index_storage_budget::CodeIndexScopeStorageReclaimabilityV1;

const TRANSACTION_FILE_V1: &str = ".code-index-budget-eviction-transaction-v1.json";
const RECEIPTS_DIRECTORY_V1: &str = "code-index-budget-eviction-receipts-v1";
const AUTHORIZATION_SCHEMA_V1: &str = "tracedecay.code-index-budget-eviction-authorization.v1";
const RECEIPT_SCHEMA_V1: &str = "tracedecay.code-index-budget-eviction-receipt.v1";
const TRANSACTION_SCHEMA_V1: &str = "tracedecay.code-index-budget-eviction-transaction.v1";
const MAX_TRANSACTION_BYTES_V1: u64 = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodeIndexBudgetEvictionCandidateV1 {
    pub scope_hash: String,
    pub size_bytes: u64,
    pub newest_mtime_secs: i64,
    pub last_used_at_micros: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodeIndexBudgetEvictionAuthorizationV1 {
    pub schema: String,
    pub authorization_digest: String,
    pub project_id: String,
    pub profile_census_revision_sha256: String,
    pub authority_revision_sha256: String,
    pub candidate: CodeIndexBudgetEvictionCandidateV1,
}

#[derive(Serialize)]
struct AuthorizationMaterialV1<'a> {
    schema: &'static str,
    project_id: &'a str,
    profile_census_revision_sha256: &'a str,
    authority_revision_sha256: &'a str,
    candidate: &'a CodeIndexBudgetEvictionCandidateV1,
}

impl CodeIndexBudgetEvictionAuthorizationV1 {
    pub fn new(
        project_id: String,
        profile_census_revision_sha256: String,
        authority_revision_sha256: String,
        candidate: CodeIndexBudgetEvictionCandidateV1,
        reclaimability: CodeIndexScopeStorageReclaimabilityV1,
    ) -> Result<Self, CodeGenerationRetentionErrorV1> {
        if reclaimability != CodeIndexScopeStorageReclaimabilityV1::Reclaimable {
            return Err(unsafe_state(
                "budget eviction authorization names a pinned scope",
            ));
        }
        let mut authorization = Self {
            schema: AUTHORIZATION_SCHEMA_V1.to_owned(),
            authorization_digest: String::new(),
            project_id,
            profile_census_revision_sha256,
            authority_revision_sha256,
            candidate,
        };
        authorization.authorization_digest = authorization_digest(&authorization)?;
        validate_authorization(&authorization)?;
        Ok(authorization)
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodeIndexBudgetEvictionReceiptV1 {
    pub schema: String,
    pub receipt_digest: String,
    pub authorization: CodeIndexBudgetEvictionAuthorizationV1,
    pub reclaimed_bytes: u64,
    pub completed_at_micros: i64,
}

#[derive(Serialize)]
struct ReceiptMaterialV1<'a> {
    schema: &'static str,
    authorization: &'a CodeIndexBudgetEvictionAuthorizationV1,
    reclaimed_bytes: u64,
    completed_at_micros: i64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct CodeIndexBudgetEvictionTransactionV1 {
    schema: String,
    receipt: CodeIndexBudgetEvictionReceiptV1,
    scope_identities: BTreeMap<String, ScopeDirectoryIdentityV1>,
}

/// Observe the exact physical candidate that an already-complete profile
/// census selected. Missing or malformed recency remains pinned, not guessed.
pub fn observe_code_index_budget_eviction_candidate(
    store_root: &Path,
    scope_hash: &str,
) -> Result<CodeIndexBudgetEvictionCandidateV1, CodeGenerationRetentionErrorV1> {
    if !is_code_index_scope_hash(scope_hash) {
        return Err(unsafe_state(
            "budget eviction candidate has a noncanonical scope hash",
        ));
    }
    let scope_root = scope_root_path(store_root, scope_hash)?;
    if !scope_directory_exists(&scope_root)? {
        return Err(unsafe_state("budget eviction candidate scope is missing"));
    }
    if scope_root.join(TRANSACTION_FILE).exists() {
        return Err(unsafe_state(
            "budget eviction candidate has pending generation retention",
        ));
    }
    let last_used_at_micros = read_code_index_scope_last_used(&scope_root)
        .map_err(|error| unsafe_state(error.to_string()))?
        .ok_or_else(|| unsafe_state("budget eviction candidate has no durable recency"))?;
    let (size_bytes, newest_mtime_secs) = measure_scope_tree(&scope_root)?;
    Ok(CodeIndexBudgetEvictionCandidateV1 {
        scope_hash: scope_hash.to_owned(),
        size_bytes,
        newest_mtime_secs,
        last_used_at_micros,
    })
}

/// Quarantine and unlink one exact, revalidated cache scope. The caller must
/// pass the same authorization produced by its second authority census.
pub fn execute_code_index_budget_eviction(
    store_root: &Path,
    planned: CodeIndexBudgetEvictionAuthorizationV1,
    revalidated: &CodeIndexBudgetEvictionAuthorizationV1,
    mode: CodeGenerationRetentionModeV1,
    completed_at: UtcMicros,
) -> Result<Option<CodeIndexBudgetEvictionReceiptV1>, CodeGenerationRetentionErrorV1> {
    validate_authorization(&planned)?;
    validate_authorization(revalidated)?;
    if &planned != revalidated {
        return Err(unsafe_state(
            "budget eviction authority changed before quarantine",
        ));
    }
    if mode == CodeGenerationRetentionModeV1::DryRun {
        return Ok(None);
    }
    if completed_at.0 < 0 {
        return Err(unsafe_state("budget eviction completion time is invalid"));
    }

    let _scope_lock = acquire_scope_retention_lock(store_root)?;
    recover_unlocked(store_root)?;
    let scope_root = scope_root_path(store_root, &planned.candidate.scope_hash)?;
    if !scope_directory_exists(&scope_root)? {
        return Err(unsafe_state(
            "budget eviction candidate disappeared before quarantine",
        ));
    }
    let _generation_lock = acquire_code_generation_store_lock(&scope_root)?;
    let observed =
        observe_code_index_budget_eviction_candidate(store_root, &planned.candidate.scope_hash)?;
    if observed != planned.candidate {
        return Err(unsafe_state(
            "budget eviction candidate changed before quarantine",
        ));
    }

    let receipt = build_receipt(planned, completed_at)?;
    let scopes = vec![as_quarantine_scope(&receipt.authorization.candidate)];
    let mut quarantine =
        ScopeQuarantineAuthority::prepare(store_root, &receipt.receipt_digest, &scopes)?;
    let transaction = CodeIndexBudgetEvictionTransactionV1 {
        schema: TRANSACTION_SCHEMA_V1.to_owned(),
        receipt: receipt.clone(),
        scope_identities: quarantine.scope_identities().clone(),
    };
    persist_transaction(store_root, &transaction)?;

    let result = (|| {
        quarantine.stage(&scopes)?;
        write_receipt(store_root, &receipt)?;
        quarantine.cleanup_committed(&scopes)?;
        clear_transaction(store_root)
    })();
    if let Err(error) = result {
        if !receipt_is_durable(store_root, &receipt)? {
            quarantine.rollback(&scopes)?;
            clear_transaction(store_root)?;
        }
        return Err(error);
    }
    Ok(Some(receipt))
}

pub fn recover_code_index_budget_eviction(
    store_root: &Path,
) -> Result<(), CodeGenerationRetentionErrorV1> {
    if !store_root.is_dir() {
        return Ok(());
    }
    let _scope_lock = acquire_scope_retention_lock(store_root)?;
    recover_unlocked(store_root)
}

fn recover_unlocked(store_root: &Path) -> Result<(), CodeGenerationRetentionErrorV1> {
    let Some(transaction) = load_transaction(store_root)? else {
        return Ok(());
    };
    validate_transaction(&transaction)?;
    let scopes = vec![as_quarantine_scope(
        &transaction.receipt.authorization.candidate,
    )];
    let mut quarantine = ScopeQuarantineAuthority::recover(
        store_root,
        &transaction.receipt.receipt_digest,
        transaction.scope_identities,
    )?;
    if receipt_is_durable(store_root, &transaction.receipt)? {
        quarantine.cleanup_committed(&scopes)?;
    } else {
        quarantine.rollback(&scopes)?;
    }
    clear_transaction(store_root)
}

fn validate_authorization(
    authorization: &CodeIndexBudgetEvictionAuthorizationV1,
) -> Result<(), CodeGenerationRetentionErrorV1> {
    if authorization.schema != AUTHORIZATION_SCHEMA_V1
        || tracedecay_runtime_core::storage::validate_project_id(&authorization.project_id).is_err()
        || !is_hex_digest(&authorization.profile_census_revision_sha256)
        || !is_hex_digest(&authorization.authority_revision_sha256)
        || !is_code_index_scope_hash(&authorization.candidate.scope_hash)
        || authorization.candidate.last_used_at_micros < 0
        || authorization.authorization_digest != authorization_digest(authorization)?
    {
        return Err(unsafe_state("budget eviction authorization is invalid"));
    }
    Ok(())
}

fn authorization_digest(
    authorization: &CodeIndexBudgetEvictionAuthorizationV1,
) -> Result<String, CodeGenerationRetentionErrorV1> {
    digest_json(&AuthorizationMaterialV1 {
        schema: AUTHORIZATION_SCHEMA_V1,
        project_id: &authorization.project_id,
        profile_census_revision_sha256: &authorization.profile_census_revision_sha256,
        authority_revision_sha256: &authorization.authority_revision_sha256,
        candidate: &authorization.candidate,
    })
}

fn build_receipt(
    authorization: CodeIndexBudgetEvictionAuthorizationV1,
    completed_at: UtcMicros,
) -> Result<CodeIndexBudgetEvictionReceiptV1, CodeGenerationRetentionErrorV1> {
    let mut receipt = CodeIndexBudgetEvictionReceiptV1 {
        schema: RECEIPT_SCHEMA_V1.to_owned(),
        receipt_digest: String::new(),
        reclaimed_bytes: authorization.candidate.size_bytes,
        authorization,
        completed_at_micros: completed_at.0,
    };
    receipt.receipt_digest = receipt_digest(&receipt)?;
    validate_receipt(&receipt)?;
    Ok(receipt)
}

fn validate_receipt(
    receipt: &CodeIndexBudgetEvictionReceiptV1,
) -> Result<(), CodeGenerationRetentionErrorV1> {
    validate_authorization(&receipt.authorization)?;
    if receipt.schema != RECEIPT_SCHEMA_V1
        || receipt.reclaimed_bytes != receipt.authorization.candidate.size_bytes
        || receipt.completed_at_micros < 0
        || receipt.receipt_digest != receipt_digest(receipt)?
    {
        return Err(unsafe_state("budget eviction receipt is invalid"));
    }
    Ok(())
}

fn receipt_digest(
    receipt: &CodeIndexBudgetEvictionReceiptV1,
) -> Result<String, CodeGenerationRetentionErrorV1> {
    digest_json(&ReceiptMaterialV1 {
        schema: RECEIPT_SCHEMA_V1,
        authorization: &receipt.authorization,
        reclaimed_bytes: receipt.reclaimed_bytes,
        completed_at_micros: receipt.completed_at_micros,
    })
}

fn validate_transaction(
    transaction: &CodeIndexBudgetEvictionTransactionV1,
) -> Result<(), CodeGenerationRetentionErrorV1> {
    validate_receipt(&transaction.receipt)?;
    if transaction.schema != TRANSACTION_SCHEMA_V1
        || transaction.scope_identities.len() != 1
        || !transaction
            .scope_identities
            .contains_key(&transaction.receipt.authorization.candidate.scope_hash)
    {
        return Err(unsafe_state("budget eviction transaction is invalid"));
    }
    Ok(())
}

fn persist_transaction(
    store_root: &Path,
    transaction: &CodeIndexBudgetEvictionTransactionV1,
) -> Result<(), CodeGenerationRetentionErrorV1> {
    validate_transaction(transaction)?;
    let bytes = serde_json::to_vec(transaction).map_err(|error| unsafe_state(error.to_string()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_TRANSACTION_BYTES_V1 {
        return Err(unsafe_state(
            "budget eviction transaction exceeds its byte bound",
        ));
    }
    atomic_write(
        &store_root.join(TRANSACTION_FILE_V1),
        "code-index-budget-eviction-transaction",
        &bytes,
        DirectorySyncPolicy::TolerateUnsupported,
    )
    .map_err(storage)
}

fn load_transaction(
    store_root: &Path,
) -> Result<Option<CodeIndexBudgetEvictionTransactionV1>, CodeGenerationRetentionErrorV1> {
    let path = store_root.join(TRANSACTION_FILE_V1);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(storage(error)),
    };
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_TRANSACTION_BYTES_V1 {
        return Err(unsafe_state(
            "budget eviction transaction exceeds its byte bound",
        ));
    }
    let transaction = serde_json::from_slice(&bytes).map_err(|error| {
        unsafe_state(format!(
            "budget eviction transaction is unreadable: {error}"
        ))
    })?;
    validate_transaction(&transaction)?;
    Ok(Some(transaction))
}

fn clear_transaction(store_root: &Path) -> Result<(), CodeGenerationRetentionErrorV1> {
    match std::fs::remove_file(store_root.join(TRANSACTION_FILE_V1)) {
        Ok(()) => sync_directory(store_root),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(storage(error)),
    }
}

fn write_receipt(
    store_root: &Path,
    receipt: &CodeIndexBudgetEvictionReceiptV1,
) -> Result<(), CodeGenerationRetentionErrorV1> {
    validate_receipt(receipt)?;
    let root = store_root.join(RECEIPTS_DIRECTORY_V1);
    std::fs::create_dir_all(&root).map_err(storage)?;
    let final_path = receipt_path(store_root, receipt);
    let bytes = serde_json::to_vec(receipt).map_err(|error| unsafe_state(error.to_string()))?;
    if final_path.exists() {
        return if std::fs::read(&final_path).map_err(storage)? == bytes {
            Ok(())
        } else {
            Err(unsafe_state("budget eviction receipt digest collision"))
        };
    }
    let temporary = root.join(format!(
        ".receipt-{}.{}.tmp",
        receipt.receipt_digest,
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .map_err(storage)?;
    file.write_all(&bytes).map_err(storage)?;
    file.sync_all().map_err(storage)?;
    std::fs::rename(&temporary, final_path).map_err(storage)?;
    sync_directory(&root)
}

fn receipt_is_durable(
    store_root: &Path,
    receipt: &CodeIndexBudgetEvictionReceiptV1,
) -> Result<bool, CodeGenerationRetentionErrorV1> {
    let path = receipt_path(store_root, receipt);
    match std::fs::read(path) {
        Ok(bytes) => Ok(bytes
            == serde_json::to_vec(receipt).map_err(|error| unsafe_state(error.to_string()))?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(storage(error)),
    }
}

fn receipt_path(store_root: &Path, receipt: &CodeIndexBudgetEvictionReceiptV1) -> PathBuf {
    store_root
        .join(RECEIPTS_DIRECTORY_V1)
        .join(format!("receipt-{}.json", receipt.receipt_digest))
}

fn as_quarantine_scope(candidate: &CodeIndexBudgetEvictionCandidateV1) -> StrandedCodeIndexScopeV1 {
    StrandedCodeIndexScopeV1 {
        scope_hash: candidate.scope_hash.clone(),
        size_bytes: candidate.size_bytes,
        newest_mtime_secs: candidate.newest_mtime_secs,
    }
}

fn digest_json(value: &impl Serialize) -> Result<String, CodeGenerationRetentionErrorV1> {
    let bytes = serde_json::to_vec(value).map_err(|error| unsafe_state(error.to_string()))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn is_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn unsafe_state(message: impl Into<String>) -> CodeGenerationRetentionErrorV1 {
    CodeGenerationRetentionErrorV1::UnsafeState(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention::code_index_scope_recency::record_code_index_scope_access;

    const PROJECT: &str = "project.budget-eviction";
    const SCOPE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn authorization(store: &Path) -> CodeIndexBudgetEvictionAuthorizationV1 {
        let candidate = observe_code_index_budget_eviction_candidate(store, SCOPE).unwrap();
        CodeIndexBudgetEvictionAuthorizationV1::new(
            PROJECT.to_owned(),
            "b".repeat(64),
            "c".repeat(64),
            candidate,
            CodeIndexScopeStorageReclaimabilityV1::Reclaimable,
        )
        .unwrap()
    }

    fn seeded_store() -> tempfile::TempDir {
        let store = tempfile::tempdir().unwrap();
        let scope = store.path().join(SCOPE);
        std::fs::create_dir(&scope).unwrap();
        std::fs::write(scope.join("artifact"), b"derived cache").unwrap();
        record_code_index_scope_access(&scope, 1_000, 100).unwrap();
        store
    }

    #[test]
    fn exact_revalidated_candidate_is_quarantined_receipted_and_unlinked() {
        let store = seeded_store();
        let authorization = authorization(store.path());
        let receipt = execute_code_index_budget_eviction(
            store.path(),
            authorization.clone(),
            &authorization,
            CodeGenerationRetentionModeV1::Apply,
            UtcMicros(2_000),
        )
        .unwrap()
        .unwrap();

        assert!(!store.path().join(SCOPE).exists());
        assert_eq!(receipt.authorization, authorization);
        assert!(receipt_path(store.path(), &receipt).is_file());
        assert!(!store.path().join(TRANSACTION_FILE_V1).exists());
    }

    #[test]
    fn changed_candidate_is_refused_without_deletion() {
        let store = seeded_store();
        let authorization = authorization(store.path());
        std::fs::write(store.path().join(SCOPE).join("later"), b"changed").unwrap();

        assert!(
            execute_code_index_budget_eviction(
                store.path(),
                authorization.clone(),
                &authorization,
                CodeGenerationRetentionModeV1::Apply,
                UtcMicros(2_000),
            )
            .is_err()
        );
        assert!(store.path().join(SCOPE).is_dir());
        assert!(!store.path().join(TRANSACTION_FILE_V1).exists());
    }

    #[test]
    fn recovery_rolls_back_quarantine_without_a_durable_receipt() {
        let store = seeded_store();
        let authorization = authorization(store.path());
        let receipt = build_receipt(authorization, UtcMicros(2_000)).unwrap();
        let scopes = vec![as_quarantine_scope(&receipt.authorization.candidate)];
        let mut quarantine =
            ScopeQuarantineAuthority::prepare(store.path(), &receipt.receipt_digest, &scopes)
                .unwrap();
        persist_transaction(
            store.path(),
            &CodeIndexBudgetEvictionTransactionV1 {
                schema: TRANSACTION_SCHEMA_V1.to_owned(),
                receipt,
                scope_identities: quarantine.scope_identities().clone(),
            },
        )
        .unwrap();
        quarantine.stage(&scopes).unwrap();
        drop(quarantine);

        recover_code_index_budget_eviction(store.path()).unwrap();

        assert!(store.path().join(SCOPE).is_dir());
        assert!(!store.path().join(TRANSACTION_FILE_V1).exists());
    }

    #[test]
    fn recovery_finishes_unlink_after_a_durable_receipt() {
        let store = seeded_store();
        let authorization = authorization(store.path());
        let receipt = build_receipt(authorization, UtcMicros(2_000)).unwrap();
        let scopes = vec![as_quarantine_scope(&receipt.authorization.candidate)];
        let mut quarantine =
            ScopeQuarantineAuthority::prepare(store.path(), &receipt.receipt_digest, &scopes)
                .unwrap();
        persist_transaction(
            store.path(),
            &CodeIndexBudgetEvictionTransactionV1 {
                schema: TRANSACTION_SCHEMA_V1.to_owned(),
                receipt: receipt.clone(),
                scope_identities: quarantine.scope_identities().clone(),
            },
        )
        .unwrap();
        quarantine.stage(&scopes).unwrap();
        write_receipt(store.path(), &receipt).unwrap();
        drop(quarantine);

        recover_code_index_budget_eviction(store.path()).unwrap();

        assert!(!store.path().join(SCOPE).exists());
        assert!(receipt_path(store.path(), &receipt).is_file());
        assert!(!store.path().join(TRANSACTION_FILE_V1).exists());
    }

    #[test]
    fn pinned_authorization_is_rejected() {
        let store = seeded_store();
        let candidate = observe_code_index_budget_eviction_candidate(store.path(), SCOPE).unwrap();
        assert!(CodeIndexBudgetEvictionAuthorizationV1::new(
            PROJECT.to_owned(),
            "b".repeat(64),
            "c".repeat(64),
            candidate,
            CodeIndexScopeStorageReclaimabilityV1::Pinned(
                crate::retention::code_index_storage_budget::CodeIndexScopeStoragePinV1::MountedScheduler
            ),
        )
        .is_err());
        assert!(store.path().join(SCOPE).is_dir());
    }
}
