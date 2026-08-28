//! Profile-wide code-index storage admission and inactive-scope eviction.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use tracedecay_domain::{ProjectId, UtcMicros};
use tracedecay_usecases::retention::code_index_generations::{
    CodeGenerationRetentionModeV1, CodeIndexBudgetEvictionAuthorizationV1, code_index_scope_hash,
    execute_code_index_budget_eviction, observe_code_index_budget_eviction_candidate,
    recover_code_index_budget_eviction,
};
use tracedecay_usecases::retention::code_index_scope_recency::read_code_index_scope_last_used;
use tracedecay_usecases::retention::code_index_storage_budget::{
    CodeIndexScopeStorageCandidateV1, CodeIndexScopeStoragePinV1,
    CodeIndexScopeStorageReclaimabilityV1, CodeIndexStorageAdmissionDecisionV1,
    CodeIndexStorageAdmissionRequestV1, CodeIndexStorageBudgetV1,
    plan_code_index_storage_admission,
};
use tracedecay_usecases::retention::profile_storage_census::{
    ProfileStorageCensusLimitsV1, ProfileStorageCensusV1, census_profile_storage,
};

use super::{CodeIndexSchedulerErrorV1, CodeIndexSchedulerRegistryV1};

const MAX_EVICTIONS_PER_ADMISSION: usize = 64;

pub(super) struct ProfileCodeIndexStorageAuthorityV1 {
    gate: tokio::sync::Mutex<()>,
    reservations: std::sync::Mutex<BTreeMap<PathBuf, u64>>,
    native_graph_seen: std::sync::atomic::AtomicBool,
}

impl Default for ProfileCodeIndexStorageAuthorityV1 {
    fn default() -> Self {
        Self {
            gate: tokio::sync::Mutex::new(()),
            reservations: std::sync::Mutex::new(BTreeMap::new()),
            native_graph_seen: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

pub(super) struct ProfileCodeIndexStorageReservationV1 {
    project_root: PathBuf,
    reservation_bytes: u64,
    reservations: Arc<ProfileCodeIndexStorageAuthorityV1>,
}

impl ProfileCodeIndexStorageReservationV1 {
    pub(super) const fn reservation_bytes(&self) -> u64 {
        self.reservation_bytes
    }
}

impl Drop for ProfileCodeIndexStorageReservationV1 {
    fn drop(&mut self) {
        self.reservations
            .reservations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.project_root);
    }
}

#[derive(Clone, Copy)]
struct ProfileCodeIndexStorageConfigV1 {
    budget: CodeIndexStorageBudgetV1,
    scope_reservation_bytes: u64,
}

impl ProfileCodeIndexStorageConfigV1 {
    fn from_environment() -> Result<Option<Self>, CodeIndexSchedulerErrorV1> {
        let Some(maximum_bytes) = environment_bytes("TRACEDECAY_CODE_INDEX_PROFILE_MAX_BYTES")?
        else {
            return Ok(None);
        };
        let low_water_bytes =
            required_environment_bytes("TRACEDECAY_CODE_INDEX_PROFILE_LOW_WATER_BYTES")?;
        let emergency_headroom_bytes =
            required_environment_bytes("TRACEDECAY_CODE_INDEX_PROFILE_HEADROOM_BYTES")?;
        let scope_reservation_bytes =
            required_environment_bytes("TRACEDECAY_CODE_INDEX_SCOPE_RESERVATION_BYTES")?;
        if std::env::var("TRACEDECAY_CODE_INDEX_STORAGE_BUDGET_NATIVE_GRAPH_OFF").as_deref()
            != Ok("1")
        {
            return Err(storage_error(
                "profile storage eviction requires explicit native-graph-off authority",
            ));
        }
        let budget =
            CodeIndexStorageBudgetV1::new(maximum_bytes, low_water_bytes, emergency_headroom_bytes)
                .map_err(|error| storage_error(error.to_string()))?;
        if scope_reservation_bytes == 0 || scope_reservation_bytes > budget.usable_bytes() {
            return Err(storage_error(
                "code-index scope storage reservation is zero or exceeds usable capacity",
            ));
        }
        Ok(Some(Self {
            budget,
            scope_reservation_bytes,
        }))
    }
}

impl CodeIndexSchedulerRegistryV1 {
    pub(super) async fn admit_profile_code_index_storage(
        &self,
        project_id: &ProjectId,
        project_root: &Path,
        store_root: &Path,
        native_graph_enabled: bool,
    ) -> Result<Option<ProfileCodeIndexStorageReservationV1>, CodeIndexSchedulerErrorV1> {
        let Some(config) = ProfileCodeIndexStorageConfigV1::from_environment()? else {
            return Ok(None);
        };
        let project_root = project_root
            .canonicalize()
            .map_err(CodeIndexSchedulerErrorV1::Io)?;
        let profile_root = profile_root_for_store(project_id, store_root)?;
        let current_scope_hash = code_index_scope_hash(&project_root);
        if native_graph_enabled {
            self.profile_storage_budget
                .native_graph_seen
                .store(true, std::sync::atomic::Ordering::Release);
        }
        let native_graph_seen = self
            .profile_storage_budget
            .native_graph_seen
            .load(std::sync::atomic::Ordering::Acquire);
        let _gate = self.profile_storage_budget.gate.lock().await;

        let mounted_roots = self
            .mounted
            .lock()
            .await
            .iter()
            .map(|(root, worktree)| (root.clone(), worktree.storage_reservation_bytes))
            .collect::<BTreeMap<_, _>>();
        let existing_reservations = self
            .profile_storage_budget
            .reservations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let profile_root_for_work = profile_root.clone();
        let project_root_for_work = project_root.clone();
        let project_id_for_work = project_id.as_str().to_owned();
        let store_root_for_work = store_root.to_path_buf();
        tokio::task::spawn_blocking(move || {
            admit_under_profile_lock(
                &profile_root_for_work,
                &project_id_for_work,
                &project_root_for_work,
                &store_root_for_work,
                &current_scope_hash,
                &mounted_roots,
                &existing_reservations,
                native_graph_seen,
                config,
            )
        })
        .await
        .map_err(|error| {
            storage_error(format!("profile storage admission task failed: {error}"))
        })??;

        let previous = self
            .profile_storage_budget
            .reservations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(project_root.clone(), config.scope_reservation_bytes);
        if previous.is_some() {
            return Err(storage_error(
                "profile storage reservation already exists for cold mount",
            ));
        }
        Ok(Some(ProfileCodeIndexStorageReservationV1 {
            project_root,
            reservation_bytes: config.scope_reservation_bytes,
            reservations: Arc::clone(&self.profile_storage_budget),
        }))
    }
}

#[allow(clippy::too_many_arguments)]
fn admit_under_profile_lock(
    profile_root: &Path,
    project_id: &str,
    project_root: &Path,
    current_store_root: &Path,
    current_scope_hash: &str,
    mounted_roots: &BTreeMap<PathBuf, u64>,
    existing_reservations: &BTreeMap<PathBuf, u64>,
    native_graph_seen: bool,
    config: ProfileCodeIndexStorageConfigV1,
) -> Result<(), CodeIndexSchedulerErrorV1> {
    recover_code_index_budget_eviction(current_store_root)
        .map_err(|error| storage_error(error.to_string()))?;
    for _ in 0..=MAX_EVICTIONS_PER_ADMISSION {
        let census = census_profile_storage(profile_root, ProfileStorageCensusLimitsV1::default())
            .map_err(|error| storage_error(error.to_string()))?;
        let candidates = storage_candidates(
            &census,
            current_scope_hash,
            mounted_roots,
            existing_reservations,
            native_graph_seen,
        );
        let current_bytes = census
            .scopes
            .iter()
            .find(|scope| scope.project_id == project_id && scope.scope_hash == current_scope_hash)
            .map_or(0, |scope| scope.bytes);
        let requested_bytes = config.scope_reservation_bytes.saturating_sub(current_bytes);
        let in_flight_reserved_bytes =
            residual_reservations(&census, mounted_roots, existing_reservations, project_root);
        let decision = plan_code_index_storage_admission(
            config.budget,
            &candidates,
            CodeIndexStorageAdmissionRequestV1 {
                non_scope_bytes: census.non_scope_bytes,
                in_flight_reserved_bytes,
                requested_bytes,
            },
        )
        .map_err(|error| storage_error(error.to_string()))?;
        match decision {
            CodeIndexStorageAdmissionDecisionV1::Denied(evidence) => {
                return Err(storage_error(format!(
                    "code-index profile storage budget exhausted: observed={} reserved={} requested={} reclaimable={} pinned={} required_reclaim={} usable={}",
                    evidence.observed_bytes,
                    evidence.in_flight_reserved_bytes,
                    evidence.requested_bytes,
                    evidence.safely_reclaimable_bytes,
                    evidence.pinned_scope_bytes,
                    evidence.required_reclaim_bytes,
                    evidence.usable_bytes,
                )));
            }
            CodeIndexStorageAdmissionDecisionV1::Admitted(plan) if plan.evictions.is_empty() => {
                return Ok(());
            }
            CodeIndexStorageAdmissionDecisionV1::Admitted(plan) => {
                let eviction = plan.evictions.first().ok_or_else(|| {
                    storage_error("profile storage planner returned an empty eviction page")
                })?;
                let scope = census
                    .scopes
                    .iter()
                    .find(|scope| {
                        scope.project_id == eviction.project_id
                            && scope.scope_hash == eviction.scope_hash
                    })
                    .ok_or_else(|| storage_error("planned storage scope is absent from census"))?;
                let store_root = scope.path.parent().ok_or_else(|| {
                    storage_error("planned storage scope has no code-index parent")
                })?;
                recover_code_index_budget_eviction(store_root)
                    .map_err(|error| storage_error(error.to_string()))?;
                let candidate =
                    observe_code_index_budget_eviction_candidate(store_root, &eviction.scope_hash)
                        .map_err(|error| storage_error(error.to_string()))?;
                let authority_revision =
                    authority_revision(mounted_roots, existing_reservations, current_scope_hash);
                let authorization = CodeIndexBudgetEvictionAuthorizationV1::new(
                    eviction.project_id.clone(),
                    census.revision_sha256,
                    authority_revision,
                    candidate,
                    CodeIndexScopeStorageReclaimabilityV1::Reclaimable,
                )
                .map_err(|error| storage_error(error.to_string()))?;
                execute_code_index_budget_eviction(
                    store_root,
                    authorization.clone(),
                    &authorization,
                    CodeGenerationRetentionModeV1::Apply,
                    UtcMicros(now_micros()?),
                )
                .map_err(|error| storage_error(error.to_string()))?;
            }
        }
    }
    Err(storage_error(
        "code-index profile storage eviction exceeded its bounded page",
    ))
}

fn storage_candidates(
    census: &ProfileStorageCensusV1,
    current_scope_hash: &str,
    mounted_roots: &BTreeMap<PathBuf, u64>,
    existing_reservations: &BTreeMap<PathBuf, u64>,
    native_graph_seen: bool,
) -> Vec<CodeIndexScopeStorageCandidateV1> {
    let mounted_hashes = mounted_roots
        .keys()
        .chain(existing_reservations.keys())
        .map(|root| code_index_scope_hash(root))
        .collect::<BTreeSet<_>>();
    census
        .scopes
        .iter()
        .map(|scope| {
            let last_used = read_code_index_scope_last_used(&scope.path).ok().flatten();
            let reclaimability = if scope.scope_hash == current_scope_hash {
                CodeIndexScopeStorageReclaimabilityV1::Pinned(
                    CodeIndexScopeStoragePinV1::CurrentAdmission,
                )
            } else if mounted_hashes.contains(&scope.scope_hash) {
                CodeIndexScopeStorageReclaimabilityV1::Pinned(
                    CodeIndexScopeStoragePinV1::MountedScheduler,
                )
            } else if native_graph_seen {
                CodeIndexScopeStorageReclaimabilityV1::Pinned(
                    CodeIndexScopeStoragePinV1::VectorDependency,
                )
            } else if last_used.is_none() {
                CodeIndexScopeStorageReclaimabilityV1::Pinned(
                    CodeIndexScopeStoragePinV1::MigrationGrace,
                )
            } else if observe_code_index_budget_eviction_candidate(
                scope.path.parent().unwrap_or(&scope.path),
                &scope.scope_hash,
            )
            .is_err()
            {
                CodeIndexScopeStorageReclaimabilityV1::Pinned(
                    CodeIndexScopeStoragePinV1::RetentionJournal,
                )
            } else {
                CodeIndexScopeStorageReclaimabilityV1::Reclaimable
            };
            CodeIndexScopeStorageCandidateV1 {
                project_id: scope.project_id.clone(),
                scope_hash: scope.scope_hash.clone(),
                size_bytes: scope.bytes,
                last_used_at_micros: last_used.unwrap_or_default(),
                reclaimability,
            }
        })
        .collect()
}

fn residual_reservations(
    census: &ProfileStorageCensusV1,
    mounted_roots: &BTreeMap<PathBuf, u64>,
    existing_reservations: &BTreeMap<PathBuf, u64>,
    current_project_root: &Path,
) -> u64 {
    mounted_roots
        .iter()
        .chain(existing_reservations.iter())
        .filter(|(root, _)| root.as_path() != current_project_root)
        .fold(0_u64, |total, (root, reservation)| {
            let scope_hash = code_index_scope_hash(root);
            let observed = census
                .scopes
                .iter()
                .find(|scope| scope.scope_hash == scope_hash)
                .map_or(0, |scope| scope.bytes);
            total.saturating_add(reservation.saturating_sub(observed))
        })
}

fn profile_root_for_store(
    project_id: &ProjectId,
    store_root: &Path,
) -> Result<PathBuf, CodeIndexSchedulerErrorV1> {
    if store_root.file_name().and_then(|name| name.to_str()) != Some("code-index-v1") {
        return Err(storage_error(
            "code-index store root has a noncanonical name",
        ));
    }
    let project = store_root
        .parent()
        .ok_or_else(|| storage_error("code-index store root has no project parent"))?;
    if project.file_name().and_then(|name| name.to_str()) != Some(project_id.as_str()) {
        return Err(storage_error(
            "code-index store root project identity mismatch",
        ));
    }
    let projects = project
        .parent()
        .ok_or_else(|| storage_error("code-index project root has no projects parent"))?;
    if projects.file_name().and_then(|name| name.to_str()) != Some("projects") {
        return Err(storage_error(
            "code-index store root is outside the projects authority",
        ));
    }
    projects
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| storage_error("projects authority has no profile parent"))
}

fn authority_revision(
    mounted_roots: &BTreeMap<PathBuf, u64>,
    reservations: &BTreeMap<PathBuf, u64>,
    current_scope_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(current_scope_hash.as_bytes());
    for (root, bytes) in mounted_roots.iter().chain(reservations.iter()) {
        hasher.update(root.to_string_lossy().as_bytes());
        hasher.update(bytes.to_be_bytes());
    }
    hex::encode(hasher.finalize())
}

fn environment_bytes(name: &str) -> Result<Option<u64>, CodeIndexSchedulerErrorV1> {
    match std::env::var(name) {
        Ok(value) => value
            .parse::<u64>()
            .map(Some)
            .map_err(|_| storage_error(format!("{name} is not an unsigned byte count"))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(storage_error(format!("{name} is unavailable: {error}"))),
    }
}

fn required_environment_bytes(name: &str) -> Result<u64, CodeIndexSchedulerErrorV1> {
    environment_bytes(name)?.ok_or_else(|| storage_error(format!("{name} is required")))
}

fn now_micros() -> Result<i64, CodeIndexSchedulerErrorV1> {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| storage_error(error.to_string()))?
            .as_micros(),
    )
    .map_err(|_| storage_error("system time does not fit microseconds"))
}

fn storage_error(message: impl Into<String>) -> CodeIndexSchedulerErrorV1 {
    CodeIndexSchedulerErrorV1::Identity(format!(
        "profile storage admission failed: {}",
        message.into()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracedecay_usecases::retention::code_index_scope_recency::record_code_index_scope_access;

    const CURRENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const RECLAIMABLE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const UNKNOWN: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn seeded_profile() -> (tempfile::TempDir, ProjectId) {
        let profile = tempfile::tempdir().unwrap();
        let project_id = ProjectId::new("project.storage-budget-test").unwrap();
        let store = profile
            .path()
            .join("projects")
            .join(project_id.as_str())
            .join("code-index-v1");
        for scope in [CURRENT, RECLAIMABLE, UNKNOWN] {
            std::fs::create_dir_all(store.join(scope)).unwrap();
            std::fs::write(store.join(scope).join("artifact"), scope.as_bytes()).unwrap();
        }
        record_code_index_scope_access(&store.join(RECLAIMABLE), 100, 10).unwrap();
        (profile, project_id)
    }

    #[test]
    fn candidate_policy_pins_current_and_unknown_recency() {
        let (profile, project_id) = seeded_profile();
        let census =
            census_profile_storage(profile.path(), ProfileStorageCensusLimitsV1::default())
                .unwrap();
        let candidates =
            storage_candidates(&census, CURRENT, &BTreeMap::new(), &BTreeMap::new(), false);
        let state = |scope: &str| {
            candidates
                .iter()
                .find(|candidate| candidate.scope_hash == scope)
                .unwrap()
                .reclaimability
        };
        assert_eq!(
            state(CURRENT),
            CodeIndexScopeStorageReclaimabilityV1::Pinned(
                CodeIndexScopeStoragePinV1::CurrentAdmission
            )
        );
        assert_eq!(
            state(RECLAIMABLE),
            CodeIndexScopeStorageReclaimabilityV1::Reclaimable
        );
        assert_eq!(
            state(UNKNOWN),
            CodeIndexScopeStorageReclaimabilityV1::Pinned(
                CodeIndexScopeStoragePinV1::MigrationGrace
            )
        );
        let store = profile
            .path()
            .join("projects")
            .join(project_id.as_str())
            .join("code-index-v1");
        assert_eq!(
            profile_root_for_store(&project_id, &store).unwrap(),
            profile.path()
        );
    }

    #[test]
    fn native_graph_history_pins_otherwise_reclaimable_scopes() {
        let (profile, _) = seeded_profile();
        let census =
            census_profile_storage(profile.path(), ProfileStorageCensusLimitsV1::default())
                .unwrap();
        let candidates =
            storage_candidates(&census, CURRENT, &BTreeMap::new(), &BTreeMap::new(), true);
        assert_eq!(
            candidates
                .iter()
                .find(|candidate| candidate.scope_hash == RECLAIMABLE)
                .unwrap()
                .reclaimability,
            CodeIndexScopeStorageReclaimabilityV1::Pinned(
                CodeIndexScopeStoragePinV1::VectorDependency
            )
        );
    }
}
