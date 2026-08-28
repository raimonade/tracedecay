//! Profile-wide code-index storage admission and eviction planning.
//!
//! This module is deliberately side-effect free. Daemon adapters must prove
//! whether each derived scope is reclaimable, execute selected evictions
//! through the existing journal/quarantine/receipt machinery, then re-plan
//! against a fresh inventory before admitting a build reservation.

use std::collections::BTreeSet;

use thiserror::Error;

/// Profile-wide code-index budget with reserved emergency headroom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeIndexStorageBudgetV1 {
    maximum_bytes: u64,
    low_water_bytes: u64,
    emergency_headroom_bytes: u64,
}

impl CodeIndexStorageBudgetV1 {
    /// Validate a maximum, post-eviction low-water target, and untouchable headroom.
    pub fn new(
        maximum_bytes: u64,
        low_water_bytes: u64,
        emergency_headroom_bytes: u64,
    ) -> Result<Self, CodeIndexStorageBudgetPlanErrorV1> {
        let usable_bytes = maximum_bytes
            .checked_sub(emergency_headroom_bytes)
            .ok_or(CodeIndexStorageBudgetPlanErrorV1::HeadroomExceedsMaximum)?;
        if low_water_bytes > usable_bytes {
            return Err(CodeIndexStorageBudgetPlanErrorV1::LowWaterExceedsUsable {
                low_water_bytes,
                usable_bytes,
            });
        }
        Ok(Self {
            maximum_bytes,
            low_water_bytes,
            emergency_headroom_bytes,
        })
    }

    #[must_use]
    pub const fn maximum_bytes(self) -> u64 {
        self.maximum_bytes
    }

    #[must_use]
    pub const fn low_water_bytes(self) -> u64 {
        self.low_water_bytes
    }

    #[must_use]
    pub const fn emergency_headroom_bytes(self) -> u64 {
        self.emergency_headroom_bytes
    }

    #[must_use]
    pub const fn usable_bytes(self) -> u64 {
        self.maximum_bytes - self.emergency_headroom_bytes
    }
}

/// Why a derived scope cannot participate in budget-driven eviction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeIndexScopeStoragePinV1 {
    CurrentAdmission,
    MountedScheduler,
    VerifiedGenerationLease,
    VectorDependency,
    BuildInFlight,
    RetentionJournal,
    MigrationGrace,
}

/// Adapter-proven reclaimability for one derived code-index scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeIndexScopeStorageReclaimabilityV1 {
    Reclaimable,
    Pinned(CodeIndexScopeStoragePinV1),
}

/// One physical `code-index-v1/<scope-hash>/` directory in the profile census.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeIndexScopeStorageCandidateV1 {
    pub project_id: String,
    pub scope_hash: String,
    pub size_bytes: u64,
    /// Coalesced durable use time. Lower values are evicted first.
    pub last_used_at_micros: i64,
    pub reclaimability: CodeIndexScopeStorageReclaimabilityV1,
}

/// Profile bytes outside scope directories plus reservations participating in admission.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CodeIndexStorageAdmissionRequestV1 {
    /// Every measured profile byte not owned by one inventoried scope, including
    /// sessions, models, receipts, quarantine, and database sidecars.
    pub non_scope_bytes: u64,
    /// Reservations already granted to concurrent builds.
    pub in_flight_reserved_bytes: u64,
    /// Conservative reservation requested by the new build or projection.
    pub requested_bytes: u64,
}

/// Exact scope selected for eviction before admission can commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeIndexScopeStorageEvictionV1 {
    pub project_id: String,
    pub scope_hash: String,
    pub size_bytes: u64,
}

/// A capacity plan that must be revalidated after its evictions execute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeIndexStorageAdmissionPlanV1 {
    pub observed_bytes: u64,
    pub projected_bytes_without_eviction: u64,
    pub planned_reclaim_bytes: u64,
    pub projected_bytes_after_eviction: u64,
    pub evictions: Vec<CodeIndexScopeStorageEvictionV1>,
}

/// Typed evidence explaining why no safe eviction set can admit a reservation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeIndexStorageBudgetExhaustedV1 {
    pub usable_bytes: u64,
    pub observed_bytes: u64,
    pub in_flight_reserved_bytes: u64,
    pub requested_bytes: u64,
    pub projected_bytes_without_eviction: u64,
    pub required_reclaim_bytes: u64,
    pub safely_reclaimable_bytes: u64,
    pub pinned_scope_bytes: u64,
}

/// Admission either provides a revalidatable eviction plan or typed exhaustion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeIndexStorageAdmissionDecisionV1 {
    Admitted(CodeIndexStorageAdmissionPlanV1),
    Denied(CodeIndexStorageBudgetExhaustedV1),
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum CodeIndexStorageBudgetPlanErrorV1 {
    #[error("code-index storage emergency headroom exceeds the configured maximum")]
    HeadroomExceedsMaximum,
    #[error(
        "code-index storage low-water mark {low_water_bytes} exceeds usable capacity {usable_bytes}"
    )]
    LowWaterExceedsUsable {
        low_water_bytes: u64,
        usable_bytes: u64,
    },
    #[error("code-index storage census repeats scope {project_id}/{scope_hash}")]
    DuplicateScopeIdentity {
        project_id: String,
        scope_hash: String,
    },
    #[error("code-index storage census byte total overflowed")]
    CensusByteOverflow,
    #[error("code-index storage admission byte total overflowed")]
    AdmissionByteOverflow,
}

/// Plan deterministic LRU eviction for one profile-wide build reservation.
///
/// Reclaimability is an authority supplied by the adapter, not inferred here.
/// The returned plan grants no reservation by itself: callers must execute and
/// revalidate every eviction under the profile-wide admission lock.
pub fn plan_code_index_storage_admission(
    budget: CodeIndexStorageBudgetV1,
    candidates: &[CodeIndexScopeStorageCandidateV1],
    request: CodeIndexStorageAdmissionRequestV1,
) -> Result<CodeIndexStorageAdmissionDecisionV1, CodeIndexStorageBudgetPlanErrorV1> {
    let mut candidate_keys = BTreeSet::new();
    for candidate in candidates {
        if !candidate_keys.insert((candidate.project_id.as_str(), candidate.scope_hash.as_str())) {
            return Err(CodeIndexStorageBudgetPlanErrorV1::DuplicateScopeIdentity {
                project_id: candidate.project_id.clone(),
                scope_hash: candidate.scope_hash.clone(),
            });
        }
    }
    let scope_bytes = candidates.iter().try_fold(0_u64, |total, candidate| {
        total
            .checked_add(candidate.size_bytes)
            .ok_or(CodeIndexStorageBudgetPlanErrorV1::CensusByteOverflow)
    })?;
    let observed_bytes = request
        .non_scope_bytes
        .checked_add(scope_bytes)
        .ok_or(CodeIndexStorageBudgetPlanErrorV1::CensusByteOverflow)?;
    let projected_bytes_without_eviction = observed_bytes
        .checked_add(request.in_flight_reserved_bytes)
        .and_then(|total| total.checked_add(request.requested_bytes))
        .ok_or(CodeIndexStorageBudgetPlanErrorV1::AdmissionByteOverflow)?;
    let usable_bytes = budget.usable_bytes();
    if projected_bytes_without_eviction <= usable_bytes {
        return Ok(CodeIndexStorageAdmissionDecisionV1::Admitted(
            CodeIndexStorageAdmissionPlanV1 {
                observed_bytes,
                projected_bytes_without_eviction,
                planned_reclaim_bytes: 0,
                projected_bytes_after_eviction: projected_bytes_without_eviction,
                evictions: Vec::new(),
            },
        ));
    }

    let required_reclaim_bytes = projected_bytes_without_eviction.saturating_sub(usable_bytes);
    let desired_reclaim_bytes = projected_bytes_without_eviction
        .saturating_sub(budget.low_water_bytes())
        .max(required_reclaim_bytes);
    let pinned_scope_bytes = candidates.iter().try_fold(0_u64, |total, candidate| {
        if matches!(
            candidate.reclaimability,
            CodeIndexScopeStorageReclaimabilityV1::Pinned(_)
        ) {
            total
                .checked_add(candidate.size_bytes)
                .ok_or(CodeIndexStorageBudgetPlanErrorV1::CensusByteOverflow)
        } else {
            Ok(total)
        }
    })?;
    let safely_reclaimable_bytes = candidates.iter().try_fold(0_u64, |total, candidate| {
        if candidate.reclaimability == CodeIndexScopeStorageReclaimabilityV1::Reclaimable {
            total
                .checked_add(candidate.size_bytes)
                .ok_or(CodeIndexStorageBudgetPlanErrorV1::CensusByteOverflow)
        } else {
            Ok(total)
        }
    })?;

    if safely_reclaimable_bytes < required_reclaim_bytes {
        return Ok(CodeIndexStorageAdmissionDecisionV1::Denied(
            CodeIndexStorageBudgetExhaustedV1 {
                usable_bytes,
                observed_bytes,
                in_flight_reserved_bytes: request.in_flight_reserved_bytes,
                requested_bytes: request.requested_bytes,
                projected_bytes_without_eviction,
                required_reclaim_bytes,
                safely_reclaimable_bytes,
                pinned_scope_bytes,
            },
        ));
    }

    let mut reclaimable = candidates
        .iter()
        .filter(|candidate| {
            candidate.reclaimability == CodeIndexScopeStorageReclaimabilityV1::Reclaimable
        })
        .collect::<Vec<_>>();
    reclaimable.sort_by(|left, right| {
        (
            left.last_used_at_micros,
            left.project_id.as_str(),
            left.scope_hash.as_str(),
        )
            .cmp(&(
                right.last_used_at_micros,
                right.project_id.as_str(),
                right.scope_hash.as_str(),
            ))
    });

    let mut planned_reclaim_bytes = 0_u64;
    let mut evictions = Vec::new();
    for candidate in reclaimable {
        if planned_reclaim_bytes >= desired_reclaim_bytes {
            break;
        }
        planned_reclaim_bytes = planned_reclaim_bytes
            .checked_add(candidate.size_bytes)
            .ok_or(CodeIndexStorageBudgetPlanErrorV1::CensusByteOverflow)?;
        evictions.push(CodeIndexScopeStorageEvictionV1 {
            project_id: candidate.project_id.clone(),
            scope_hash: candidate.scope_hash.clone(),
            size_bytes: candidate.size_bytes,
        });
    }
    let projected_bytes_after_eviction =
        projected_bytes_without_eviction.saturating_sub(planned_reclaim_bytes);

    Ok(CodeIndexStorageAdmissionDecisionV1::Admitted(
        CodeIndexStorageAdmissionPlanV1 {
            observed_bytes,
            projected_bytes_without_eviction,
            planned_reclaim_bytes,
            projected_bytes_after_eviction,
            evictions,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget() -> CodeIndexStorageBudgetV1 {
        CodeIndexStorageBudgetV1::new(1_000, 700, 100).unwrap()
    }

    fn reclaimable(
        project_id: &str,
        scope_hash: &str,
        size_bytes: u64,
        last_used_at_micros: i64,
    ) -> CodeIndexScopeStorageCandidateV1 {
        CodeIndexScopeStorageCandidateV1 {
            project_id: project_id.to_owned(),
            scope_hash: scope_hash.to_owned(),
            size_bytes,
            last_used_at_micros,
            reclaimability: CodeIndexScopeStorageReclaimabilityV1::Reclaimable,
        }
    }

    fn pinned(
        project_id: &str,
        scope_hash: &str,
        size_bytes: u64,
        pin: CodeIndexScopeStoragePinV1,
    ) -> CodeIndexScopeStorageCandidateV1 {
        CodeIndexScopeStorageCandidateV1 {
            project_id: project_id.to_owned(),
            scope_hash: scope_hash.to_owned(),
            size_bytes,
            last_used_at_micros: 0,
            reclaimability: CodeIndexScopeStorageReclaimabilityV1::Pinned(pin),
        }
    }

    #[test]
    fn reservation_below_usable_capacity_needs_no_eviction() {
        let decision = plan_code_index_storage_admission(
            budget(),
            &[reclaimable("project-a", "scope-a", 500, 1)],
            CodeIndexStorageAdmissionRequestV1 {
                non_scope_bytes: 100,
                in_flight_reserved_bytes: 50,
                requested_bytes: 200,
            },
        )
        .unwrap();
        assert_eq!(
            decision,
            CodeIndexStorageAdmissionDecisionV1::Admitted(CodeIndexStorageAdmissionPlanV1 {
                observed_bytes: 600,
                projected_bytes_without_eviction: 850,
                planned_reclaim_bytes: 0,
                projected_bytes_after_eviction: 850,
                evictions: Vec::new(),
            })
        );
    }

    #[test]
    fn over_capacity_evicts_oldest_scopes_to_the_low_water_mark() {
        let decision = plan_code_index_storage_admission(
            budget(),
            &[
                reclaimable("project-b", "newest", 250, 30),
                reclaimable("project-a", "oldest", 200, 10),
                reclaimable("project-a", "middle", 200, 20),
            ],
            CodeIndexStorageAdmissionRequestV1 {
                non_scope_bytes: 100,
                in_flight_reserved_bytes: 0,
                requested_bytes: 300,
            },
        )
        .unwrap();
        let CodeIndexStorageAdmissionDecisionV1::Admitted(plan) = decision else {
            panic!("capacity should be recoverable")
        };
        assert_eq!(
            plan.evictions,
            vec![
                CodeIndexScopeStorageEvictionV1 {
                    project_id: "project-a".to_owned(),
                    scope_hash: "oldest".to_owned(),
                    size_bytes: 200,
                },
                CodeIndexScopeStorageEvictionV1 {
                    project_id: "project-a".to_owned(),
                    scope_hash: "middle".to_owned(),
                    size_bytes: 200,
                },
            ]
        );
        assert_eq!(plan.projected_bytes_without_eviction, 1_050);
        assert_eq!(plan.planned_reclaim_bytes, 400);
        assert_eq!(plan.projected_bytes_after_eviction, 650);
    }

    #[test]
    fn pinned_scopes_are_never_selected() {
        let decision = plan_code_index_storage_admission(
            budget(),
            &[
                pinned(
                    "project-a",
                    "mounted",
                    500,
                    CodeIndexScopeStoragePinV1::MountedScheduler,
                ),
                reclaimable("project-a", "idle", 400, 20),
            ],
            CodeIndexStorageAdmissionRequestV1 {
                non_scope_bytes: 0,
                in_flight_reserved_bytes: 0,
                requested_bytes: 200,
            },
        )
        .unwrap();
        let CodeIndexStorageAdmissionDecisionV1::Admitted(plan) = decision else {
            panic!("idle scope should recover capacity")
        };
        assert_eq!(plan.evictions.len(), 1);
        assert_eq!(plan.evictions[0].scope_hash, "idle");
    }

    #[test]
    fn insufficient_reclaimable_bytes_returns_typed_exhaustion() {
        let decision = plan_code_index_storage_admission(
            budget(),
            &[
                pinned(
                    "project-a",
                    "leased",
                    800,
                    CodeIndexScopeStoragePinV1::VerifiedGenerationLease,
                ),
                reclaimable("project-b", "idle", 50, 1),
            ],
            CodeIndexStorageAdmissionRequestV1 {
                non_scope_bytes: 100,
                in_flight_reserved_bytes: 25,
                requested_bytes: 200,
            },
        )
        .unwrap();
        assert_eq!(
            decision,
            CodeIndexStorageAdmissionDecisionV1::Denied(CodeIndexStorageBudgetExhaustedV1 {
                usable_bytes: 900,
                observed_bytes: 950,
                in_flight_reserved_bytes: 25,
                requested_bytes: 200,
                projected_bytes_without_eviction: 1_175,
                required_reclaim_bytes: 275,
                safely_reclaimable_bytes: 50,
                pinned_scope_bytes: 800,
            })
        );
    }

    #[test]
    fn request_larger_than_low_water_can_still_fit_below_the_hard_limit() {
        let decision = plan_code_index_storage_admission(
            budget(),
            &[reclaimable("project-a", "idle", 300, 1)],
            CodeIndexStorageAdmissionRequestV1 {
                non_scope_bytes: 0,
                in_flight_reserved_bytes: 0,
                requested_bytes: 800,
            },
        )
        .unwrap();
        let CodeIndexStorageAdmissionDecisionV1::Admitted(plan) = decision else {
            panic!("the request fits after reclaiming the idle scope")
        };
        assert_eq!(plan.planned_reclaim_bytes, 300);
        assert_eq!(plan.projected_bytes_after_eviction, 800);
    }

    #[test]
    fn equal_recency_uses_project_and_scope_identity_as_a_stable_tie_breaker() {
        let decision = plan_code_index_storage_admission(
            CodeIndexStorageBudgetV1::new(500, 300, 0).unwrap(),
            &[
                reclaimable("project-b", "scope-a", 200, 10),
                reclaimable("project-a", "scope-b", 200, 10),
                reclaimable("project-a", "scope-a", 200, 10),
            ],
            CodeIndexStorageAdmissionRequestV1 {
                non_scope_bytes: 0,
                in_flight_reserved_bytes: 0,
                requested_bytes: 100,
            },
        )
        .unwrap();
        let CodeIndexStorageAdmissionDecisionV1::Admitted(plan) = decision else {
            panic!("capacity should be recoverable")
        };
        assert_eq!(plan.evictions[0].project_id, "project-a");
        assert_eq!(plan.evictions[0].scope_hash, "scope-a");
        assert_eq!(plan.evictions[1].project_id, "project-a");
        assert_eq!(plan.evictions[1].scope_hash, "scope-b");
    }

    #[test]
    fn duplicate_scope_identity_is_rejected_before_reclaim_is_counted() {
        let duplicate = reclaimable("project-a", "scope-a", 300, 1);
        assert_eq!(
            plan_code_index_storage_admission(
                budget(),
                &[duplicate.clone(), duplicate],
                CodeIndexStorageAdmissionRequestV1 {
                    non_scope_bytes: 0,
                    in_flight_reserved_bytes: 0,
                    requested_bytes: 500,
                },
            ),
            Err(CodeIndexStorageBudgetPlanErrorV1::DuplicateScopeIdentity {
                project_id: "project-a".to_owned(),
                scope_hash: "scope-a".to_owned(),
            })
        );
    }

    #[test]
    fn invalid_budget_is_rejected_before_planning() {
        assert_eq!(
            CodeIndexStorageBudgetV1::new(100, 50, 101),
            Err(CodeIndexStorageBudgetPlanErrorV1::HeadroomExceedsMaximum)
        );
        assert_eq!(
            CodeIndexStorageBudgetV1::new(100, 91, 10),
            Err(CodeIndexStorageBudgetPlanErrorV1::LowWaterExceedsUsable {
                low_water_bytes: 91,
                usable_bytes: 90,
            })
        );
    }
}
