//! Code-index generation retention and profile-wide storage admission.
//!
//! Retention modules are self-contained and have no `crate::` references.

pub mod code_index_generations;
pub mod code_index_scope_recency;
pub mod code_index_storage_budget;
pub mod profile_storage_census;
