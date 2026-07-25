use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use crate::global;

use super::daemon::daemon_tool_json;

async fn strict_registered_project_paths(
    gdb: &tracedecay::global_db::GlobalDb,
) -> tracedecay::errors::Result<Vec<PathBuf>> {
    let projects = gdb.try_list_code_projects(usize::MAX).await?;
    projects
        .iter()
        .enumerate()
        .map(|(index, project)| strict_registered_project_path(&project.display_root, index))
        .collect()
}

fn strict_registered_project_path(
    project_root: &str,
    index: usize,
) -> tracedecay::errors::Result<PathBuf> {
    let path = PathBuf::from(project_root);
    if project_root.is_empty() || !path.is_absolute() {
        return Err(tracedecay::errors::TraceDecayError::Config {
            message: format!(
                "global registry project at index {index} has an invalid display_root: {project_root:?}"
            ),
        });
    }
    Ok(path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProjectIdWipeTarget {
    project_id: String,
    display_root: String,
    data_root: PathBuf,
}

fn project_id_wipe_targets(
    projects: &[tracedecay::global_db::CodeProjectRecord],
    requested_ids: &[String],
    profile_root: &Path,
) -> tracedecay::errors::Result<Vec<ProjectIdWipeTarget>> {
    let requested: std::collections::BTreeSet<&str> =
        requested_ids.iter().map(String::as_str).collect();
    let unknown: Vec<&str> = requested
        .iter()
        .copied()
        .filter(|project_id| {
            !projects
                .iter()
                .any(|project| project.project_id == *project_id)
        })
        .collect();
    if !unknown.is_empty() {
        return Err(tracedecay::errors::TraceDecayError::Config {
            message: format!("unknown registered project id(s): {}", unknown.join(", ")),
        });
    }

    let projects_root = profile_root.join("projects");
    requested
        .into_iter()
        .map(|project_id| {
            let is_safe_component = Path::new(project_id)
                .components()
                .all(|component| matches!(component, std::path::Component::Normal(_)))
                && Path::new(project_id).components().count() == 1;
            if !is_safe_component {
                return Err(tracedecay::errors::TraceDecayError::Config {
                    message: format!("unsafe registered project id: {project_id:?}"),
                });
            }
            let project = projects
                .iter()
                .find(|project| project.project_id == project_id)
                .ok_or_else(|| tracedecay::errors::TraceDecayError::Config {
                    message: format!("registered project disappeared during wipe: {project_id}"),
                })?;
            Ok(ProjectIdWipeTarget {
                project_id: project.project_id.clone(),
                display_root: project.display_root.clone(),
                data_root: projects_root.join(project_id),
            })
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod wipe_target_tests {
    use super::*;

    #[test]
    fn registered_project_path_preserves_an_absolute_root() {
        let root = std::env::current_dir().expect("test process must have a working directory");
        let path = strict_registered_project_path(&root.to_string_lossy(), 0)
            .expect("absolute registry roots are valid");
        assert_eq!(path, root);
    }

    #[test]
    fn registered_project_path_rejects_malformed_roots() {
        for root in ["", "relative/project"] {
            let error = strict_registered_project_path(root, 7)
                .expect_err("a malformed registry root must abort wipe discovery");
            assert!(
                error
                    .to_string()
                    .contains("global registry project at index 7"),
                "unexpected error: {error}"
            );
        }
    }

    fn project(project_id: &str, display_root: &str) -> tracedecay::global_db::CodeProjectRecord {
        tracedecay::global_db::CodeProjectRecord {
            project_id: project_id.to_string(),
            canonical_root: display_root.to_string(),
            display_root: display_root.to_string(),
            git_common_dir: None,
            git_remote_url: None,
            default_branch: None,
            created_at: 1,
            last_seen_at: 1,
        }
    }

    #[test]
    fn project_id_targets_are_exact_deduplicated_registry_matches() {
        let profile_root = Path::new("/profile");
        let projects = [
            project("proj_keep", "/keep"),
            project("proj_remove", "/remove"),
        ];
        let requested = ["proj_remove".to_string(), "proj_remove".to_string()];

        let targets = project_id_wipe_targets(&projects, &requested, profile_root)
            .expect("known project ids should resolve");

        assert_eq!(
            targets,
            vec![ProjectIdWipeTarget {
                project_id: "proj_remove".to_string(),
                display_root: "/remove".to_string(),
                data_root: profile_root.join("projects/proj_remove"),
            }]
        );
    }

    #[test]
    fn project_id_targets_reject_unknown_ids_before_wiping_anything() {
        let projects = [project("proj_known", "/known")];
        let requested = ["proj_known".to_string(), "proj_missing".to_string()];

        let error = project_id_wipe_targets(&projects, &requested, Path::new("/profile"))
            .expect_err("unknown project ids must abort selection");

        assert!(error.to_string().contains("proj_missing"));
    }

    #[test]
    fn project_id_targets_reject_path_components() {
        let projects = [project("../escape", "/escape")];
        let requested = ["../escape".to_string()];

        let error = project_id_wipe_targets(&projects, &requested, Path::new("/profile"))
            .expect_err("project ids must not escape the profile projects directory");

        assert!(error.to_string().contains("unsafe registered project id"));
    }
}

async fn wipe_registered_project_ids(
    profile_root: &Path,
    global_db: &tracedecay::global_db::GlobalDb,
    project_ids: &[String],
) -> tracedecay::errors::Result<()> {
    use std::fs;

    let projects = global_db.try_list_code_projects(usize::MAX).await?;
    let targets = project_id_wipe_targets(&projects, project_ids, profile_root)?;

    for target in &targets {
        if !target.data_root.exists() {
            continue;
        }
        let manifest_path = target.data_root.join("store_manifest.json");
        if manifest_path.is_file() {
            let manifest = tracedecay::storage::read_store_manifest(&manifest_path)?;
            if manifest.project_id.as_deref() != Some(target.project_id.as_str()) {
                return Err(tracedecay::errors::TraceDecayError::Config {
                    message: format!(
                        "refusing to wipe '{}': store manifest belongs to {:?}",
                        target.data_root.display(),
                        manifest.project_id
                    ),
                });
            }
        } else if fs::read_dir(&target.data_root)
            .map(|mut entries| entries.next().is_some())
            .unwrap_or(false)
        {
            return Err(tracedecay::errors::TraceDecayError::Config {
                message: format!(
                    "refusing to wipe non-empty store without manifest: '{}'",
                    target.data_root.display()
                ),
            });
        }
    }

    eprintln!(
        "\x1b[1;31mThis will wipe {} registered TraceDecay project(s):\x1b[0m",
        targets.len()
    );
    for target in &targets {
        eprintln!(
            "  {} ({}) -> {}",
            target.project_id,
            target.display_root,
            target.data_root.display()
        );
    }
    eprintln!("Repository files and identity markers will not be modified.");
    eprint!("Type \x1b[1;32mgo!\x1b[0m to confirm (anything else aborts): ");
    io::stderr().flush().ok();
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer).map_err(|error| {
        tracedecay::errors::TraceDecayError::Config {
            message: format!("failed to read stdin: {error}"),
        }
    })?;
    if answer.trim() != "go!" {
        eprintln!("\x1b[33mAborted — nothing was wiped.\x1b[0m");
        return Ok(());
    }

    let staging_root = profile_root
        .join(".wipe-staging")
        .join(std::process::id().to_string());
    fs::create_dir_all(&staging_root).map_err(|error| {
        tracedecay::errors::TraceDecayError::Config {
            message: format!(
                "failed to create wipe staging directory '{}': {error}",
                staging_root.display()
            ),
        }
    })?;

    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
    for target in &targets {
        if !target.data_root.exists() {
            continue;
        }
        let staged_path = staging_root.join(&target.project_id);
        if let Err(error) = fs::rename(&target.data_root, &staged_path) {
            for (original, staged_path) in staged.iter().rev() {
                let _ = fs::rename(staged_path, original);
            }
            let _ = fs::remove_dir_all(&staging_root);
            return Err(tracedecay::errors::TraceDecayError::Config {
                message: format!(
                    "failed to stage '{}' for wipe: {error}",
                    target.data_root.display()
                ),
            });
        }
        staged.push((target.data_root.clone(), staged_path));
    }

    let selected_ids: Vec<String> = targets
        .iter()
        .map(|target| target.project_id.clone())
        .collect();
    let deleted = global_db.delete_code_projects(&selected_ids).await;
    if deleted != selected_ids.len() {
        for (original, staged_path) in staged.iter().rev() {
            let _ = fs::rename(staged_path, original);
        }
        let _ = fs::remove_dir_all(&staging_root);
        return Err(tracedecay::errors::TraceDecayError::Config {
            message: format!(
                "registry deletion removed {deleted} of {} selected projects; staged stores were restored",
                selected_ids.len()
            ),
        });
    }

    let display_roots: Vec<String> = targets
        .iter()
        .map(|target| target.display_root.clone())
        .collect();
    let _ = global_db.delete_projects(&display_roots).await;

    let mut removal_errors = Vec::new();
    for (_, staged_path) in &staged {
        if let Err(error) = fs::remove_dir_all(staged_path) {
            removal_errors.push(format!("{} ({error})", staged_path.display()));
        }
    }
    if removal_errors.is_empty() {
        let _ = fs::remove_dir_all(&staging_root);
    } else {
        return Err(tracedecay::errors::TraceDecayError::Config {
            message: format!(
                "registry cleanup succeeded, but staged store removal failed: {}",
                removal_errors.join(", ")
            ),
        });
    }

    eprintln!(
        "\x1b[32mWiped {} registered project(s).\x1b[0m",
        targets.len()
    );
    Ok(())
}

/// Handles the `wipe`, `wipe --project-id`, and `wipe --all` commands.
pub(crate) async fn handle_wipe(
    all: bool,
    project_ids: &[String],
) -> tracedecay::errors::Result<()> {
    use std::fs;
    let profile_root = tracedecay::storage::default_profile_root()?;
    let home_tracedecay = Some(profile_root.clone());
    let lifecycle_lease =
        tracedecay::lifecycle_lease::acquire_exclusive_for_profile(&profile_root, "wipe")?;
    let _database_scope =
        tracedecay::db::enter_maintenance_database_scope(&lifecycle_lease, &profile_root, "wipe")?;
    let gdb = tracedecay::global_db::GlobalDb::try_open().await?;

    if !project_ids.is_empty() {
        let global_db =
            gdb.as_ref()
                .ok_or_else(|| tracedecay::errors::TraceDecayError::Config {
                    message: "could not open global DB for project-id wipe".to_string(),
                })?;
        return wipe_registered_project_ids(&profile_root, global_db, project_ids).await;
    }

    // `--all` must enumerate the registry only after exclusive maintenance
    // ownership is active. A strict local query avoids both the daemon
    // discovery-to-lease race and any failure-to-empty fallback before global.db
    // is eligible for removal.
    let project_paths = if all {
        match gdb.as_ref() {
            Some(gdb) => strict_registered_project_paths(gdb).await?,
            None => Vec::new(),
        }
    } else {
        global::gather_target_projects(false, &home_tracedecay).await?
    };
    let mut targets = Vec::new();
    for path in &project_paths {
        let location = global::classify_project_storage_with_registry(
            path,
            gdb.as_ref(),
            home_tracedecay.as_deref(),
        )
        .await;
        if location.status.is_live() {
            targets.push(location);
        }
    }

    if !all && targets.is_empty() {
        eprintln!("No tracedecay projects found in current folder, parents, or children.");
        return Ok(());
    }

    global::print_flash_warning(all, &targets);

    eprint!("Type \x1b[1;32mgo!\x1b[0m to confirm (anything else aborts): ");
    io::stderr().flush().ok();
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer).map_err(|e| {
        tracedecay::errors::TraceDecayError::Config {
            message: format!("failed to read stdin: {e}"),
        }
    })?;
    if answer.trim() != "go!" {
        eprintln!("\x1b[33mAborted — nothing was wiped.\x1b[0m");
        return Ok(());
    }

    let mut removed = 0usize;
    let mut errors = 0usize;
    let mut wiped_paths: Vec<PathBuf> = Vec::new();

    for location in &targets {
        if !location.data_root.exists() {
            continue;
        }
        match fs::remove_dir_all(&location.data_root) {
            Ok(()) => {
                removed += 1;
                wiped_paths.push(location.project_root.clone());
                eprintln!(
                    "  \x1b[32m✔\x1b[0m removed {}",
                    location.data_root.display()
                );
                if let Some(marker_root) = &location.marker_root {
                    let _ = fs::remove_dir_all(marker_root);
                }
            }
            Err(e) => {
                errors += 1;
                eprintln!("  \x1b[31m✗\x1b[0m {} ({e})", location.data_root.display());
            }
        }
    }

    if all {
        drop(gdb);
        if let Some(global_dir) = home_tracedecay.as_ref() {
            for ext in ["db", "db-wal", "db-shm"] {
                let p = global_dir.join(format!("global.{ext}"));
                let _ = fs::remove_file(&p);
            }
            eprintln!(
                "  \x1b[32m✔\x1b[0m emptied global DB at {}/global.db",
                global_dir.display()
            );
        }
    } else if !wiped_paths.is_empty() {
        if let Some(gdb) = gdb.as_ref() {
            let path_strs: Vec<String> = wiped_paths
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect();
            gdb.delete_projects(&path_strs).await;
        }
    }

    eprintln!();
    let suffix = if errors > 0 {
        format!(" ({errors} error(s))")
    } else {
        String::new()
    };
    eprintln!("\x1b[32mWiped {removed} project(s){suffix}.\x1b[0m");
    Ok(())
}

/// Handles the `list` and `list --all` commands.
pub(crate) async fn handle_list(all: bool) -> tracedecay::errors::Result<()> {
    use tracedecay::display::format_token_count;

    let home_tracedecay = tracedecay::config::user_data_dir();
    let project_paths = global::gather_target_projects(all, &home_tracedecay).await?;

    if !all && project_paths.is_empty() {
        println!("No tracedecay projects found in current folder, parents, or children.");
        return Ok(());
    }

    let token_result = daemon_tool_json(
        None,
        "tracedecay_admin_cli",
        serde_json::json!({
            "action": "registry_project_tokens",
            "project_args": &project_paths,
        }),
    )
    .await?;
    let token_rows = token_result
        .get("projects")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut rows: Vec<ListRow> = Vec::with_capacity(project_paths.len());
    let mut total_size: u64 = 0;
    let mut total_tokens: u64 = 0;

    for path in &project_paths {
        let mut location = global::classify_project_storage(path);
        if location.status == global::ProjectStorageStatus::Stale
            && let Some(profile_root) = home_tracedecay.as_deref()
        {
            let context = daemon_tool_json(
                None,
                "tracedecay_admin_cli",
                serde_json::json!({
                    "action": "registry_context",
                    "project_arg": path,
                }),
            )
            .await?;
            if let Some(store) = context
                .get("stores")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|entry| entry.get("store"))
                .find(|store| {
                    store.get("store_kind").and_then(serde_json::Value::as_str)
                        == Some("code_project")
                })
                && let Some(registry_location) =
                    global::classify_registry_storage_value(path, profile_root, store)
            {
                location = registry_location;
            }
        }
        let has_data = location.data_root.exists();
        let size = if has_data {
            global::tracedecay_dir_size(&location.data_root)
        } else {
            0
        };
        let project_key = tracedecay::global_db::GlobalDb::canonical_project_key(path);
        let tokens = token_rows
            .iter()
            .find(|row| {
                row.get("project")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|value| {
                        tracedecay::global_db::GlobalDb::canonical_project_key(Path::new(value))
                            == project_key
                    })
            })
            .and_then(|row| row.get("tokens"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        total_size = total_size.saturating_add(size);
        total_tokens = total_tokens.saturating_add(tokens);
        rows.push(ListRow {
            path: path.clone(),
            status_label: location.status.label(),
            has_data,
            size,
            tokens,
        });
    }

    if all {
        append_orphan_manifest_rows(&mut rows, &project_paths, home_tracedecay.as_deref());
    }

    if rows.is_empty() {
        println!("No tracedecay projects tracked in the global DB.");
        return Ok(());
    }

    total_size = rows.iter().map(|row| row.size).sum();
    total_tokens = rows.iter().map(|row| row.tokens).sum();

    rows.sort_by(|a, b| b.tokens.cmp(&a.tokens).then_with(|| a.path.cmp(&b.path)));

    let path_w = rows
        .iter()
        .map(|r| {
            format!("{} [{}]", r.path.display(), r.status_label)
                .chars()
                .count()
        })
        .max()
        .unwrap_or(0);

    println!("Found {} tracedecay project(s):", rows.len());
    println!();
    for r in &rows {
        let path_str = format!("{} [{}]", r.path.display(), r.status_label);
        let pad = path_w.saturating_sub(path_str.chars().count());
        let size_str = if r.has_data {
            tracedecay::display::format_bytes(r.size)
        } else {
            "—".to_string()
        };
        let tokens_str = if r.tokens == 0 {
            "—".to_string()
        } else {
            format_token_count(r.tokens)
        };
        println!(
            "  {path_str}{pad}  {size:>10}  {tokens:>10} tokens",
            pad = " ".repeat(pad),
            size = size_str,
            tokens = tokens_str
        );
    }
    println!();
    let total_tokens_str = if total_tokens == 0 {
        "—".to_string()
    } else {
        format_token_count(total_tokens)
    };
    println!(
        "Total: {} on disk · {} tokens saved",
        tracedecay::display::format_bytes(total_size),
        total_tokens_str
    );
    Ok(())
}

#[derive(Debug)]
struct ListRow {
    path: std::path::PathBuf,
    status_label: &'static str,
    has_data: bool,
    size: u64,
    tokens: u64,
}

fn append_orphan_manifest_rows(
    rows: &mut Vec<ListRow>,
    project_paths: &[std::path::PathBuf],
    profile_root: Option<&Path>,
) {
    let Some(profile_root) = profile_root else {
        return;
    };
    let registered: std::collections::HashSet<String> = project_paths
        .iter()
        .map(|path| tracedecay::global_db::GlobalDb::canonical_project_key(path))
        .collect();
    let report = tracedecay::migrate::registry::scan_profile_store_manifests(
        profile_root,
        tracedecay::tracedecay::current_timestamp(),
    );
    for plan in report.plans {
        if plan.status != tracedecay::migrate::registry::RegistryReconstructionStatus::Eligible {
            continue;
        }
        let key =
            tracedecay::global_db::GlobalDb::canonical_project_key(&plan.project.project_root);
        if registered.contains(&key) {
            continue;
        }
        let data_root = profile_root.join(&plan.store.store_relpath);
        let has_data = data_root.exists();
        let size = if has_data {
            global::tracedecay_dir_size(&data_root)
        } else {
            0
        };
        rows.push(ListRow {
            path: plan.project.project_root,
            status_label: "orphan manifest-reconstructable",
            has_data,
            size,
            tokens: 0,
        });
    }
}
