//! Assembles the served OpenAPI document.
//!
//! The wire DTOs (schemas) live in `flamejob-api`; the operation annotations
//! (`#[utoipa::path]`) live next to their handlers in this crate. This module
//! merges the two — the api crate's schemas plus this crate's paths and the
//! bearer security scheme — into the single document served at `/openapi.json`.
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .build(),
            ),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    modifiers(&SecurityAddon),
    components(schemas(crate::routes::PatchJob, crate::routes::PinRequest)),
    tags(
        (name = "auth", description = "Login and identity"),
        (name = "jobs", description = "Job queue and control"),
        (name = "hashlists", description = "Hashlists and cracked results"),
        (name = "files", description = "Wordlist / rule / mask uploads"),
        (name = "telemetry", description = "Device metrics"),
        (name = "agents", description = "Distributed worker fleet"),
        (name = "directory", description = "AD/LDAP directory auth & SID→role mapping"),
        (name = "meta", description = "Health and events"),
    ),
    paths(
        crate::routes::login,
        crate::routes::me,
        crate::routes::create_api_key,
        crate::routes::list_api_keys,
        crate::routes::revoke_api_key,
        crate::routes::list_jobs,
        crate::routes::create_job,
        crate::routes::validate_args,
        crate::routes::clear_finished_jobs,
        crate::routes::list_job_history,
        crate::routes::get_job,
        crate::routes::rerun_job,
        crate::routes::job_lineage,
        crate::routes::job_diagnosis,
        crate::routes::patch_job,
        crate::routes::list_job_tasks,
        crate::routes::pause_job,
        crate::routes::resume_job,
        crate::routes::cancel_job,
        crate::routes::pin_job,
        crate::routes::unpin_job,
        crate::preempt::set_priority_override,
        crate::preempt::preempt_job,
        crate::preempt::scale_job,
        crate::routes::list_hash_types,
        crate::routes::detect_hash_type,
        crate::routes::list_hashlists,
        crate::routes::create_hashlist,
        crate::routes::set_hashlist_sensitive,
        crate::routes::list_cracked,
        crate::routes::import_hashes,
        crate::routes::list_files,
        crate::routes::storage_usage,
        crate::routes::cloud_status,
        crate::routes::delete_agent,
        crate::routes::upload_file,
        crate::routes::delete_file,
        crate::routes::events,
        crate::routes::create_user,
        crate::settings::get_site_settings,
        crate::settings::put_site_settings,
        crate::directory::routes::get_directory_config,
        crate::directory::routes::put_directory_config,
        crate::directory::routes::test_directory,
        crate::directory::routes::test_login_directory,
        crate::directory::routes::enable_directory,
        crate::directory::routes::disable_directory,
        crate::directory::routes::list_role_map,
        crate::directory::routes::add_role_map,
        crate::directory::routes::delete_role_map,
        crate::directory::routes::list_grants,
        crate::directory::routes::add_grant,
        crate::directory::routes::remove_grant,
        crate::directory::routes::list_quotas,
        crate::directory::routes::put_quota,
        crate::directory::routes::delete_quota,
        crate::pools::list_pools,
        crate::pools::create_pool,
        crate::pools::delete_pool,
        crate::pools::add_pool_member,
        crate::pools::remove_pool_member,
        crate::routes::list_devices,
        crate::routes::device_history,
        crate::integrations::job_status,
        crate::integrations::results_feed,
        crate::intake::hashes,
        crate::intake::files,
        crate::agent::list_agents,
        crate::agent::create_claim,
        crate::agent::enroll,
    )
)]
struct Paths;

/// The merged OpenAPI document served at `/openapi.json`.
pub fn document() -> utoipa::openapi::OpenApi {
    let mut base = flamejob_api::ApiDoc::openapi();
    let mut paths = Paths::openapi();
    base.paths = paths.paths;
    if let Some(src) = paths.components.take() {
        let dst = base.components.get_or_insert_with(Default::default);
        dst.schemas.extend(src.schemas);
        dst.security_schemes.extend(src.security_schemes);
    }
    // Stamp the live crate version so the served API version always matches the
    // release instead of drifting from a hand-maintained literal.
    base.info.version = env!("CARGO_PKG_VERSION").to_string();
    base
}
