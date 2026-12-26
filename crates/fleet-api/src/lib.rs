//! The public HTTP API adapter.
//!
//! This crate owns the shape of `/api/v1`: its envelopes, its error contract,
//! its correlation and idempotency headers, its pagination conventions, and the
//! `OpenAPI` document generated from them. Business rules live in the application
//! and domain layers; nothing here decides what an operation means.
//!
//! The document at `packages/api-client/openapi.json` is generated from this
//! code by the `fleet-openapi` binary and is the sole input to the generated
//! TypeScript client. Hand-editing either artifact is a defect.

#![warn(missing_docs)]

pub mod apply;
pub mod audit;
pub mod auth;
pub mod coolify;
mod correlation;
pub mod credentials;
pub mod desired;
pub mod dns;
mod envelope;
mod error;
pub mod external_accounts;
pub mod frogenv;
pub mod hardware;
pub mod images;
pub mod lab;
pub mod lab_artifacts;
pub mod lab_exec_detach;
pub mod lab_hardware;
pub mod lab_pools;
pub mod lab_put;
pub mod machine_access;
pub mod machine_remove;
pub mod machine_terminal;
pub mod machine_usb;
pub mod machines;
mod meta;
pub mod mise;
pub mod node;
pub mod onboarding;
pub mod operations;
pub mod persistent_machines;
pub mod plans;
pub mod projects;
pub mod proxmox;
pub mod proxmox_console;
pub mod proxmox_privileges;
pub mod proxmox_tasks;
pub mod ready;
pub mod registry;
pub mod requests;
pub mod services;
pub mod site_templates;
pub mod skill_catalog;
pub mod skills;
pub mod system;
pub mod tailnet;

use std::sync::Arc;

use axum::{Extension, Router, http::StatusCode, middleware};
use fleet_core::{CorrelationId, ErrorCode, PublicError, RetryClass};

pub use fleet_application::authz::ActingPrincipal;
use std::str::FromStr as _;
use utoipa::OpenApi;
use utoipa_axum::{router::OpenApiRouter, routes};

pub use correlation::{CORRELATION_ID_HEADER, IDEMPOTENCY_KEY_HEADER};
pub use envelope::{
    DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, OperationAccepted, OperationStatus, Page, PageInfo,
    Resource,
};
pub use error::{ApiError, ApiErrorResponse, FieldViolation, Retry};
pub use meta::Meta;

/// The version segment of every published path.
pub const API_VERSION: &str = "v1";

/// The prefix every published path is served under.
pub const API_BASE_PATH: &str = "/api/v1";

/// The generated `OpenAPI` document's root definition.
///
/// `info.version` tracks the API path version rather than the crate version, so
/// releasing the controller does not rewrite the document and every client
/// generated from it.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Fleet Manager API",
        version = "v1",
        description = "The public Fleet Manager control API. Mutations return durable operations; \
                       the controller-node channel is a separate, separately versioned protocol.",
        license(name = "Apache-2.0", url = "https://www.apache.org/licenses/LICENSE-2.0")
    ),
    components(schemas(
        ApiError,
        FieldViolation,
        Retry,
        PageInfo,
        OperationAccepted,
        OperationStatus,
        operations::CreateOperationRequest,
        operations::OperationDto,
        machines::CapabilityFactDto,
        machines::EndpointDto,
        machines::InventoryObservationDto,
        machines::MachineDto,
        machines::GuestLinkDto,
        machines::LinkGuestRequest,
        machines::RegisterNodeMachineRequest,
        onboarding::AddedMachineDto,
        projects::CheckoutFactDto,
        projects::CheckoutAuthDto,
        projects::DiscoveredCheckoutDto,
        projects::RecordCheckoutsRequest,
        projects::StartDiscoveryRequest,
        skills::SkillsAuthDto,
        skills::StartSkillsOperationRequest,
        skills::SkillsSnapshotDto,
        desired::DesiredResourceDto,
        desired::DesiredRevisionDto,
        desired::ConfigureSourceRequest,
        desired::StoreCredentialRequest,
        desired::StoredCredentialDto,
        desired::DesiredHistoryEntryDto,
        desired::DesiredSourceDto,
        desired::DesiredStatusDto,
        desired::RegistrySettingsDto,
        desired::UpdateRegistrySettingsRequest,
        plans::ApplyPlanRequest,
        plans::DriftCountsDto,
        plans::MachineDriftDto,
        plans::PlanActionDto,
        plans::PlanApprovalDto,
        plans::PlanDto,
        plans::PlanRevisionDto,
        desired::FetchDesiredRequest,
        registry::RegistryRevisionDto,
        registry::RegistryTypeDto,
        registry::RegistryTypeList,
        registry::RegistryTargetDto,
        registry::RegistryRelationDto,
        registry::RegistryEntryDto,
        registry::RegistryReferenceDto,
        registry::RdapStatusDto,
        registry::RdapObservationDto,
        registry::DnsRecordsDto,
        registry::DnsStatusDto,
        registry::DnsObservationDto,
        registry::DomainObservationDto,
        registry::FieldStateDto,
        registry::FieldDiffDto,
        registry::SeverityDto,
        registry::WarningCodeDto,
        registry::DomainWarningDto,
        registry::SuggestedFieldDto,
        registry::DomainObservationViewDto,
        registry::DomainObservationPage,
        desired::RevisionRequest,
        skill_catalog::CatalogContentDto,
        skill_catalog::CatalogDto,
        skill_catalog::CatalogFileDto,
        skill_catalog::CatalogSourceDto,
        skill_catalog::CatalogVersionDto,
        skill_catalog::CatalogRolloutPlanDto,
        skill_catalog::CatalogRolloutRequest,
        skill_catalog::SaveCatalogRequest,
        frogenv::FrogenvActionDto,
        frogenv::FrogenvAuthDto,
        frogenv::StartFrogenvOperationRequest,
        mise::MiseActionDto,
        mise::MiseAuthDto,
        mise::StartMiseOperationRequest,
        ready::ReadyAuthDto,
        ready::ReadyToolDto,
        ready::StartReadyRequest,
        apply::ApplyActionDto,
        apply::ApplyApprovalDto,
        apply::ApplyAuthDto,
        apply::FieldDifferenceDto,
        apply::StartApplyRequest,
        audit::AuditEventDto,
        projects::CreateProjectRequest,
        projects::ProjectDto,
        projects::UpdateProjectRequest,
        onboarding::ConfirmHostKeyRequest,
        onboarding::CreateOnboardingDraftRequest,
        onboarding::DraftEndpointDto,
        onboarding::DuplicateCandidateDto,
        onboarding::OnboardAuthDto,
        onboarding::OnboardHostKeyDto,
        onboarding::OnboardingDraftDetailDto,
        onboarding::OnboardingDraftDto,
        onboarding::SetupFollowUpDto,
        onboarding::ShellCheckDto,
        onboarding::TestOutcomeDto,
        system::SystemInfo,
        system::SshPublicKeyInfo,
        system::SshKeyState,
        tailnet::ConfigureTailnetRequest,
        tailnet::CorrelatedDeviceDto,
        tailnet::CorrelationCandidateDto,
        tailnet::ImportTailnetDeviceRequest,
        tailnet::TailnetStatusDto,
        dns::AccountZonesDto,
        dns::CreateDnsChangeRequest,
        dns::DnsChangeKind,
        dns::CloudflareDnsObservationDto,
        dns::CloudflareDnsObservationsDto,
        dns::DnsRecordDto,
        dns::CloudflareDnsRecordsDto,
        dns::DnsZoneDto,
        dns::DnsZonesDto,
        coolify::CoolifyObservationDto,
        coolify::CoolifyClassDto,
        coolify::CoolifyFailureDto,
        coolify::CoolifyServerDto,
        coolify::CoolifyProjectDto,
        coolify::CoolifyEnvironmentDto,
        coolify::CoolifyApplicationDto,
        coolify::CoolifyServiceDto,
        coolify::CoolifyDatabaseDto,
        coolify::CoolifyDeploymentDto,
        services::ServicesPage,
        services::ServiceDetailDto,
        services::RunningServiceDto,
        services::ServiceMachineRefDto,
        services::ServicePlacementDto,
        services::ServiceServerDto,
        services::ServiceCoolifyDto,
        services::ServiceContainerDto,
        services::ServiceDeployDto,
        services::ServiceRegistryLinkDto,
        services::AmbiguousServerDto,
        services::InputStateDto,
        services::AccountCoverageDto,
        services::ServicesCoverageDto,
        services::ServiceActionBody,
        services::ServiceLogsDto,
        site_templates::SiteTemplatesDto,
        site_templates::SiteTemplateDto,
        site_templates::SiteTemplateSourceDto,
        site_templates::SiteTemplateEnvDto,
        site_templates::SiteDeployBody,
        external_accounts::CreateExternalAccountRequest,
        external_accounts::UpdateExternalAccountRequest,
        external_accounts::ExternalAccountDto,
        external_accounts::ExternalProbeDto,
        external_accounts::ExternalProviderKindDto,
        external_accounts::ProbeStatusDto,
        proxmox::ConfirmProxmoxFingerprintRequest,
        proxmox::CreateProxmoxAccountRequest,
        proxmox::ProxmoxAccountDto,
        proxmox::ProxmoxDiscoveryDto,
        proxmox::ProxmoxFingerprintDto,
        proxmox::ProxmoxResourceDto,
        proxmox::AssociatedGuestDto,
        proxmox::AssociationCandidateDto,
        proxmox::ObserveProxmoxGuestRequest,
        proxmox::StartProxmoxLifecycleRequest,
        proxmox::ProxmoxReviewDto,
        proxmox::ReviewProxmoxOperationRequest,
        proxmox::StartReviewedProxmoxOperationRequest,
        images::BuildImageRequest,
        images::ImageBuildDto,
        images::ImageBuildTemplateDto,
        lab::LabTemplateDto,
        lab::LabTemplateContentDto,
        lab::LabTemplateVersionDto,
        lab::ProvisionRecordDto,
        lab::SaveLabTemplateRequest,
        lab::CreateLeaseRequest,
        lab::LeaseDto,
        lab::ReleaseLeaseRequest,
        lab::StartLeaseProvisionRequest,
        lab::ExtendLeaseRequest,
        lab_pools::LabPoolDto,
        lab_pools::LabPoolMemberDto,
        lab_pools::CreateLabPoolRequest,
        lab_pools::FillLabPoolRequest,
        lab_pools::DrainLabPoolRequest,
        lab_pools::LabPoolDrainDto,
        images::RecipeDto,
        images::RecipeVersionDto,
        images::SaveRecipeRequest,
        images::PublishRecipeRequest,
        proxmox::ProviderAgentDto,
        proxmox::ProviderInterfaceDto,
        proxmox_console::CreateConsoleSessionRequest,
        proxmox_console::ConsoleSessionDto,
        proxmox_privileges::ProxmoxPrivilegesDto,
        proxmox_privileges::ProxmoxTierPrivilegesDto,
        proxmox_privileges::ProxmoxPrivilegeCheckDto,
        proxmox_privileges::ProxmoxMissingPrivilegesDto,
        proxmox_privileges::ProxmoxPrivilegeTierDto,
        proxmox_privileges::ProxmoxPrivilegeStatusDto,
        hardware::HardwareStatusDto,
        hardware::HardwareUnsupportedReasonDto,
        hardware::HardwareEntryDto,
        hardware::HardwareGuestDto,
        hardware::HardwareHolderDto,
        hardware::HardwareExternalReferenceDto,
        hardware::HardwareObservationDto,
        hardware::HardwareDeviceDto,
        hardware::HardwareSupportDto,
        hardware::HardwareGuestScanDto,
        hardware::HardwareGuestVisibilityDto,
        hardware::HardwareGuestVisibilityStateDto,
        hardware::HardwareGuestVisibilityReasonDto,
        hardware::HardwareRefreshDto,
        hardware::RefreshHardwareRequest,
        hardware::OverrideReleaseRequest,
        hardware::HardwareOverrideOutcomeDto,
        hardware::HardwareOverrideReleaseDto,
        node::CreateEnrollmentTokenRequest,
        node::EnrollmentTokenCreatedDto,
        node::EnrollmentTokenDto,
        node::EnrollmentTokenListDto,
        node::NodeCredentialDto,
        node::NodeIdentityDto,
        node::NodeRevokedDto,
        node::NodeViewDto
    )),
    tags(
        (name = "meta", description = "Service and contract description."),
        (name = "system", description = "The controller's own view of itself."),
        (name = "events", description = "Payload-free SSE invalidation notifications."),
        (name = "audit", description = "Authorized, metadata-only audit event queries."),
        (name = "desired", description = "The active desired-state revision and its validated, non-secret resources. Read-only; activation is an operation."),
        (name = "registry", description = "The descriptive Registry of the active desired revision: types, entries, and relations. Edits are commits to the Fleet repository; the only mutation is recording public RDAP/DNS observations of domain entries."),
        (name = "dns", description = "DNS zones and records read through a Cloudflare external account, and record changes (`dns.record.upsert`, `dns.record.delete`) requested through the action broker with a computed preview. Fleet holds the token and never returns it."),
        (name = "services", description = "Running services: Coolify resources joined with Docker containers on Fleet machines and with Registry entries. Read-only; inputs the caller may not read are left out and reported in the coverage."),
        (name = "operations", description = "Durable operations: accepted remote work."),
        (name = "requests", description = "The action broker (ADR 0016): agents request typed provider actions; policy or a person approves them; approved requests run as durable operations. Before authenticated identities, policy is a guardrail keyed on risk class, not a security boundary."),
        (name = "credentials", description = "Delegated, scoped, short-lived credentials for CI and agents (ADR 0011). The token is returned once at issue time and is never listed or audited."),
        (
            name = "machines",
            description = "The operational machine view: identity, endpoints, capability facts, \
                           connectivity state, and the last observation. Endpoint references are \
                           redacted unless the caller may read sensitive endpoint detail."
        ),
        (
            name = "projects",
            description = "Projects keyed by normalized Git remote, with per-machine observed checkouts. The remote is the identity; checkouts are facts."
        ),
        (
            name = "tailnet",
            description = "Optional Tailscale discovery: correlated tailnet devices and the import handoff into the onboarding flow. Correlation is evidence only; Fleet identity never derives from Tailscale."
        ),
        (
            name = "lab",
            description = "Fleet Lab: versioned templates pinning promoted image versions, the provisioning saga's records, and the readiness states. TTL begins at ready."
        ),
        (
            name = "images",
            description = "Image recipes and their immutable published versions, built over the operator-installed Packer CLI. The content is stored verbatim, but Fleet refuses recipes that fail the structural gate described in docs/architecture/lab.md (legacy JSON with an allowlisted structure) at publish and again before every build; Packer's own fields are otherwise not re-validated."
        ),
        (
            name = "lab",
            description = "Fleet Lab: versioned templates pinning promoted image versions, the provisioning saga's records, and the readiness states. TTL begins at ready."
        ),
        (
            name = "images",
            description = "Image recipes and their immutable published versions, built over the operator-installed Packer CLI. The content is stored verbatim, but Fleet refuses recipes that fail the structural gate described in docs/architecture/lab.md (legacy JSON with an allowlisted structure) at publish and again before every build; Packer's own fields are otherwise not re-validated."
        ),
        (
            name = "external-accounts",
            description = "External provider accounts for API-token providers (Coolify, Cloudflare), with a health and permission probe. The token is write-only and never returned."
        ),
        (
            name = "proxmox",
            description = "Proxmox accounts, TLS fingerprint trust, and cluster discovery. The token secret is write-only; discovery is locked until the host fingerprint is confirmed."
        ),
        (
            name = "hardware",
            description = "The USB hardware inventory (M11, ADR 0019): PVE USB resource mappings as devices with an explained status. Listing reads Fleet's own records; refresh reads Proxmox through the account's token and is an authorized, audited mutation of those records. Fleet never creates or edits a mapping."
        ),
        (
            name = "nodes",
            description = "Node enrollment and identity: enrollment tokens, node state, and revocation. \
                           The machine-facing enrollment endpoints under /api/node/v1 are versioned with \
                           the node protocol and documented in proto/README.md, not here."
        )
    )
)]
pub struct ApiDoc;

/// Builds the API router and the `OpenAPI` document describing it.
///
/// Both come from one registration, so a handler cannot be served without being
/// documented or documented without being served.
#[allow(clippy::too_many_lines)]
pub fn api(state: Arc<operations::ApiState>) -> (Router, utoipa::openapi::OpenApi) {
    let (router, openapi) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .nest(
            API_BASE_PATH,
            OpenApiRouter::new()
                .routes(routes!(meta::get_meta))
                .routes(routes!(
                    operations::create_operation,
                    operations::list_operations
                ))
                .routes(routes!(operations::get_operation))
                .routes(routes!(operations::cancel_operation))
                .routes(routes!(system::get_system_info))
                .routes(routes!(system::get_ssh_public_key))
                .routes(routes!(audit::list_audit_events))
                .routes(routes!(system::stream_operation_events))
                .routes(routes!(system::stream_fleet_events))
                .routes(routes!(machines::list_machines))
                .routes(routes!(machines::get_machine))
                .routes(routes!(machines::register_node_machine))
                .routes(routes!(
                    machines::link_machine_guest,
                    machines::unlink_machine_guest
                ))
                .routes(routes!(machines::clear_machine_endpoint_guest_os))
                .routes(routes!(projects::create_project, projects::list_projects))
                .routes(routes!(projects::get_project))
                .routes(routes!(projects::update_project))
                .routes(routes!(projects::delete_project))
                .routes(routes!(projects::start_discovery))
                .routes(routes!(projects::record_checkouts))
                .routes(routes!(skills::start_skills_operation))
                .routes(routes!(skills::get_machine_skills))
                .routes(routes!(skills::get_skills_matrix))
                .routes(routes!(
                    skill_catalog::list_catalog,
                    skill_catalog::create_catalog
                ))
                .routes(routes!(skill_catalog::get_catalog))
                .routes(routes!(skill_catalog::update_catalog))
                .routes(routes!(skill_catalog::publish_catalog))
                .routes(routes!(skill_catalog::list_catalog_versions))
                .routes(routes!(skill_catalog::preview_catalog_rollout))
                .routes(routes!(skill_catalog::start_catalog_rollout))
                .routes(routes!(registry::list_registry_types))
                .routes(routes!(registry::list_registry_entries))
                .routes(routes!(registry::get_registry_entry))
                .routes(routes!(registry::list_registry_entry_references))
                .routes(routes!(registry::list_registry_references))
                .routes(routes!(registry::list_domain_observations))
                .routes(routes!(registry::get_domain_observation))
                .routes(routes!(registry::refresh_domain_observation))
                .routes(routes!(desired::get_desired_revision))
                .routes(routes!(desired::list_desired_resources))
                .routes(routes!(
                    desired::get_desired_source,
                    desired::configure_desired_source
                ))
                .routes(routes!(desired::store_desired_source_credential))
                .routes(routes!(
                    desired::get_registry_settings,
                    desired::update_registry_settings
                ))
                .routes(routes!(desired::list_desired_history))
                .routes(routes!(desired::fetch_desired_revision))
                .routes(routes!(desired::activate_desired_revision))
                .routes(routes!(desired::rollback_desired_revision))
                .routes(routes!(frogenv::start_frogenv_operation))
                .routes(routes!(mise::start_mise_operation))
                .routes(routes!(ready::start_ready_workflow))
                .routes(routes!(apply::start_apply_workflow))
                .routes(routes!(plans::create_machine_plan))
                .routes(routes!(plans::list_desired_drift))
                .routes(routes!(plans::get_machine_drift))
                .routes(routes!(plans::apply_machine_plan))
                .routes(routes!(
                    onboarding::create_onboarding_draft,
                    onboarding::list_onboarding_drafts
                ))
                .routes(routes!(onboarding::get_onboarding_draft))
                .routes(routes!(onboarding::test_onboarding_draft))
                .routes(routes!(onboarding::discover_onboarding_draft))
                .routes(routes!(onboarding::confirm_onboarding_host_key))
                .routes(routes!(onboarding::add_onboarding_machine))
                .routes(routes!(onboarding::cancel_onboarding_draft))
                .routes(routes!(
                    node::create_enrollment_token,
                    node::list_enrollment_tokens
                ))
                .routes(routes!(node::get_node))
                .routes(routes!(node::revoke_node))
                .routes(routes!(tailnet::get_tailnet_status))
                .routes(routes!(tailnet::configure_tailnet))
                .routes(routes!(tailnet::clear_tailnet))
                .routes(routes!(tailnet::list_tailnet_devices))
                .routes(routes!(tailnet::import_tailnet_device))
                .routes(routes!(
                    proxmox::list_proxmox_accounts,
                    proxmox::create_proxmox_account
                ))
                .routes(routes!(
                    external_accounts::list_external_accounts,
                    external_accounts::create_external_account
                ))
                .routes(routes!(
                    external_accounts::get_external_account,
                    external_accounts::update_external_account,
                    external_accounts::delete_external_account
                ))
                .routes(routes!(external_accounts::probe_external_account))
                .routes(routes!(coolify::discover_coolify_account))
                .routes(routes!(coolify::get_coolify_observations))
                .routes(routes!(services::list_running_services))
                .routes(routes!(services::get_running_service))
                .routes(routes!(services::request_service_action))
                .routes(routes!(services::get_service_logs))
                .routes(routes!(services::get_service_settings))
                .routes(routes!(services::request_service_env_change))
                .routes(routes!(services::request_service_domains_change))
                .routes(routes!(services::request_service_health_change))
                .routes(routes!(site_templates::list_site_templates))
                .routes(routes!(site_templates::request_site_deployment))
                .routes(routes!(proxmox::delete_proxmox_account))
                .routes(routes!(proxmox::observe_proxmox_fingerprint))
                .routes(routes!(proxmox::confirm_proxmox_fingerprint))
                .routes(routes!(proxmox::discover_proxmox_cluster))
                .routes(routes!(proxmox_privileges::get_proxmox_privileges))
                .routes(routes!(hardware::list_hardware_devices))
                .routes(routes!(hardware::refresh_hardware))
                .routes(routes!(hardware::override_release_hardware_reservation))
                .routes(routes!(proxmox_console::create_proxmox_console_session))
                .routes(routes!(proxmox::list_proxmox_guests))
                .routes(routes!(proxmox::observe_proxmox_guest))
                .routes(routes!(proxmox::start_proxmox_lifecycle))
                .routes(routes!(proxmox::review_proxmox_operation))
                .routes(routes!(proxmox_tasks::list_proxmox_tasks))
                .routes(routes!(
                    images::list_image_recipes,
                    images::create_image_recipe
                ))
                .routes(routes!(images::get_image_recipe))
                .routes(routes!(images::update_image_recipe))
                .routes(routes!(images::delete_image_recipe))
                .routes(routes!(images::publish_image_recipe))
                .routes(routes!(images::list_image_recipe_versions))
                .routes(routes!(
                    images::start_image_build,
                    images::list_image_builds
                ))
                .routes(routes!(images::get_image_build))
                .routes(routes!(images::promote_image_version))
                .routes(routes!(images::get_image_version))
                .routes(routes!(images::list_image_build_addresses))
                .routes(routes!(images::clear_image_build_address))
                .routes(routes!(
                    images::list_image_secrets,
                    images::set_image_secret
                ))
                .routes(routes!(images::delete_image_secret))
                .routes(routes!(
                    credentials::list_credentials,
                    credentials::issue_credential
                ))
                .routes(routes!(credentials::revoke_credential))
                .routes(routes!(
                    requests::create_action_request,
                    requests::list_action_requests
                ))
                .routes(routes!(dns::list_dns_zones))
                .routes(routes!(dns::list_dns_records))
                .routes(routes!(dns::list_dns_observations))
                .routes(routes!(dns::create_dns_change))
                .routes(routes!(requests::get_action_request))
                .routes(routes!(requests::approve_action_request))
                .routes(routes!(requests::deny_action_request))
                .routes(routes!(lab::list_lab_templates, lab::create_lab_template))
                .routes(routes!(lab::get_lab_template))
                .routes(routes!(lab::update_lab_template))
                .routes(routes!(lab::delete_lab_template))
                .routes(routes!(lab::publish_lab_template))
                .routes(routes!(lab::start_lab_provision))
                .routes(routes!(lab::list_lab_provisions))
                .routes(routes!(lab::create_lab_lease))
                .routes(routes!(lab::start_lab_lease_provision))
                .routes(routes!(lab::list_lab_leases))
                .routes(routes!(lab::release_lab_lease))
                .routes(routes!(lab::retry_lab_lease_cleanup))
                .routes(routes!(lab::extend_lab_lease))
                .routes(routes!(lab::get_lab_lease))
                .routes(routes!(lab::exec_lab_lease))
                .routes(routes!(lab_exec_detach::exec_detached_lab_lease))
                .routes(routes!(lab_exec_detach::get_detached_exec))
                .routes(routes!(lab::sweep_lab_leases))
                .routes(routes!(lab_artifacts::collect_lab_artifacts))
                .routes(routes!(lab_put::put_lab_file))
                .routes(routes!(lab_hardware::attach_lab_lease_hardware))
                .routes(routes!(lab_hardware::detach_lab_lease_hardware))
                .routes(routes!(machine_remove::review_machine_removal))
                .routes(routes!(machine_remove::remove_machine))
                .routes(routes!(machine_usb::review_machine_usb_attach))
                .routes(routes!(machine_usb::attach_machine_usb))
                .routes(routes!(machine_usb::review_machine_usb_detach))
                .routes(routes!(machine_usb::detach_machine_usb))
                .routes(routes!(machine_access::store_machine_ssh_key))
                .routes(routes!(
                    machine_access::get_machine_endpoint_auth,
                    machine_access::set_machine_endpoint_auth,
                    machine_access::clear_machine_endpoint_auth
                ))
                .routes(routes!(machine_access::exec_machine))
                .routes(routes!(machine_terminal::create_machine_terminal_session))
                .routes(routes!(persistent_machines::review_machine_create))
                .routes(routes!(persistent_machines::create_machine))
                .routes(routes!(persistent_machines::request_machine_create))
                .routes(routes!(persistent_machines::store_machine_product_key))
                .routes(routes!(persistent_machines::list_persistent_guests))
                .routes(routes!(persistent_machines::review_register_guest))
                .routes(routes!(persistent_machines::register_guest))
                .routes(routes!(persistent_machines::review_unregister_guest))
                .routes(routes!(persistent_machines::unregister_guest))
                .routes(routes!(persistent_machines::review_abandon_marker))
                .routes(routes!(persistent_machines::abandon_marker))
                .routes(routes!(machine_access::collect_machine_files))
                .routes(routes!(
                    machine_access::put_machine_file,
                    machine_access::list_machine_files
                ))
                .routes(routes!(machine_access::get_machine_file))
                .routes(routes!(machine_access::download_machine_file))
                .routes(routes!(lab_artifacts::list_lab_artifacts))
                .routes(routes!(lab_artifacts::get_lab_artifact))
                .routes(routes!(lab_artifacts::download_lab_artifact))
                .routes(routes!(
                    lab_pools::list_lab_pools,
                    lab_pools::create_lab_pool
                ))
                .routes(routes!(lab_pools::get_lab_pool, lab_pools::delete_lab_pool))
                .routes(routes!(lab_pools::fill_lab_pool))
                .routes(routes!(lab_pools::drain_lab_pool))
                .routes(routes!(proxmox::start_reviewed_proxmox_operation))
                .with_state(state),
        )
        .split_for_parts();

    let router = router.fallback(not_found);

    (router, openapi)
}

/// Builds the API router over the given state.
pub fn router(state: Arc<operations::ApiState>) -> Router {
    correlate_router(unwrapped_router(state))
}

/// Builds the API routes without correlation middleware, for a controller
/// composition root that applies a wider request gate and correlation layer.
pub fn unwrapped_router(state: Arc<operations::ApiState>) -> Router {
    api(state).0
}

/// Applies the API correlation contract to a wider controller router.
pub fn correlate_router(router: Router) -> Router {
    router.layer(middleware::from_fn(correlation::correlate))
}

/// Builds the API router for a dedicated Tailscale Serve listener. A request
/// must be resolved by the configured loopback caller middleware; rejected
/// requests receive a correlated API error before reaching the route router.
pub fn tailscale_serve_router(
    state: Arc<operations::ApiState>,
    peer: fleet_auth::TailscaleServePeer,
) -> Router {
    tailscale_serve_guard(router(state), peer)
}

/// Applies loopback Tailscale caller resolution and the corresponding 401
/// rejection to a complete controller router. The public API can keep its
/// correlation middleware scoped to its handlers; the node protocol retains
/// its separate correlation contract.
pub fn tailscale_serve_guard(router: Router, peer: fleet_auth::TailscaleServePeer) -> Router {
    router
        .layer(middleware::from_fn(auth::reject_unauthenticated_caller))
        .layer(middleware::from_fn_with_state(
            peer,
            fleet_auth::resolve_tailscale_serve_caller,
        ))
}

/// Builds the `OpenAPI` document. The document describes the router's
/// contract; the state is needed to build the router, so a throwaway state
/// documents the same paths without touching any backend.
#[must_use]
pub fn openapi() -> utoipa::openapi::OpenApi {
    let (router, openapi) = api(Arc::new(operations::ApiState::for_document()));
    let _ = router;
    openapi
}

/// Returns the canonical serialization of the `OpenAPI` document.
///
/// # Panics
///
/// Panics only if the document cannot be serialized as JSON.
#[must_use]
pub fn openapi_json() -> String {
    let mut text = serde_json::to_string_pretty(&openapi())
        .expect("the generated OpenAPI document must serialize as JSON");
    text.push('\n');
    text
}

/// Answers any unrouted path with the standard error envelope.
async fn not_found(Extension(correlation_id): Extension<CorrelationId>) -> ApiErrorResponse {
    let public = PublicError::new(
        ErrorCode::from_str("not_found").expect("the literal is valid error code syntax"),
        "no such endpoint",
        RetryClass::Never,
    );
    ApiError::new(&public, correlation_id).with_status(StatusCode::NOT_FOUND)
}
