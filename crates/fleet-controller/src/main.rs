//! The controller binary: argument dispatch over the composition root in the
//! library. The `serve` path is the default and the only one that starts a
//! process that can control machines. Configuration is loaded, validated, and
//! summarized (redacted) before readiness; an unsafe setting never starts a
//! controller.

use std::path::PathBuf;
use std::process::ExitCode;

use fleet_controller::exec::ScriptExecutor;
use fleet_controller::worker::WorkerHost;
use fleet_controller::{Settings, run_healthcheck, serve_with_events, shutdown_signal};

const HELP: &str = "Usage: fleet-controller [--config <path>] [--help|--version|serve|healthcheck]";

/// Parses the CLI form: an optional `--config <path>` followed by one command.
/// Precedence is documented in `fleet-config`: defaults < file < environment.
struct Args {
    config: Option<PathBuf>,
    command: Command,
}

enum Command {
    Serve,
    Healthcheck,
}

fn parse_args() -> Result<Args, String> {
    let mut config = None;
    let mut command = Command::Serve;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                let value = args
                    .next()
                    .ok_or_else(|| "the --config flag requires a path".to_owned())?;
                config = Some(PathBuf::from(value));
            }
            "serve" => command = Command::Serve,
            "healthcheck" => command = Command::Healthcheck,
            other => return Err(format!("unknown argument {other:?}\n{HELP}")),
        }
    }
    Ok(Args { config, command })
}

/// The serve command: open the store, open the secret store, start the
/// worker, serve until shutdown, then drain in reverse order.
fn run_serve(mut config: fleet_config::ControllerConfig) -> ExitCode {
    // Child processes (Packer, SSH) run in their own working directories,
    // so a relative `data_dir` (the default is `./data`) must not leak
    // into any path handed to them (#312).
    match std::path::absolute(&config.data_dir) {
        Ok(absolute) => config.data_dir = absolute,
        Err(error) => {
            eprintln!(
                "fleet-controller: refusing to start: the data directory cannot be resolved to an absolute path: {error}"
            );
            return ExitCode::FAILURE;
        }
    }
    // A mistyped action-broker setting stops startup: silently falling back
    // would run an action under a different risk class than the operator set.
    if let Err(error) = fleet_controller::broker_settings_from_env() {
        eprintln!("fleet-controller: refusing to start: {error}");
        return ExitCode::FAILURE;
    }
    if let Err(error) = fleet_controller::persistent_bounds_from_env() {
        eprintln!("fleet-controller: refusing to start: {error}");
        return ExitCode::FAILURE;
    }
    // Likewise the Registry enricher: a typo must not silently change how
    // often public RDAP servers are queried.
    let enrich_settings = match fleet_controller::registry_enrich::enrich_settings_from_env() {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("fleet-controller: refusing to start: {error}");
            return ExitCode::FAILURE;
        }
    };
    // The controller's own SSH key (the default identity `--auth agent`
    // connects with): generated when missing, reported when unusable. Never
    // fatal; the read endpoint reports the same state.
    eprintln!(
        "{}",
        fleet_controller::ssh_identity::prepare_at_startup(config.ssh_key_generate)
    );
    let settings = Settings {
        listen: config.listen,
        tailscale_serve_listen: config.tailscale_serve_listen,
        web_dist: config.web_dist,
        artifacts_dir: Some(config.data_dir.join("artifacts")),
    };
    let database_path = config.data_dir.join("fleet.db");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("the async runtime must start");
    // The store is opened — and its migrations verified — before the
    // listener binds, so readiness never reports a database that has not
    // finished coming up.
    let outcome = runtime.block_on(async {
        let store = match fleet_storage_sqlite::Store::open(&database_path).await {
            Ok(store) => store,
            Err(error) => {
                eprintln!("fleet-controller: refusing to start: {error}");
                return None;
            }
        };
        eprintln!("runtime state at {}", store.database_path().display());
        // The skills this release ships are seeded before the listener binds.
        // A failure is logged, not fatal: the controller still serves, just
        // without the built-in skill.
        match fleet_controller::builtin_skills::seed_builtin_skills(
            store.pool(),
            fleet_core::SystemClock::now_unix_millis(),
        )
        .await
        {
            Ok(seed) => eprintln!("{}", fleet_controller::builtin_skills::describe(&seed)),
            Err(error) => eprintln!("built-in fleet skill not seeded: {error}"),
        }
        // The secret store fails closed on a wrong or missing key, so a
        // configured key file is validated here, before readiness; an unset
        // one is a loud pre-secrets state, not an error.
        let mut secrets = None;
        if let Some(key_path) = &config.master_key_file {
            match fleet_secrets::SecretStore::open(store.pool().clone(), key_path) {
                Ok(opened) => {
                    eprintln!(
                        "secret store ready (key version {})",
                        opened.current_key_version()
                    );
                    secrets = Some(opened);
                }
                Err(error) => {
                    eprintln!("fleet-controller: refusing to start: {error}");
                    return None;
                }
            }
        }
        if secrets.is_none() {
            eprintln!("secret store unavailable: no master key configured");
        }
        let pool = Some(store.pool().clone());
        let events = std::sync::Arc::new(fleet_application::events::EventHub::new(
            fleet_application::events::DEFAULT_EVENT_CAPACITY,
        ));
        // The node-trust services compose only over a store and a secret
        // store; without both, the node surface serves the standard
        // "unavailable" envelope instead of minting credentials it cannot
        // verify.
        let secrets = secrets.map(std::sync::Arc::new);
        let services = match secrets.as_ref() {
            Some(secret_store) => {
                match fleet_controller::node_crypto::NodeCryptoService::open(secret_store).await {
                    Ok(crypto) => {
                        let mut node_services = fleet_controller::compose_node_services_with_events(
                            store.pool(),
                            std::sync::Arc::new(crypto),
                            events.clone(),
                        );
                        node_services.git_credentials = Some(std::sync::Arc::new(
                            fleet_controller::git_credentials::SecretBackedGitCredentials::new(
                                secret_store.clone(),
                            ),
                        ));
                        node_services.external_accounts = Some(
                            fleet_controller::external_accounts_store::compose_external_accounts(
                                store.pool(),
                                secret_store.clone(),
                            ),
                        );
                        node_services.dns = Some(fleet_controller::dns_exec::compose_dns(
                            store.pool(),
                            secret_store.clone(),
                        ));
                        node_services.coolify_discovery = Some(
                            fleet_controller::external_accounts_store::compose_coolify_discovery(
                                store.pool(),
                                secret_store.clone(),
                            ),
                        );
                        let coolify_lifecycle =
                            fleet_controller::coolify_exec::compose_coolify_lifecycle(
                                store.pool(),
                                secret_store.clone(),
                            );
                        node_services.coolify_settings =
                            Some(fleet_controller::coolify_exec::compose_coolify_settings(
                                store.pool(),
                                secret_store.clone(),
                                coolify_lifecycle.clone(),
                            ));
                        node_services.site_templates =
                            Some(fleet_controller::site_exec::compose_site_templates(
                                store.pool(),
                                coolify_lifecycle.clone(),
                            ));
                        node_services.coolify_lifecycle = Some(coolify_lifecycle);
                        Some(node_services)
                    }
                    Err(error) => {
                        eprintln!("fleet-controller: refusing to start: {error}");
                        return None;
                    }
                }
            }
            None => None,
        };
        // The worker drives durable operations to their terminal states; it
        // drains when shutdown fires, before the server.
        let worker_operations = std::sync::Arc::new(
            fleet_application::operation::Operations::new_with_events(
                std::sync::Arc::new(fleet_storage_sqlite::OperationRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
                events.clone(),
            )
            .with_brokered_kinds(fleet_controller::brokered_operation_kinds()),
        );
        // #600: after a fleetd install or an onboarding add, queue a pinned
        // Skills Manager install, unless the operator turned it off.
        let skills_setup: Option<
            std::sync::Arc<dyn fleet_application::machine_setup::MachineSetupPort>,
        > = if config.skills_manager_auto_install {
            Some(std::sync::Arc::new(
                fleet_controller::skills_setup::SkillsManagerSetup::new(
                    std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                        store.pool().clone(),
                    )),
                    worker_operations.clone(),
                )
                .with_snapshots(std::sync::Arc::new(
                    fleet_storage_sqlite::SkillsRepository::new(store.pool().clone()),
                )),
            ))
        } else {
            None
        };
        let (worker_shutdown, worker_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let (image_sweep_shutdown, image_sweep_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        // FM-721: Lab artifact bytes live in the configured directory; the
        // database keeps their metadata. Without the directory the Lab
        // still runs, without artifacts.
        let lab_artifact_store = match fleet_controller::lab_artifacts_store::FsArtifactStore::open(
            &config.lab_artifacts_dir,
            config.lab_artifact_max_bytes,
        ) {
            Ok(artifact_store) => Some(std::sync::Arc::new(artifact_store)),
            Err(error) => {
                eprintln!(
                    "warning: Lab artifacts unavailable: {} cannot be prepared: {error}",
                    config.lab_artifacts_dir.display()
                );
                None
            }
        };
        let lab_artifacts = lab_artifact_store.as_ref().map(|blobs| {
            std::sync::Arc::new(fleet_application::lab_artifacts::LabArtifacts::new(
                std::sync::Arc::new(fleet_storage_sqlite::LabArtifactRepository::new(
                    store.pool().clone(),
                )),
                blobs.clone(),
                std::sync::Arc::new(fleet_storage_sqlite::LeaseRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
                fleet_application::lab_artifacts::ArtifactPolicy {
                    retention_seconds: config.lab_artifact_retention_seconds,
                    max_bytes: config.lab_artifact_max_bytes,
                },
            ))
        });
        // #393: `lab put` stages uploads beside the artifact store. Without
        // the directory the Lab still runs, without puts.
        let lab_put_store = match fleet_controller::lab_put_store::FsUploadStore::open(
            &config.lab_artifacts_dir,
            config.lab_put_max_bytes,
        ) {
            Ok(store) => Some(std::sync::Arc::new(store)),
            Err(error) => {
                eprintln!(
                    "warning: Lab put unavailable: {} cannot be prepared: {error}",
                    config.lab_artifacts_dir.display()
                );
                None
            }
        };
        let lab_puts = lab_put_store.as_ref().map(|stage| {
            std::sync::Arc::new(fleet_application::lab_put::LabPuts::new(
                stage.clone(),
                std::sync::Arc::new(fleet_storage_sqlite::LeaseRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
            ))
        });
        // #493 (ADR 0017): agent SSH access with Fleet-held keys. Stored-key
        // auth needs the secret store; puts and collects need the artifact
        // directory. Each part is optional, and the surface says which is
        // missing instead of failing the controller.
        let machine_keys = secrets.as_ref().map(|secrets| {
            std::sync::Arc::new(
                fleet_controller::machine_access::SecretBackedMachineKeys::new(secrets.clone())
                    .protecting(
                        std::iter::once(config.data_dir.join("ssh"))
                            .chain(config.master_key_file.clone())
                            .collect(),
                    ),
            )
        });
        let ssh_auth_resolver = machine_keys.as_ref().map(|keys| {
            std::sync::Arc::new(fleet_controller::machine_access::SshAuthResolver::new(
                keys.clone(),
            ))
        });
        // #489: the persistent marker, and the product-key store the
        // creation executor reads.
        // FM-1125: one registry of per-guest locks, so a destructive operation
        // and a machine's device attach on the same guest exclude each other.
        let guest_locks = fleet_controller::guest_locks::GuestLocks::new();
        let persistent_guests: std::sync::Arc<
            dyn fleet_application::persistent::PersistentGuestPort,
        > = std::sync::Arc::new(fleet_storage_sqlite::PersistentGuestRepository::new(
            store.pool().clone(),
        ));
        let product_keys = secrets.as_ref().map(|secrets| {
            std::sync::Arc::new(
                fleet_controller::persistent_machines::SecretBackedProductKeys::new(
                    secrets.clone(),
                ),
            )
        });
        let machine_access = {
            let mut access = fleet_application::machine_access::MachineAccess::new(
                std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::EndpointAuthRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
            );
            if let Some(keys) = &machine_keys {
                access = access.with_keys(keys.clone());
            }
            if let (Some(keys), Some(product_keys), Some(secrets)) =
                (&machine_keys, &product_keys, &secrets)
            {
                access = access.with_persistent(std::sync::Arc::new(
                    fleet_application::persistent::PersistentMachines::new(
                        std::sync::Arc::new(
                            fleet_controller::proxmox_store::RecipeImagePinValidator::new(
                                std::sync::Arc::new(fleet_storage_sqlite::RecipeRepository::new(
                                    store.pool().clone(),
                                )),
                            ),
                        ),
                        std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                            store.pool().clone(),
                        )),
                    )
                    .with_keys(keys.clone())
                    .with_product_keys(product_keys.clone())
                    .with_markers(persistent_guests.clone())
                    .with_machines(std::sync::Arc::new(
                        fleet_storage_sqlite::MachineRepository::new(store.pool().clone()),
                    ))
                    .with_guest_links(std::sync::Arc::new(
                        fleet_storage_sqlite::GuestLinkRepository::new(store.pool().clone()),
                    ))
                    // FM-1125: a marker whose guest holds a machine's USB
                    // device is not unregistered.
                    .with_hardware_gate(std::sync::Arc::new(
                        fleet_application::machine_usb::StoreMachineHardwareGate::new(
                            std::sync::Arc::new(fleet_storage_sqlite::HardwareRepository::new(
                                store.pool().clone(),
                            )),
                        ),
                    ))
                    .with_register_guard(std::sync::Arc::new(
                        fleet_controller::persistent_machines::ProxmoxRegisterGuard::new(
                            std::sync::Arc::new(fleet_storage_sqlite::ProxmoxAccountRepository::new(
                                store.pool().clone(),
                            )),
                            std::sync::Arc::new(
                                fleet_controller::proxmox_store::SecretBackedProxmoxCredentials::new(
                                    secrets.clone(),
                                ),
                            ),
                            fleet_provider_proxmox::ProxmoxClient::new(std::sync::Arc::new(
                                fleet_provider_proxmox::ReqwestPveTransport::new(),
                            )),
                            std::sync::Arc::new(fleet_storage_sqlite::RecipeRepository::new(
                                store.pool().clone(),
                            )),
                        )
                        .with_pool_members(std::sync::Arc::new(
                            fleet_application::operation::PoolMembership(std::sync::Arc::new(
                                fleet_storage_sqlite::LabPoolRepository::new(store.pool().clone()),
                            )),
                        )),
                    ))
                    .with_abandon_guard(std::sync::Arc::new(
                        fleet_controller::persistent_machines::ProxmoxAbandonGuard::new(
                            std::sync::Arc::new(fleet_storage_sqlite::OperationRepository::new(
                                store.pool().clone(),
                            )),
                            std::sync::Arc::new(fleet_storage_sqlite::ProxmoxAccountRepository::new(
                                store.pool().clone(),
                            )),
                            std::sync::Arc::new(
                                fleet_controller::proxmox_store::SecretBackedProxmoxCredentials::new(
                                    secrets.clone(),
                                ),
                            ),
                            fleet_provider_proxmox::ProxmoxClient::new(std::sync::Arc::new(
                                fleet_provider_proxmox::ReqwestPveTransport::new(),
                            )),
                        ),
                    )),
                ));
            }
            if let Some(stage) = &lab_put_store {
                access = access.with_uploads(stage.clone());
            }
            if let Some(blobs) = &lab_artifact_store {
                access = access.with_files(
                    std::sync::Arc::new(fleet_storage_sqlite::MachineFileRepository::new(
                        store.pool().clone(),
                    )),
                    blobs.clone(),
                    fleet_application::lab_artifacts::ArtifactPolicy {
                        retention_seconds: config.lab_artifact_retention_seconds,
                        max_bytes: config.lab_artifact_max_bytes,
                    },
                );
            }
            // One lock serializes blob commits and deletes for the Lab
            // artifacts and the machine files that share the blob store.
            if let Some(artifacts) = &lab_artifacts {
                access = access.with_blob_lock(artifacts.blob_lock());
            }
            // #494: interactive terminals over SSH, with the same stored
            // keys. They need the secret store (for the key resolver) and a
            // Unix controller (PTY and key files).
            #[cfg(unix)]
            if let Some(resolver) = &ssh_auth_resolver {
                match fleet_controller::machine_terminal::terminal_limits_from(|name| {
                    std::env::var(name).ok()
                }) {
                    Err(error) => {
                        eprintln!("warning: machine terminals unavailable: {error}");
                    }
                    Ok(limits) => match fleet_controller::machine_terminal::SshTerminalPort::new(
                        std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                            store.pool().clone(),
                        )),
                        resolver.clone(),
                        config.data_dir.join("ssh"),
                    ) {
                        Ok(port) => {
                            access = access.with_terminals(
                                fleet_application::machine_terminal::TerminalSessions::new(
                                    std::sync::Arc::new(port),
                                    limits,
                                ),
                            );
                        }
                        Err(error) => {
                            eprintln!("warning: machine terminals unavailable: {error}");
                        }
                    },
                }
            }
            std::sync::Arc::new(access)
        };
        // The executor routes by kind: node kinds dispatch through the
        // gateway, onboarding kinds work against the draft record, and
        // everything else is SSH work.
        // SSH exec (machine and Lab), Lab file collection, and detached
        // exec status reads share one session pool.
        let exec_limiter = fleet_provider_ssh::ExecutionLimiter::new(4);
        // #394: detached Lab commands. The records are durable, so a
        // restarted controller still knows every handle; the guest reader
        // answers status over the verified SSH endpoint.
        let detached_records: std::sync::Arc<
            dyn fleet_application::lab_exec_detach::DetachedExecPort,
        > = std::sync::Arc::new(fleet_storage_sqlite::DetachedExecRepository::new(
            store.pool().clone(),
        ));
        let detached_guest: std::sync::Arc<dyn fleet_application::lab_exec_detach::GuestExecPort> =
            match fleet_controller::lab_detach_store::SshGuestExec::new(
                std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                    store.pool().clone(),
                )),
                config.data_dir.join("ssh"),
                // Status polls get their own small pool, so polling can never
                // starve exec, collect, or put of session slots.
                fleet_provider_ssh::ExecutionLimiter::new(2),
            ) {
                Ok(guest) => std::sync::Arc::new(guest),
                Err(error) => {
                    eprintln!("warning: detached exec status unavailable: {error}");
                    std::sync::Arc::new(fleet_controller::lab_detach_store::UnavailableGuestExec {
                        reason: error,
                    })
                }
            };
        let executor = {
            let ssh: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> = {
                let machines: std::sync::Arc<dyn fleet_application::machine::MachinePort> =
                    std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                        store.pool().clone(),
                    ));
                let executor = ScriptExecutor::new(
                    machines,
                    config.data_dir.join("ssh"),
                    exec_limiter.clone(),
                );
                std::sync::Arc::new(match &ssh_auth_resolver {
                    Some(resolver) => executor.with_resolver(resolver.clone()),
                    None => executor,
                })
            };
            let limiter = fleet_provider_ssh::ExecutionLimiter::new(4);
            let onboarding: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> =
                std::sync::Arc::new(fleet_controller::onboard::OnboardingExecutor::new(
                    std::sync::Arc::new(fleet_storage_sqlite::OnboardingRepository::new(
                        store.pool().clone(),
                    )),
                    config.data_dir.join("ssh"),
                    limiter.clone(),
                    ssh.clone(),
                ));
            // The install executor composes only over node trust services:
            // it mints enrollment tokens through the authorized use case, so
            // without them the kind fails honestly as undescribable.
            let with_install: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> =
                match &services {
                    Some(services) => {
                        let install = fleet_controller::install::InstallExecutor::new(
                            std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                                store.pool().clone(),
                            )),
                            services.nodes.clone(),
                            services.gateway.clone(),
                            config.data_dir.join("ssh"),
                            limiter.clone(),
                            Some(config.data_dir.join("artifacts")),
                            onboarding,
                        );
                        std::sync::Arc::new(match &skills_setup {
                            Some(hook) => install.with_setup_hook(hook.clone()),
                            None => install,
                        })
                    }
                    None => onboarding,
                };
            // The checkout executor handles the FM-301 kinds over the same
            // SSH work directory and limiter as the script executor.
            let with_checkout: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> = {
                let machines: std::sync::Arc<dyn fleet_application::machine::MachinePort> =
                    std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                        store.pool().clone(),
                    ));
                std::sync::Arc::new(fleet_controller::checkout::CheckoutExecutor::new(
                    machines,
                    config.data_dir.join("ssh"),
                    limiter.clone(),
                ))
            };
            let with_checkout = std::sync::Arc::new(
                fleet_controller::checkout::CheckoutDispatch::new(with_install, with_checkout),
            );
            // The frogenv executor handles the FM-303 kinds over the same
            // SSH work directory and limiter.
            let with_frogenv_inner: std::sync::Arc<
                dyn fleet_application::worker::OperationExecutor,
            > = {
                let machines: std::sync::Arc<dyn fleet_application::machine::MachinePort> =
                    std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                        store.pool().clone(),
                    ));
                std::sync::Arc::new(fleet_controller::frogenv::FrogenvExecutor::new(
                    machines,
                    config.data_dir.join("ssh"),
                    limiter.clone(),
                ))
            };
            let with_frogenv =
                std::sync::Arc::new(fleet_controller::frogenv::FrogenvDispatch::new(
                    with_checkout.clone(),
                    with_frogenv_inner,
                ));
            // The skills executor handles the FM-302 kinds over the same
            // SSH work directory and limiter.
            let with_skills: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> = {
                let machines: std::sync::Arc<dyn fleet_application::machine::MachinePort> =
                    std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                        store.pool().clone(),
                    ));
                let skills = fleet_controller::skills::SkillsExecutor::new(
                    machines,
                    config.data_dir.join("ssh"),
                    limiter.clone(),
                );
                // A Windows node runs the skills kinds itself (ADR 0022).
                let skills = match &services {
                    Some(services) => skills.with_gateway(services.gateway.clone()),
                    None => skills,
                };
                std::sync::Arc::new(fleet_controller::skills::SkillsDispatch::new(
                    with_frogenv.clone(),
                    std::sync::Arc::new(
                        skills
                        .with_snapshot_port(std::sync::Arc::new(
                            fleet_storage_sqlite::SkillsRepository::new(store.pool().clone()),
                        ))
                        .with_catalog_installs(std::sync::Arc::new(
                            fleet_storage_sqlite::SkillsRepository::new(store.pool().clone()),
                        ))
                        .with_catalog_port(std::sync::Arc::new(
                            fleet_storage_sqlite::SkillCatalogRepository::new(store.pool().clone()),
                        )),
                    ),
                ))
            };
            // The mise executor handles the FM-304 kinds over the same
            // SSH work directory and limiter.
            // The shared PVE transport: every Proxmox composition (the
            // surfaces, the lifecycle executor, the Lab provision
            // executor) uses the same pinned-fingerprint transport.
            let pve_transport: std::sync::Arc<dyn fleet_provider_proxmox::PveTransport> =
                std::sync::Arc::new(fleet_provider_proxmox::ReqwestPveTransport::new());
            let with_mise: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> = {
                let machines: std::sync::Arc<dyn fleet_application::machine::MachinePort> =
                    std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                        store.pool().clone(),
                    ));
                std::sync::Arc::new(fleet_controller::mise::MiseDispatch::new(
                    with_skills.clone(),
                    std::sync::Arc::new(fleet_controller::mise::MiseExecutor::new(
                        machines,
                        config.data_dir.join("ssh"),
                        limiter.clone(),
                    )),
                ))
            };
            // The ready executor composes the FM-305 workflow. It runs the
            // plan's steps through the chain itself (with_mise, which
            // falls through to skills → frogenv → checkout → install), so
            // inner steps execute in-process without re-entering the
            // queue.
            let with_ready: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> = {
                let machines: std::sync::Arc<dyn fleet_application::machine::MachinePort> =
                    std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                        store.pool().clone(),
                    ));
                let fallback = std::sync::Arc::new(fleet_controller::ready::ReadyDispatch::new(
                    with_mise.clone(),
                    std::sync::Arc::new(fleet_controller::ready::ReadyExecutor::new(
                        machines.clone(),
                        worker_operations.clone(),
                        with_mise.clone(),
                        config.data_dir.join("ssh"),
                        limiter.clone(),
                    )),
                ));
                std::sync::Arc::new(
                    fleet_controller::proxmox_exec::LabReadinessExecutor::new(
                        fallback,
                        with_mise.clone(),
                        machines,
                        worker_operations.clone(),
                        config.data_dir.join("ssh"),
                        limiter.clone(),
                    )
                    .with_provisions(std::sync::Arc::new(
                        fleet_storage_sqlite::LabRepository::new(store.pool().clone()),
                    )),
                )
            };
            // The apply executor composes the FM-402 workflow over the
            // same operation queue and chain.
            let with_apply: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> = {
                std::sync::Arc::new(fleet_controller::apply::ApplyDispatch::new(
                    with_ready.clone(),
                    std::sync::Arc::new(
                        fleet_controller::apply::ApplyExecutor::new(
                            worker_operations.clone(),
                            with_ready.clone(),
                        )
                        .with_projects(std::sync::Arc::new(
                            fleet_storage_sqlite::ProjectRepository::new(store.pool().clone()),
                        )),
                    ),
                ))
            };
            // The source executor handles the FM-403 kinds over the git
            // work root and the desired-source use cases.
            let with_source: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> = {
                std::sync::Arc::new(fleet_controller::source::SourceDispatch::new(
                    with_apply.clone(),
                    std::sync::Arc::new({
                        let executor = fleet_controller::source::SourceExecutor::new(
                            config.data_dir.join("git-source"),
                            std::sync::Arc::new(
                                fleet_controller::compose_desired_source(store.pool())
                                    .with_comparer(std::sync::Arc::new(
                                        fleet_controller::source::GitRevisionComparer::new(
                                            config.data_dir.join("git-source"),
                                        ),
                                    )),
                            ),
                        );
                        match &secrets {
                            Some(secrets) => executor.with_credentials(std::sync::Arc::new(
                                fleet_controller::git_credentials::SecretBackedGitCredentials::new(
                                    secrets.clone(),
                                ),
                            )),
                            None => executor,
                        }
                    }),
                ))
            };
            // The Proxmox lifecycle executor handles the FM-602 kinds over
            // the same accounts and secret store the discovery surfaces
            // use; it composes after the source dispatch so its kinds
            // reach it and everything else falls through.
            // One account repository and one credential store, shared by
            // every executor that talks to Proxmox (lifecycle, destroy,
            // images, Lab), so their selection cannot drift apart.
            let proxmox_accounts: std::sync::Arc<
                dyn fleet_application::proxmox::ProxmoxAccountPort,
            > = std::sync::Arc::new(fleet_storage_sqlite::ProxmoxAccountRepository::new(
                store.pool().clone(),
            ));
            let proxmox_credentials: std::sync::Arc<
                dyn fleet_application::proxmox::ProxmoxCredentialStore,
            > = match &secrets {
                Some(secrets) => std::sync::Arc::new(
                    fleet_controller::proxmox_store::SecretBackedProxmoxCredentials::new(
                        secrets.clone(),
                    ),
                ),
                None => {
                    std::sync::Arc::new(fleet_controller::proxmox_store::AbsentProxmoxCredentials)
                }
            };
            let with_proxmox: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> = {
                let proxmox_client =
                    fleet_provider_proxmox::ProxmoxClient::new(pve_transport.clone());
                let accounts = proxmox_accounts.clone();
                let credentials = proxmox_credentials.clone();
                // FM-609: the executors record each UPID they start, so
                // the task history can link it to its operation.
                let task_links: std::sync::Arc<
                    dyn fleet_application::proxmox::tasks::ProxmoxTaskLinkPort,
                > = std::sync::Arc::new(fleet_storage_sqlite::ProxmoxTaskLinkRepository::new(
                    store.pool().clone(),
                ));
                std::sync::Arc::new(fleet_controller::proxmox_exec::ProxmoxDispatch::new(
                    with_source.clone(),
                    std::sync::Arc::new(
                        fleet_controller::proxmox_exec::ProxmoxLifecycleExecutor::new(
                            accounts.clone(),
                            credentials.clone(),
                            proxmox_client.clone(),
                        )
                        .with_task_links(task_links.clone()),
                    ),
                    std::sync::Arc::new(
                        fleet_controller::proxmox_exec::ProxmoxDestructiveExecutor::new(
                            accounts,
                            credentials,
                            proxmox_client,
                        )
                        .with_image_artifacts(std::sync::Arc::new(
                            fleet_storage_sqlite::RecipeRepository::new(store.pool().clone()),
                        ))
                        .with_hardware_guard(std::sync::Arc::new(
                            fleet_storage_sqlite::HardwareRepository::new(store.pool().clone()),
                        ))
                        .with_guest_locks(guest_locks.clone())
                        .with_pool_members(std::sync::Arc::new(
                            fleet_application::operation::PoolMembership(std::sync::Arc::new(
                                fleet_storage_sqlite::LabPoolRepository::new(store.pool().clone()),
                            )),
                        ))
                        .with_persistent(persistent_guests.clone())
                        .with_audit(std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                            store.pool().clone(),
                        )))
                        .with_task_links(task_links),
                    ),
                ))
            };
            // The images executor handles the FM-700 build kind over the
            // operator-installed Packer CLI; it composes after the Proxmox
            // dispatch so its kind reaches it and everything else falls
            // through.
            let with_images: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> = {
                let versions: std::sync::Arc<dyn fleet_application::images::RecipePort> =
                    std::sync::Arc::new(fleet_storage_sqlite::RecipeRepository::new(
                        store.pool().clone(),
                    ));
                let mut build = fleet_controller::images_exec::ImagesExecutor::new(
                    versions,
                    std::sync::Arc::new(fleet_provider_packer::ProcessTransport::new()),
                    secrets.clone(),
                    config.data_dir.join("image-builds"),
                )
                // #272: each build gets its own account's token, in
                // Packer's child environment only; #284: unless the
                // version carries the audited insecure-TLS opt-in,
                // with the account's confirmed certificate as its
                // only TLS root, captured through the shared
                // transport.
                .with_account_credentials(
                    proxmox_accounts.clone(),
                    proxmox_credentials.clone(),
                    pve_transport.clone(),
                );
                // #339: the operator's explicit, audited proxy for the
                // `packer build` child. Off unless configured.
                if let Some(proxy) = config.image_build_proxy.clone() {
                    build = build.with_build_proxy(
                        proxy,
                        std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                            store.pool().clone(),
                        )),
                    );
                }
                // #337: the opt-in pool of Fleet-assigned build addresses.
                // Held addresses of builds that ended while the controller
                // was down are released first, pool or no pool.
                let build_addresses: std::sync::Arc<
                    dyn fleet_application::images::BuildAddressPort,
                > = std::sync::Arc::new(fleet_storage_sqlite::BuildAddressRepository::new(
                    store.pool().clone(),
                ));
                let released =
                    fleet_controller::images_exec::ImagesExecutor::reconcile_build_addresses(
                        build_addresses.as_ref(),
                    )
                    .await;
                if released > 0 {
                    eprintln!("image build addresses released at startup: {released}");
                }
                if let Some(pool) = config.image_build_address_pool.clone() {
                    build = build.with_build_addresses(
                        pool,
                        build_addresses,
                        std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                            store.pool().clone(),
                        )),
                    );
                }
                let build = std::sync::Arc::new(build);
                // #314: a build that was cut short by a crash or reboot
                // leaves its work directory, and the owner-only var file in
                // it, behind. Sweep before the worker claims anything, then
                // on a timer: a build the dead controller left `running`
                // keeps its directory until lease recovery fails it. Only
                // counts are logged.
                let log_sweep = |report: fleet_controller::images_exec::SweepReport| {
                    if report != fleet_controller::images_exec::SweepReport::default() {
                        eprintln!(
                            "image build work directories swept: {} removed, {} not removable",
                            report.removed, report.failed
                        );
                    }
                };
                log_sweep(build.sweep_orphaned_work_dirs(&worker_operations).await);
                {
                    let build = build.clone();
                    let operations = worker_operations.clone();
                    tokio::spawn(async move {
                        let mut stop = std::pin::pin!(image_sweep_shutdown_rx);
                        loop {
                            tokio::select! {
                                _ = &mut stop => break,
                                () = tokio::time::sleep(std::time::Duration::from_secs(300)) => {
                                    log_sweep(build.sweep_orphaned_work_dirs(&operations).await);
                                }
                            }
                        }
                    });
                }
                std::sync::Arc::new(fleet_controller::images_exec::ImagesDispatch::new(
                    with_proxmox.clone(),
                    build,
                ))
            };
            // The Lab provision executor drives the FM-710 saga's external
            // steps over the same Proxmox composition.
            let with_lab: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> = {
                let lab_versions: std::sync::Arc<dyn fleet_application::lab::LabTemplatePort> =
                    std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                        store.pool().clone(),
                    ));
                let lab_provisions: std::sync::Arc<dyn fleet_application::lab::ProvisionPort> =
                    std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                        store.pool().clone(),
                    ));
                let lab_leases: std::sync::Arc<dyn fleet_application::lab::LeasePort> =
                    std::sync::Arc::new(fleet_storage_sqlite::LeaseRepository::new(
                        store.pool().clone(),
                    ));
                let lab_accounts = proxmox_accounts.clone();
                let lab_credentials = proxmox_credentials.clone();
                // FM-715: placement observations and capacity reservations.
                let lab_capacity = std::sync::Arc::new(
                    fleet_storage_sqlite::CapacityRepository::new(store.pool().clone()),
                );
                // FM-1121: the physical devices a template declares are
                // reserved in the same placement step, over the hardware
                // inventory and the transactional reservation store.
                let lab_devices = std::sync::Arc::new(
                    fleet_application::lab_placement::HardwarePlacement::new(
                        std::sync::Arc::new(fleet_storage_sqlite::HardwareRepository::new(
                            store.pool().clone(),
                        )),
                        std::sync::Arc::new(
                            fleet_application::hardware_reservation::HardwareReservations::new(
                                std::sync::Arc::new(
                                    fleet_controller::hardware_reservation_store::SqliteHardwareReservations::new(
                                        store.pool().clone(),
                                    ),
                                ),
                                std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                                    store.pool().clone(),
                                )),
                            ),
                        ),
                        fleet_application::hardware_inventory::DEFAULT_OBSERVATION_MAX_AGE_MS,
                    ),
                );
                // FM-1123: the saga that attaches the reserved devices to the
                // clone before it starts and detaches them in cleanup,
                // re-observing through the same inventory the API reads.
                let lab_device_saga = {
                    let hardware_store: std::sync::Arc<
                        dyn fleet_application::hardware::HardwareStore,
                    > = std::sync::Arc::new(fleet_storage_sqlite::HardwareRepository::new(
                        store.pool().clone(),
                    ));
                    let saga_audit: std::sync::Arc<dyn fleet_application::operation::AuditPort> =
                        std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                            store.pool().clone(),
                        ));
                    let saga_client =
                        fleet_provider_proxmox::ProxmoxClient::new(pve_transport.clone());
                    std::sync::Arc::new(fleet_controller::lab_hardware::LabHardwareSaga::new(
                        lab_accounts.clone(),
                        lab_credentials.clone(),
                        saga_client.clone(),
                        hardware_store.clone(),
                        std::sync::Arc::new(
                            fleet_application::hardware_reservation::HardwareReservations::new(
                                std::sync::Arc::new(
                                    fleet_controller::hardware_reservation_store::SqliteHardwareReservations::new(
                                        store.pool().clone(),
                                    ),
                                ),
                                saga_audit.clone(),
                            ),
                        ),
                        std::sync::Arc::new(
                            fleet_application::hardware_inventory::HardwareInventory::new(
                                lab_accounts.clone(),
                                lab_credentials.clone(),
                                hardware_store,
                                fleet_controller::hardware_observer::shared(saga_client),
                                saga_audit.clone(),
                            ),
                        ),
                        saga_audit,
                        lab_leases.clone(),
                        std::sync::Arc::new(
                            fleet_controller::lab_hardware::SqliteFingerprintPins::new(
                                store.pool().clone(),
                            ),
                        ),
                    ))
                };
                let lab_placement_policy = fleet_application::lab_placement::PlacementPolicy {
                    memory_overcommit: config.lab_placement.memory_overcommit,
                    cpu_overcommit: config.lab_placement.cpu_overcommit,
                    max_observation_age_ms: i64::try_from(
                        config
                            .lab_placement
                            .capacity_max_age_seconds
                            .saturating_mul(1_000),
                    )
                    .unwrap_or(i64::MAX),
                };
                // FM-713: Lab cleanup destroys through its own reviewed
                // destroy executor, guarded against templates and promoted
                // image artifacts like the dedicated destroy route. FM-717's
                // pool reverts run through the same reviewed executor.
                let lab_destructive: std::sync::Arc<
                    dyn fleet_application::worker::OperationExecutor,
                > = std::sync::Arc::new(
                    fleet_controller::proxmox_exec::ProxmoxDestructiveExecutor::new(
                        lab_accounts.clone(),
                        lab_credentials.clone(),
                        fleet_provider_proxmox::ProxmoxClient::new(pve_transport.clone()),
                    )
                    .with_image_artifacts(std::sync::Arc::new(
                        fleet_storage_sqlite::RecipeRepository::new(store.pool().clone()),
                    ))
                    .with_hardware_guard(std::sync::Arc::new(
                        fleet_storage_sqlite::HardwareRepository::new(store.pool().clone()),
                    ))
                    .with_guest_locks(guest_locks.clone())
                    .with_pool_members(std::sync::Arc::new(
                        fleet_application::operation::PoolMembership(std::sync::Arc::new(
                            fleet_storage_sqlite::LabPoolRepository::new(store.pool().clone()),
                        )),
                    ))
                    .with_persistent(persistent_guests.clone())
                    .with_audit(std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                        store.pool().clone(),
                    )))
                    .with_task_links(std::sync::Arc::new(
                        fleet_storage_sqlite::ProxmoxTaskLinkRepository::new(store.pool().clone()),
                    )),
                );
                // FM-717: pooled guests.
                let lab_pools: std::sync::Arc<dyn fleet_application::lab_pool::LabPoolPort> =
                    std::sync::Arc::new(fleet_storage_sqlite::LabPoolRepository::new(
                        store.pool().clone(),
                    ));
                let lab_pool_guests: std::sync::Arc<
                    dyn fleet_application::lab_pool::PoolGuestPort,
                > = std::sync::Arc::new(
                    fleet_controller::lab_pool::ProxmoxPoolGuests::new(
                        lab_accounts.clone(),
                        lab_credentials.clone(),
                        fleet_provider_proxmox::ProxmoxClient::new(pve_transport.clone()),
                        std::sync::Arc::new(fleet_storage_sqlite::RecipeRepository::new(
                            store.pool().clone(),
                        )),
                    )
                    .with_persistent(persistent_guests.clone()),
                );
                let lab_cleanup = std::sync::Arc::new(
                    fleet_controller::lab_cleanup::LabCleanupExecutor::new(
                        lab_leases.clone(),
                        lab_provisions.clone(),
                        std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                            store.pool().clone(),
                        )),
                        std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                            store.pool().clone(),
                        )),
                        lab_destructive.clone(),
                    )
                    .with_reservations(lab_capacity.clone())
                    .with_devices(lab_devices.clone())
                    .with_device_saga(lab_device_saga.clone())
                    .with_pools(
                        lab_pools.clone(),
                        lab_pool_guests.clone(),
                        lab_destructive.clone(),
                    ),
                );
                let lab_login_keys = std::sync::Arc::new(
                    fleet_controller::lab_ssh_keys::ControllerKeys::new(
                        config.lab_login_public_key_file.clone(),
                    ),
                );
                // Counts and fingerprints only, never the keys; a Windows
                // clone's login is the set this installs.
                eprintln!("fleet-controller: {}", lab_login_keys.describe().await);
                let lab_pool_fill =
                    std::sync::Arc::new(fleet_controller::lab_pool::LabPoolFillExecutor::new(
                        lab_pools.clone(),
                        std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                            store.pool().clone(),
                        )),
                        lab_pool_guests,
                        lab_destructive,
                        std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                            store.pool().clone(),
                        )),
                    ));
                let lab_dispatch = std::sync::Arc::new(
                    fleet_controller::proxmox_exec::LabDispatch::new(
                        with_images.clone(),
                        std::sync::Arc::new(
                            fleet_controller::proxmox_exec::ProvisionExecutor::new(
                                lab_accounts.clone(),
                                lab_credentials.clone(),
                                lab_provisions.clone(),
                                lab_leases.clone(),
                                lab_versions,
                                std::sync::Arc::new(fleet_storage_sqlite::RecipeRepository::new(
                                    store.pool().clone(),
                                )),
                                fleet_provider_proxmox::ProxmoxClient::new(pve_transport.clone()),
                            )
                            .with_persistent(persistent_guests.clone())
                            .with_readiness(
                                std::sync::Arc::new(
                                    fleet_controller::proxmox_exec::ProvisionReadiness::new(
                                        std::sync::Arc::new(
                                            fleet_storage_sqlite::MachineRepository::new(
                                                store.pool().clone(),
                                            ),
                                        ),
                                        std::sync::Arc::new(
                                            fleet_storage_sqlite::ProjectRepository::new(
                                                store.pool().clone(),
                                            ),
                                        ),
                                        std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                                            store.pool().clone(),
                                        )),
                                        with_ready.clone(),
                                        worker_operations.clone(),
                                        config.data_dir.join("ssh"),
                                    ),
                                ),
                                std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                                    store.pool().clone(),
                                )),
                            )
                            .with_task_links(std::sync::Arc::new(
                                fleet_storage_sqlite::ProxmoxTaskLinkRepository::new(
                                    store.pool().clone(),
                                ),
                            ))
                            .with_placement(
                                lab_capacity.clone(),
                                lab_capacity,
                                std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                                    store.pool().clone(),
                                )),
                                lab_placement_policy,
                            )
                            .with_device_placement(lab_devices)
                            .with_device_saga(lab_device_saga)
                            .with_pools(lab_pools)
                            .with_login_keys(lab_login_keys.clone()),
                        ),
                    )
                    .with_cleanup(lab_cleanup, lab_leases, lab_provisions),
                );
                std::sync::Arc::new(fleet_controller::lab_pool::LabPoolDispatch::new(
                    lab_dispatch,
                    lab_pool_fill,
                ))
            };
            // FM-721: every lab.exec keeps its log, and lab.collect copies
            // guest files, through the artifact store.
            let with_lab: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> =
                match (&lab_artifacts, &lab_artifact_store) {
                    (Some(artifacts), Some(artifact_store)) => {
                        // Without the SSH work directory, collections fail
                        // honestly; exec logs are still recorded.
                        let files: std::sync::Arc<
                            dyn fleet_controller::lab_artifacts_store::GuestFiles,
                        > = match fleet_controller::lab_artifacts_store::SshGuestFiles::new(
                            std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                                store.pool().clone(),
                            )),
                            config.data_dir.join("ssh"),
                            exec_limiter.clone(),
                        ) {
                            Ok(files) => std::sync::Arc::new(files),
                            Err(error) => {
                                eprintln!("warning: Lab artifact collection unavailable: {error}");
                                std::sync::Arc::new(
                                    fleet_controller::lab_artifacts_store::UnavailableGuestFiles {
                                        reason: error,
                                    },
                                )
                            }
                        };
                        std::sync::Arc::new(
                            fleet_controller::lab_artifacts_store::LabArtifactDispatch::new(
                                with_lab,
                                artifacts.clone(),
                                artifact_store.clone(),
                                std::sync::Arc::new(fleet_storage_sqlite::LeaseRepository::new(
                                    store.pool().clone(),
                                )),
                                std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                                    store.pool().clone(),
                                )),
                                std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                                    store.pool().clone(),
                                )),
                                files,
                            ),
                        )
                    }
                    _ => with_lab,
                };
            // #393: `lab.put` copies a staged upload into a ready lease.
            let with_lab: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> =
                match &lab_put_store {
                    Some(stage) => {
                        let files: std::sync::Arc<
                            dyn fleet_controller::lab_artifacts_store::GuestFiles,
                        > = match fleet_controller::lab_artifacts_store::SshGuestFiles::new(
                            std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                                store.pool().clone(),
                            )),
                            config.data_dir.join("ssh"),
                            exec_limiter.clone(),
                        ) {
                            Ok(files) => std::sync::Arc::new(files),
                            Err(error) => {
                                eprintln!("warning: Lab put unavailable: {error}");
                                std::sync::Arc::new(
                                    fleet_controller::lab_artifacts_store::UnavailableGuestFiles {
                                        reason: error,
                                    },
                                )
                            }
                        };
                        std::sync::Arc::new(fleet_controller::lab_put_store::LabPutDispatch::new(
                            with_lab,
                            stage.clone(),
                            std::sync::Arc::new(fleet_storage_sqlite::LeaseRepository::new(
                                store.pool().clone(),
                            )),
                            std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                                store.pool().clone(),
                            )),
                            std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                                store.pool().clone(),
                            )),
                            files,
                        ))
                    }
                    None => with_lab,
                };
            // #493: `machine.exec`, `machine.put` and `machine.collect` run a
            // command, or move a file, on a machine over its SSH endpoint
            // with the endpoint's stored credential.
            let with_lab: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> = {
                let files: std::sync::Arc<dyn fleet_controller::lab_artifacts_store::GuestFiles> =
                    match fleet_controller::lab_artifacts_store::SshGuestFiles::new(
                        std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                            store.pool().clone(),
                        )),
                        config.data_dir.join("ssh"),
                        exec_limiter.clone(),
                    ) {
                        Ok(files) => std::sync::Arc::new(match &ssh_auth_resolver {
                            Some(resolver) => files.with_resolver(resolver.clone()),
                            None => files,
                        }),
                        Err(error) => {
                            eprintln!("warning: machine file copies unavailable: {error}");
                            std::sync::Arc::new(
                                fleet_controller::lab_artifacts_store::UnavailableGuestFiles {
                                    reason: error,
                                },
                            )
                        }
                    };
                std::sync::Arc::new(
                    fleet_controller::machine_access::MachineAccessDispatch::new(
                        with_lab,
                        machine_access.clone(),
                        lab_put_store.clone(),
                        lab_artifact_store.clone(),
                        files,
                    ),
                )
            };
            // #489: `machine.create` and `proxmox.guest.config`. They need
            // the secret store (keys, product keys, rotated passwords), so
            // a controller without one answers the surface as unavailable
            // and leaves the kinds to the rest of the chain.
            let with_lab: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> = match (
                &secrets,
                &machine_keys,
                &ssh_auth_resolver,
                &product_keys,
            ) {
                (Some(secrets), Some(keys), Some(resolver), Some(product_keys)) => {
                    let accounts: std::sync::Arc<
                        dyn fleet_application::proxmox::ProxmoxAccountPort,
                    > = std::sync::Arc::new(fleet_storage_sqlite::ProxmoxAccountRepository::new(
                        store.pool().clone(),
                    ));
                    let credentials: std::sync::Arc<
                        dyn fleet_application::proxmox::ProxmoxCredentialStore,
                    > = std::sync::Arc::new(
                        fleet_controller::proxmox_store::SecretBackedProxmoxCredentials::new(
                            secrets.clone(),
                        ),
                    );
                    let client = fleet_provider_proxmox::ProxmoxClient::new(pve_transport.clone());
                    let artifacts: std::sync::Arc<dyn fleet_application::lab::ImageArtifactPort> =
                        std::sync::Arc::new(fleet_storage_sqlite::RecipeRepository::new(
                            store.pool().clone(),
                        ));
                    let audit: std::sync::Arc<dyn fleet_application::operation::AuditPort> =
                        std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                            store.pool().clone(),
                        ));
                    let task_links: std::sync::Arc<
                        dyn fleet_application::proxmox::tasks::ProxmoxTaskLinkPort,
                    > = std::sync::Arc::new(fleet_storage_sqlite::ProxmoxTaskLinkRepository::new(
                        store.pool().clone(),
                    ));
                    let create = fleet_controller::persistent_machines::MachineCreateExecutor::new(
                        fleet_controller::persistent_machines::MachineCreateParts {
                            accounts: accounts.clone(),
                            credentials: credentials.clone(),
                            client: client.clone(),
                            artifacts: artifacts.clone(),
                            images: std::sync::Arc::new(
                                fleet_controller::proxmox_store::RecipeImagePinValidator::new(
                                    std::sync::Arc::new(
                                        fleet_storage_sqlite::RecipeRepository::new(
                                            store.pool().clone(),
                                        ),
                                    ),
                                ),
                            ),
                            persistent: persistent_guests.clone(),
                            machines: std::sync::Arc::new(
                                fleet_storage_sqlite::MachineRepository::new(store.pool().clone()),
                            ),
                            guest_links: std::sync::Arc::new(
                                fleet_storage_sqlite::GuestLinkRepository::new(
                                    store.pool().clone(),
                                ),
                            ),
                            endpoint_auths: std::sync::Arc::new(
                                fleet_storage_sqlite::EndpointAuthRepository::new(
                                    store.pool().clone(),
                                ),
                            ),
                            access: machine_access.clone(),
                            keys: keys.clone(),
                            resolver: resolver.clone(),
                            secrets: secrets.clone(),
                            product_keys: product_keys.clone(),
                            audit: audit.clone(),
                            work_dir: config.data_dir.join("ssh"),
                            limiter: exec_limiter.clone(),
                        },
                    )
                    .with_task_links(task_links);
                    let config_executor =
                        fleet_controller::persistent_machines::GuestConfigExecutor::new(
                            accounts,
                            credentials,
                            client,
                            artifacts,
                            audit,
                        )
                        .with_pool_members(std::sync::Arc::new(
                            fleet_application::operation::PoolMembership(std::sync::Arc::new(
                                fleet_storage_sqlite::LabPoolRepository::new(store.pool().clone()),
                            )),
                        ));
                    std::sync::Arc::new(
                        fleet_controller::persistent_machines::PersistentDispatch::new(
                            with_lab,
                            std::sync::Arc::new(create),
                            std::sync::Arc::new(config_executor),
                        ),
                    )
                }
                _ => with_lab,
            };
            // #394: `lab.exec_detach` starts a command that outlives the
            // SSH session; its status is read directly from the guest.
            let with_lab: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> =
                std::sync::Arc::new(fleet_controller::lab_detach_store::LabDetachDispatch::new(
                    with_lab,
                    detached_records.clone(),
                    std::sync::Arc::new(fleet_storage_sqlite::LeaseRepository::new(
                        store.pool().clone(),
                    )),
                    std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                        store.pool().clone(),
                    )),
                    std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                        store.pool().clone(),
                    )),
                ));
            // FM-1042: the brokered DNS kinds run through the DNS use cases.
            let with_lab: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> =
                match services.as_ref().and_then(|services| services.dns.clone()) {
                    Some(dns) => std::sync::Arc::new(fleet_controller::dns_exec::DnsDispatch::new(
                        with_lab,
                        std::sync::Arc::new(fleet_controller::dns_exec::DnsExecutor::new(dns)),
                    )),
                    None => with_lab,
                };
            // FM-1033: the brokered Coolify lifecycle kind runs through the
            // lifecycle use cases.
            let with_lab: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> =
                match services
                    .as_ref()
                    .and_then(|services| services.coolify_lifecycle.clone())
                {
                    Some(lifecycle) => std::sync::Arc::new(
                        fleet_controller::coolify_exec::CoolifyLifecycleDispatch::new(
                            with_lab,
                            std::sync::Arc::new(
                                fleet_controller::coolify_exec::CoolifyLifecycleExecutor::new(
                                    lifecycle,
                                ),
                            ),
                        ),
                    ),
                    None => with_lab,
                };
            // FM-1034: the brokered Coolify settings kind runs through the
            // settings use cases.
            let with_lab: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> =
                match services
                    .as_ref()
                    .and_then(|services| services.coolify_settings.clone())
                {
                    Some(settings) => std::sync::Arc::new(
                        fleet_controller::coolify_exec::CoolifySettingsDispatch::new(
                            with_lab,
                            std::sync::Arc::new(
                                fleet_controller::coolify_exec::CoolifySettingsExecutor::new(
                                    settings,
                                ),
                            ),
                        ),
                    ),
                    None => with_lab,
                };
            // FM-1035: the brokered site-deployment kind runs through the
            // site-template use cases.
            let with_lab: std::sync::Arc<dyn fleet_application::worker::OperationExecutor> =
                match services
                    .as_ref()
                    .and_then(|services| services.site_templates.clone())
                {
                    Some(sites) => {
                        std::sync::Arc::new(fleet_controller::site_exec::SiteDispatch::new(
                            with_lab,
                            std::sync::Arc::new(fleet_controller::site_exec::SiteExecutor::new(
                                sites,
                            )),
                        ))
                    }
                    None => with_lab,
                };
            match &services {
                Some(services) => {
                    let node_machines: std::sync::Arc<dyn fleet_application::machine::MachinePort> =
                        std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                            store.pool().clone(),
                        ));
                    let node = fleet_controller::gateway::NodeCommandExecutor::new(
                        services.gateway.clone(),
                        node_machines,
                        with_lab.clone(),
                    );
                    std::sync::Arc::new(match &skills_setup {
                        Some(hook) => node.with_setup_hook(hook.clone()),
                        None => node,
                    })
                }
                None => with_lab.clone(),
            }
        };
        let sweeper_operations = worker_operations.clone();
        let poller_operations = worker_operations.clone();
        // #665: a Windows node that reconnects is looked at again.
        let (refresh_shutdown, refresh_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let refresh_handle = services.as_ref().map(|services| {
            let refresher = fleet_controller::node_refresh::NodeRefresher::new(
                services.gateway.clone(),
                std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::SkillsRepository::new(
                    store.pool().clone(),
                )),
                worker_operations.clone(),
            );
            tokio::spawn(std::sync::Arc::new(refresher).run(async move {
                let _ = refresh_shutdown_rx.await;
            }))
        });
        let worker_host = WorkerHost::new(worker_operations, executor, 4);
        let worker_handle = tokio::spawn(async move {
            worker_host
                .run(async move {
                    let _ = worker_shutdown_rx.await;
                })
                .await;
        });
        // The Add Machine workflow serves whenever the store is open: it
        // needs the draft repository, the machine use cases, and the SSH
        // trust adapter over the controller's SSH work directory.
        let onboarding = {
            let onboarding =
                fleet_controller::compose_onboarding(store.pool(), config.data_dir.join("ssh"));
            std::sync::Arc::new(match &skills_setup {
                Some(hook) => onboarding.with_setup_hook(hook.clone()),
                None => onboarding,
            })
        };
        // The Tailscale discovery composes only over a secret store: its
        // OAuth client lives there. Without it the surface serves the
        // standard "unavailable" envelope.
        let tailnet = secrets.as_ref().map(|secrets| {
            std::sync::Arc::new(
                fleet_controller::tailnet_store::compose_tailnet_with_events(
                    secrets.clone(),
                    std::sync::Arc::new(fleet_provider_tailscale::TailscaleClient::new(
                        std::sync::Arc::new(
                            fleet_provider_tailscale::ReqwestTransport::new()
                                .expect("the tailscale transport must build"),
                        ),
                    )),
                    onboarding.clone(),
                    std::sync::Arc::new({
                        let machines = fleet_application::machine::Machines::new(
                            std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                                store.pool().clone(),
                            )),
                            std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                                store.pool().clone(),
                            )),
                        );
                        // A deleted machine takes its bound keys and rotated
                        // passwords with it (#489).
                        match &machine_keys {
                            Some(keys) => machines.with_key_revocation(keys.clone()),
                            None => machines,
                        }
                    }),
                    std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
                    Some(events.clone()),
                ),
            )
        });
        // The project surface composes over the store alone: identity and
        // observed checkouts need no secret material.
        let projects = std::sync::Arc::new(fleet_application::project::Projects::new(
            std::sync::Arc::new(fleet_storage_sqlite::ProjectRepository::new(
                store.pool().clone(),
            )),
            std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
        ));
        // The image surface composes over the store alone: recipes and
        // versions need no secret material.
        let recipe_versions: std::sync::Arc<dyn fleet_application::images::RecipePort> =
            std::sync::Arc::new(fleet_storage_sqlite::RecipeRepository::new(
                store.pool().clone(),
            ));
        let mut images = fleet_application::images::Images::new(
            recipe_versions.clone(),
            std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
        )
        .with_build_addresses(
            std::sync::Arc::new(fleet_storage_sqlite::BuildAddressRepository::new(
                store.pool().clone(),
            )),
            config.image_build_address_pool.is_some(),
        );
        // The `images/<name>` build secrets live in the encrypted store;
        // without one the surface lists nothing and refuses writes (#520).
        if let Some(secrets) = &secrets {
            images = images.with_secrets(std::sync::Arc::new(
                fleet_controller::image_secrets::SecretBackedImageSecrets::new(secrets.clone()),
            ));
        }
        let images = std::sync::Arc::new(images);
        // The Lab surface composes over the store and the image pin
        // validator: a template cannot pin an unpromoted image version.
        // Lease creation validates an explicit project against the same
        // repository the project surface serves.
        let lab = fleet_application::lab::Lab::new(
            std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                store.pool().clone(),
            )),
            std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                store.pool().clone(),
            )),
            std::sync::Arc::new(fleet_storage_sqlite::LeaseRepository::new(
                store.pool().clone(),
            )),
            std::sync::Arc::new(
                fleet_controller::proxmox_store::RecipeImagePinValidator::new(recipe_versions),
            ),
            std::sync::Arc::new(fleet_storage_sqlite::ProjectRepository::new(
                store.pool().clone(),
            )),
            std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
        );
        // FM-717: the pool use cases, authorized and audited in the
        // application.
        let lab = lab.with_reservations(std::sync::Arc::new(
            fleet_storage_sqlite::CapacityRepository::new(store.pool().clone()),
        ));
        // FM-1121: a lease reads the devices it asked for and holds.
        let lab = lab.with_hardware(std::sync::Arc::new(
            fleet_storage_sqlite::HardwareRepository::new(store.pool().clone()),
        ));
        // FM-1126: a lease holder hotplugs the devices its lease reserved
        // into the running guest, through the same saga the provision and
        // the cleanup use.
        let lab = lab.with_hotplug(std::sync::Arc::new(
            fleet_application::lab_hardware_hotplug::LabHardwareHotplug::new(
                std::sync::Arc::new(fleet_storage_sqlite::LeaseRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_controller::lab_hardware_hotplug::compose(
                    store.pool(),
                    match &secrets {
                        Some(secrets) => std::sync::Arc::new(
                            fleet_controller::proxmox_store::SecretBackedProxmoxCredentials::new(
                                secrets.clone(),
                            ),
                        ),
                        None => std::sync::Arc::new(
                            fleet_controller::proxmox_store::AbsentProxmoxCredentials,
                        ),
                    },
                    std::sync::Arc::new(fleet_provider_proxmox::ReqwestPveTransport::new()),
                )),
            ),
        ));
        // FM-1125: a persistent machine reserves a device until it is
        // explicitly detached. Needs the secret store (the Proxmox token and
        // the registration guard's reads); without it the routes answer 503.
        let lab = match &secrets {
            Some(secrets) => {
                let credentials: std::sync::Arc<
                    dyn fleet_application::proxmox::ProxmoxCredentialStore,
                > = std::sync::Arc::new(
                    fleet_controller::proxmox_store::SecretBackedProxmoxCredentials::new(
                        secrets.clone(),
                    ),
                );
                let machine_records: std::sync::Arc<dyn fleet_application::machine::MachinePort> =
                    std::sync::Arc::new(fleet_storage_sqlite::MachineRepository::new(
                        store.pool().clone(),
                    ));
                let hardware: std::sync::Arc<dyn fleet_application::hardware::HardwareStore> =
                    std::sync::Arc::new(fleet_storage_sqlite::HardwareRepository::new(
                        store.pool().clone(),
                    ));
                let transport: std::sync::Arc<dyn fleet_provider_proxmox::PveTransport> =
                    std::sync::Arc::new(fleet_provider_proxmox::ReqwestPveTransport::new());
                lab.with_machine_usb(
                    std::sync::Arc::new(fleet_application::machine_usb::MachineUsb::new(
                        machine_records.clone(),
                        std::sync::Arc::new(fleet_storage_sqlite::GuestLinkRepository::new(
                            store.pool().clone(),
                        )),
                        persistent_guests.clone(),
                        std::sync::Arc::new(
                            fleet_controller::persistent_machines::ProxmoxRegisterGuard::new(
                                std::sync::Arc::new(
                                    fleet_storage_sqlite::ProxmoxAccountRepository::new(
                                        store.pool().clone(),
                                    ),
                                ),
                                credentials.clone(),
                                fleet_provider_proxmox::ProxmoxClient::new(transport.clone()),
                                std::sync::Arc::new(fleet_storage_sqlite::RecipeRepository::new(
                                    store.pool().clone(),
                                )),
                            )
                            .with_pool_members(std::sync::Arc::new(
                                fleet_application::operation::PoolMembership(
                                    std::sync::Arc::new(
                                        fleet_storage_sqlite::LabPoolRepository::new(
                                            store.pool().clone(),
                                        ),
                                    ),
                                ),
                            )),
                        ),
                        hardware.clone(),
                        std::sync::Arc::new(fleet_controller::machine_usb::compose(
                            store.pool(),
                            credentials,
                            transport,
                            machine_records,
                            guest_locks.clone(),
                        )),
                    )),
                    std::sync::Arc::new(
                        fleet_application::machine_usb::StoreMachineHardwareGate::new(hardware),
                    ),
                )
            }
            None => lab,
        };
        let lab = lab.with_pools(std::sync::Arc::new(
            fleet_application::lab_pool::LabPools::new(
                std::sync::Arc::new(fleet_storage_sqlite::LabPoolRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::ProxmoxAccountRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
            ),
        ));
        let lab = match &lab_puts {
            Some(puts) => lab.with_puts(puts.clone()),
            None => lab,
        };
        let lab = lab.with_detached(std::sync::Arc::new(
            fleet_application::lab_exec_detach::LabExecDetach::new(
                detached_records.clone(),
                detached_guest.clone(),
                std::sync::Arc::new(fleet_storage_sqlite::LeaseRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
            ),
        ));
        let lab = lab.with_machine_access(machine_access.clone());
        // #616: removing a machine. It composes over the store alone; the
        // secret store (to revoke the machine's stored secrets) and the node
        // gateway (to close a live session) join when they are there, and a
        // machine with stored secrets is refused without the secret store.
        let lab = {
            let keys: Option<std::sync::Arc<dyn fleet_application::machine_access::MachineKeyPort>> =
                machine_keys.clone().map(|keys| {
                    keys as std::sync::Arc<dyn fleet_application::machine_access::MachineKeyPort>
                });
            match fleet_controller::machine_remove::compose(
                store.pool(),
                config.data_dir.join("ssh"),
                keys,
                ssh_auth_resolver.clone(),
                services.as_ref().map(|services| services.gateway.clone()),
            ) {
                Ok(removal) => lab.with_machine_removal(std::sync::Arc::new(removal)),
                Err(error) => {
                    eprintln!("warning: machine removal unavailable: {error}");
                    lab
                }
            }
        };
        let lab = std::sync::Arc::new(match &lab_artifacts {
            Some(artifacts) => lab.with_artifacts(artifacts.clone()),
            None => lab,
        });
        // The Proxmox surface composes over the store, the secret store,
        // and the provider's pinned-fingerprint transport. Without a secret
        // store it serves the standard "unavailable" envelope.
        let pve_transport: std::sync::Arc<dyn fleet_provider_proxmox::PveTransport> =
            std::sync::Arc::new(fleet_provider_proxmox::ReqwestPveTransport::new());
        let proxmox = secrets.as_ref().map(|secrets| {
            std::sync::Arc::new(
                fleet_controller::proxmox_store::compose_proxmox_with_events(
                    store.pool().clone(),
                    secrets.clone(),
                    pve_transport.clone(),
                    std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
                    Some(events.clone()),
                ),
            )
        });
        // FM-716: the Lab sweeper expires leases, queues due cleanups,
        // compensates stuck provisions, and reports unowned Lab guests on
        // its interval (0 disables it; the manual sweep route stays).
        let (sweeper_shutdown, sweeper_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let sweeper_handle = (config.lab_sweep_interval_seconds > 0).then(|| {
            let mut sweeper = fleet_controller::lab_sweeper::LabSweeper::new(
                lab.clone(),
                std::sync::Arc::new(fleet_storage_sqlite::LeaseRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_storage_sqlite::LabRepository::new(
                    store.pool().clone(),
                )),
                sweeper_operations,
                std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
            )
            .with_events(events.clone());
            if let Some(artifacts) = &lab_artifacts {
                sweeper = sweeper.with_artifacts(artifacts.clone());
            }
            if let Some(secrets) = &secrets {
                sweeper = sweeper.with_inventory(std::sync::Arc::new(
                    fleet_controller::lab_sweeper::ProxmoxLabGuests::new(
                        std::sync::Arc::new(fleet_storage_sqlite::ProxmoxAccountRepository::new(
                            store.pool().clone(),
                        )),
                        std::sync::Arc::new(
                            fleet_controller::proxmox_store::SecretBackedProxmoxCredentials::new(
                                secrets.clone(),
                            ),
                        ),
                        fleet_provider_proxmox::ProxmoxClient::new(pve_transport.clone()),
                    )
                    .with_persistent(persistent_guests.clone()),
                ));
                // FM-1124: the hardware reconciler converges reservations and
                // guests after crashes and manual changes, at startup and on
                // the sweeper's ticks.
                let reconciler_accounts: std::sync::Arc<
                    dyn fleet_application::proxmox::ProxmoxAccountPort,
                > = std::sync::Arc::new(fleet_storage_sqlite::ProxmoxAccountRepository::new(
                    store.pool().clone(),
                ));
                let reconciler_credentials: std::sync::Arc<
                    dyn fleet_application::proxmox::ProxmoxCredentialStore,
                > = std::sync::Arc::new(
                    fleet_controller::proxmox_store::SecretBackedProxmoxCredentials::new(
                        secrets.clone(),
                    ),
                );
                let reconciler_store: std::sync::Arc<
                    dyn fleet_application::hardware::HardwareStore,
                > = std::sync::Arc::new(fleet_storage_sqlite::HardwareRepository::new(
                    store.pool().clone(),
                ));
                let reconciler_audit: std::sync::Arc<
                    dyn fleet_application::operation::AuditPort,
                > = std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(
                    store.pool().clone(),
                ));
                let reconciler_client =
                    fleet_provider_proxmox::ProxmoxClient::new(pve_transport.clone());
                sweeper = sweeper.with_hardware_reconciler(std::sync::Arc::new(
                    fleet_controller::hardware_reconciler::HardwareReconciler::new(
                        reconciler_accounts.clone(),
                        reconciler_credentials.clone(),
                        reconciler_client.clone(),
                        reconciler_store.clone(),
                        std::sync::Arc::new(
                            fleet_application::hardware_reservation::HardwareReservations::new(
                                std::sync::Arc::new(
                                    fleet_controller::hardware_reservation_store::SqliteHardwareReservations::new(
                                        store.pool().clone(),
                                    ),
                                ),
                                reconciler_audit.clone(),
                            ),
                        ),
                        std::sync::Arc::new(
                            fleet_application::hardware_inventory::HardwareInventory::new(
                                reconciler_accounts,
                                reconciler_credentials,
                                reconciler_store,
                                fleet_controller::hardware_observer::shared(reconciler_client),
                                reconciler_audit.clone(),
                            ),
                        ),
                        reconciler_audit,
                        std::sync::Arc::new(
                            fleet_controller::hardware_reconciler::SqliteReconcilerRecords::new(
                                store.pool().clone(),
                            ),
                        ),
                    )
                    .with_refresh_interval_seconds(config.hardware_refresh_interval_seconds),
                ));
            }
            let interval = std::time::Duration::from_secs(config.lab_sweep_interval_seconds);
            tokio::spawn(std::sync::Arc::new(sweeper).run(interval, async move {
                let _ = sweeper_shutdown_rx.await;
            }))
        });
        // FM-1034: held environment values whose request was denied,
        // expired, or finished are removed on a timer.
        let (hold_shutdown, hold_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let hold_handle = services
            .as_ref()
            .and_then(|services| services.coolify_settings.clone())
            .map(|settings| {
                tokio::spawn(fleet_controller::coolify_exec::run_hold_sweeper(
                    settings,
                    fleet_controller::coolify_exec::HOLD_SWEEP_INTERVAL,
                    async move {
                        let _ = hold_shutdown_rx.await;
                    },
                ))
            });
        // FM-1020: the scheduled RDAP/DNS sweep over Registry domain
        // entries (interval 0 turns it off; the on-demand refresh stays).
        let (enrich_shutdown, enrich_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let enrich_handle = (!enrich_settings.interval.is_zero())
            .then(|| {
                let desired = fleet_controller::compose_desired_source(store.pool());
                desired.registry().cloned().and_then(|registry| {
                    fleet_controller::registry_enrich::compose_domain_enricher(
                        store.pool(),
                        registry,
                        enrich_settings.clone(),
                    )
                })
            })
            .flatten()
            .map(|enricher| {
                let interval = enrich_settings.interval;
                tokio::spawn(fleet_controller::registry_enrich::run_sweeper(
                    enricher,
                    interval,
                    async move {
                        let _ = enrich_shutdown_rx.await;
                    },
                ))
            });
        // FM-1014: the optional periodic desired-source fetch queues the
        // ordinary `source.fetch` for the remote's head (0 = off, the
        // default); a Registry-only result then auto-activates.
        let (poller_shutdown, poller_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let poller_handle = (config.desired_fetch_interval_seconds > 0).then(|| {
            let desired = std::sync::Arc::new(
                fleet_application::source::DesiredSource::new(
                    std::sync::Arc::new(fleet_storage_sqlite::SourceRepository::new(
                        store.pool().clone(),
                    )),
                    std::sync::Arc::new(fleet_storage_sqlite::AuditSink::new(store.pool().clone())),
                )
                .with_settings(std::sync::Arc::new(
                    fleet_storage_sqlite::SourceRepository::new(store.pool().clone()),
                )),
            );
            let credentials: Option<
                std::sync::Arc<dyn fleet_application::source::GitCredentialStore>,
            > = secrets.as_ref().map(|secrets| {
                std::sync::Arc::new(
                    fleet_controller::git_credentials::SecretBackedGitCredentials::new(
                        secrets.clone(),
                    ),
                )
                    as std::sync::Arc<dyn fleet_application::source::GitCredentialStore>
            });
            let poller = fleet_controller::source_poller::SourcePoller::new(
                desired,
                poller_operations,
                std::sync::Arc::new(fleet_storage_sqlite::SourceRepository::new(
                    store.pool().clone(),
                )),
                std::sync::Arc::new(fleet_controller::source_poller::GitHeadResolver::new(
                    fleet_provider_git::GitSource::new(config.data_dir.join("git-source")),
                    credentials,
                )),
            );
            let interval = std::time::Duration::from_secs(config.desired_fetch_interval_seconds);
            tokio::spawn(std::sync::Arc::new(poller).run(interval, async move {
                let _ = poller_shutdown_rx.await;
            }))
        });
        let served = serve_with_events(
            settings,
            pool,
            services,
            Some(onboarding),
            tailnet,
            Some(projects),
            proxmox,
            Some(images),
            Some(lab),
            events,
            shutdown_signal(),
        )
        .await;
        let _ = hold_shutdown.send(());
        if let Some(handle) = hold_handle {
            let _ = handle.await;
        }
        let _ = enrich_shutdown.send(());
        if let Some(handle) = enrich_handle {
            let _ = handle.await;
        }
        let _ = refresh_shutdown.send(());
        if let Some(handle) = refresh_handle {
            let _ = handle.await;
        }
        let _ = poller_shutdown.send(());
        if let Some(handle) = poller_handle {
            let _ = handle.await;
        }
        let _ = sweeper_shutdown.send(());
        if let Some(handle) = sweeper_handle {
            let _ = handle.await;
        }
        let _ = image_sweep_shutdown.send(());
        let _ = worker_shutdown.send(());
        let _ = worker_handle.await;
        store.close().await;
        Some(served)
    });
    match outcome {
        Some(Ok(())) => {
            eprintln!("fleet-controller stopped gracefully");
            ExitCode::SUCCESS
        }
        Some(Err(error)) => {
            eprintln!("fleet-controller: {error}");
            ExitCode::FAILURE
        }
        None => ExitCode::from(2),
    }
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("--version" | "-V") => {
            println!("fleet-controller {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some("--help" | "-h") => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        _ => {}
    }

    let args = match parse_args() {
        Ok(args) => args,
        Err(message) => {
            eprintln!("fleet-controller: {message}");
            return ExitCode::from(2);
        }
    };

    let config = match fleet_config::load(args.config.as_deref(), fleet_config::process_env()) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("fleet-controller: {error}");
            return ExitCode::from(2);
        }
    };
    if let Err(error) = config.validate() {
        eprintln!("fleet-controller: refusing to start: {error}");
        return ExitCode::from(2);
    }
    eprintln!("effective configuration:\n{}", config.summary());

    match args.command {
        Command::Serve => run_serve(config),
        Command::Healthcheck => {
            if run_healthcheck(config.listen) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
