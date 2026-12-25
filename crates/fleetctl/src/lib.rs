//! The `fleetctl` command line: the human and agent surface over the same
//! public API the web app uses.
//!
//! There is no second authority here and no private transport: every command
//! is one HTTP call to the controller's `/api/v1`, so the CLI sees exactly
//! what the web sees — the same envelopes, the same error codes, the same
//! correlation identity. Output is either aligned human text or stable JSON
//! (`--output json`), which is the mode Fleet skills consume.
//!
//! The implementation is a library plus a thin binary so the contract can be
//! exercised in tests against a real controller.

use std::fmt;

pub mod accounts;
pub mod controller_url;
pub mod dns;
pub mod hardware;
pub mod lab_hardware;
pub mod machine_access;
pub mod machine_join;
pub mod machine_remove;
pub mod machine_terminal;
pub mod machine_usb;
pub mod node_install;
pub mod persistent;
mod proxmox_tasks;
pub mod registry;
pub mod requests;
pub mod services;

/// One controller request in transport-neutral form: method, path, query,
/// and body.
type RequestShape = (
    reqwest::Method,
    String,
    Vec<(&'static str, String)>,
    Option<Value>,
);

use serde_json::Value;

mod proxmox_console;
mod proxmox_privileges;

/// The controller's system route, which `status --url` calls directly.
pub(crate) const SYSTEM_PATH: &str = "/api/v1/system";
/// The fleet-wide event stream route.
pub(crate) const EVENTS_PATH: &str = "/api/v1/events";

/// The controller address used when neither `--url`, `FLEET_URL`, nor the
/// config file names one: the safe default, the controller's own documented
/// loopback listener. See [`controller_url`].
pub const DEFAULT_URL: &str = "http://127.0.0.1:8080";

/// The state directory `fleetctl status` consults when `--socket` is absent,
/// the same default `fleetd` uses.
pub const DEFAULT_SOCKET: &str = "fleetd-state/local.sock";

/// A CLI failure: what went wrong and where the message belongs.
#[derive(Debug)]
pub struct CliError {
    /// Caller-safe message, printed to stderr.
    pub message: String,
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// The parsed command line.
#[derive(Clone, Debug, PartialEq)]
pub struct Invocation {
    /// The controller base URL.
    pub url: String,
    /// Which source supplied [`Self::url`].
    pub url_source: controller_url::UrlSource,
    /// Whether `--url` was given: the explicit direct-controller override
    /// for the `status` command's route selection. `FLEET_URL` and the
    /// config file do not set it, so `status` keeps preferring the local
    /// socket on a login that has them configured.
    pub url_explicit: bool,
    /// The local socket path for the `status` command.
    pub socket: String,
    /// The output mode.
    pub output: Output,
    /// The command and its arguments.
    pub command: Command,
}

/// The output mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Output {
    /// Aligned human-readable text (the default).
    Text,
    /// Stable JSON for scripts and Fleet skills.
    Json,
}

/// The commands `fleetctl` knows.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum Command {
    /// The node and Fleet read status. Prefers the node's local socket
    /// unless `--url` names the controller explicitly.
    Status,
    /// Per-command usage requested with `--help`/`-h`; answered locally,
    /// never sent to the controller.
    Help {
        /// The usage text to print.
        text: String,
    },
    /// The system view.
    System,
    /// Tail payload-free fleet invalidation events from the controller.
    Events,
    /// List operations.
    OperationsList {
        /// Maximum entries to request.
        limit: Option<u32>,
    },
    /// Read one operation.
    OperationsGet {
        /// The operation id.
        id: String,
    },
    /// Request cancellation of an operation.
    OperationsCancel {
        /// The operation id.
        id: String,
    },
    /// List audit events with optional filters and cursor pagination.
    AuditList {
        /// Acting principal id.
        actor: Option<String>,
        /// Action id.
        action: Option<String>,
        /// Resource id.
        resource: Option<String>,
        /// Decision or terminal outcome id.
        outcome: Option<String>,
        /// Inclusive lower timestamp in epoch milliseconds.
        from: Option<i64>,
        /// Inclusive upper timestamp in epoch milliseconds.
        to: Option<i64>,
        /// Resume after this audit sequence.
        cursor: Option<String>,
        /// Maximum entries to request.
        limit: Option<u32>,
    },
    /// List machines with optional filters.
    MachinesList {
        /// Only machines carrying this tag.
        tag: Option<String>,
        /// Only machines in this group.
        group: Option<String>,
        /// Only machines carrying this capability, as `namespace:name`.
        capability: Option<String>,
        /// Only machines in this state.
        status: Option<String>,
        /// Continue after this machine id.
        cursor: Option<String>,
        /// Maximum entries to request.
        limit: Option<u32>,
    },
    /// Read one machine.
    MachinesGet {
        /// The machine id.
        id: String,
    },
    /// Confirm a current Proxmox guest candidate for a machine.
    MachinesLinkGuest {
        /// The machine id.
        id: String,
        /// The configured Proxmox account id.
        account: String,
        /// `qemu` or `lxc`.
        kind: String,
        /// The Proxmox VMID.
        vmid: u32,
    },
    /// Remove a machine's confirmed guest link.
    MachinesUnlinkGuest {
        /// The machine id.
        id: String,
    },
    /// Create an Add Machine onboarding draft from address and auth mode.
    MachinesOnboardCreate {
        /// The remote login user.
        user: String,
        /// The host or address.
        host: String,
        /// The TCP port; 22 when omitted.
        port: Option<u16>,
        /// The proposed machine name; derived from the host when omitted.
        name: Option<String>,
        /// Operator notes carried onto the machine.
        description: Option<String>,
        /// Tags carried onto the machine.
        tags: Vec<String>,
        /// Groups carried onto the machine.
        groups: Vec<String>,
        /// How the controller would authenticate.
        auth: OnboardAuthArg,
    },
    /// List onboarding drafts.
    MachinesOnboardList {
        /// Maximum entries to request.
        limit: Option<u32>,
    },
    /// Read one draft in full: the review surface.
    MachinesOnboardGet {
        /// The draft id.
        id: String,
    },
    /// Run the test stage: probe the host key, and once confirmed, test
    /// authentication. With `--wait`, poll the operation and print the
    /// refreshed draft.
    MachinesOnboardTest {
        /// The draft id.
        id: String,
        /// Poll the operation to a terminal state, then print the draft.
        wait: bool,
        /// The poll bound, in seconds (with `--wait`).
        timeout: u64,
    },
    /// Run the discover stage: the agentless inventory probe into the
    /// draft, only against a confirmed fingerprint.
    MachinesOnboardDiscover {
        /// The draft id.
        id: String,
        /// Poll the operation to a terminal state, then print the draft.
        wait: bool,
        /// The poll bound, in seconds (with `--wait`).
        timeout: u64,
    },
    /// Confirm the observed fingerprint explicitly (trust-on-first-use).
    MachinesOnboardConfirm {
        /// The draft id.
        id: String,
        /// The OpenSSH `SHA256:` fingerprint to confirm.
        fingerprint: String,
    },
    /// Complete onboarding: register the machine from the draft.
    MachinesOnboardAdd {
        /// The draft id.
        id: String,
    },
    /// Cancel a draft: the row is deleted and an unregistered host's pins
    /// are removed.
    MachinesOnboardCancel {
        /// The draft id.
        id: String,
    },
    /// List projects, newest first.
    ProjectsList {
        /// Only projects whose normalized remote starts with this prefix.
        remote_prefix: Option<String>,
        /// Only projects whose name contains this substring.
        name_substring: Option<String>,
        /// Maximum entries to request.
        limit: Option<u32>,
    },
    /// Read one project with its observed checkouts.
    ProjectsGet {
        /// The project id.
        id: String,
    },
    /// Register a project from its Git remote (any common spelling).
    ProjectsCreate {
        /// The Git remote.
        remote: String,
        /// The display name.
        name: String,
        /// Operator notes.
        description: Option<String>,
    },
    /// Rename or re-describe a project. An absent description preserves the
    /// current one.
    ProjectsUpdate {
        /// The project id.
        id: String,
        /// The display name.
        name: String,
        /// Operator notes; None preserves the current description.
        description: Option<String>,
    },
    /// Remove a project and its observed checkouts (repositories untouched).
    ProjectsDelete {
        /// The project id.
        id: String,
    },
    /// Start a checkout discovery for a project on a machine.
    ProjectsDiscover {
        /// The project id.
        id: String,
        /// The machine whose standard roots to scan.
        machine: String,
        /// The SSH endpoint id to probe through.
        endpoint: String,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// The identity file's path, for identity-file auth.
        identity: Option<String>,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Make a project ready on a machine: plan, execute, and verify.
    /// The plan is inspectable with --dry-run.
    ProjectsReady {
        /// The project id.
        id: String,
        /// The machine to make ready on.
        machine: String,
        /// The SSH endpoint id to act through.
        endpoint: String,
        /// The checkout root the workflow targets.
        root: String,
        /// Compute and show the plan without executing it.
        dry_run: bool,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// Wait for the workflow to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Record a discovery result as the project's observed checkouts. The
    /// discovery result JSON is read from standard input.
    ProjectsRecord {
        /// The project id.
        id: String,
        /// The machine the checkouts were observed on.
        machine: String,
    },
    /// Clone a project's remote into a checkout root on a machine.
    ProjectsClone {
        /// The project id.
        id: String,
        /// The machine to clone on.
        machine: String,
        /// The SSH endpoint id to act through.
        endpoint: String,
        /// Where the clone lands, absolute.
        root: String,
        /// The branch to check out, when one is named.
        branch: Option<String>,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// The identity file's path, for identity-file auth.
        identity: Option<String>,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Pull a project's checkout on a machine, fast-forward only.
    ProjectsPull {
        /// The project id.
        id: String,
        /// The machine to pull on.
        machine: String,
        /// The SSH endpoint id to act through.
        endpoint: String,
        /// The checkout root, absolute.
        root: String,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// The identity file's path, for identity-file auth.
        identity: Option<String>,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Read a checkout's status on a machine.
    ProjectsStatus {
        /// The project id.
        id: String,
        /// The machine to probe.
        machine: String,
        /// The SSH endpoint id to act through.
        endpoint: String,
        /// The checkout root, absolute.
        root: String,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// The identity file's path, for identity-file auth.
        identity: Option<String>,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Write a guarded agent config file under a checkout root. The
    /// contents are read from standard input.
    ProjectsWriteConfig {
        /// The project id.
        id: String,
        /// The machine to write on.
        machine: String,
        /// The SSH endpoint id to act through.
        endpoint: String,
        /// The checkout root, absolute.
        root: String,
        /// Which agent config file to write.
        file_name: String,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// The identity file's path, for identity-file auth.
        identity: Option<String>,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Probe the Skills Manager CLI on a machine (and optionally install a
    /// pinned release).
    SkillsProbe {
        /// The machine to probe.
        machine: String,
        /// The SSH endpoint id to act through.
        endpoint: String,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// An external skills root, when one is named.
        skills_root: Option<String>,
        /// The pinned release's URL, when installing.
        artifact_url: Option<String>,
        /// The pinned release's expected sha256.
        artifact_sha256: Option<String>,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Read one machine's last observed skills inventory.
    SkillsList { machine: String },
    /// Read the fleet-wide skills matrix.
    SkillsMatrix,
    /// Read the active desired-state revision.
    DesiredStatus,
    /// Read the configured desired-source remote.
    DesiredSourceGet,
    /// Configure the desired-source remote.
    DesiredSourceSet {
        /// The Git remote; embedded credentials are refused.
        remote: String,
        /// The Git credential reference to authenticate with, when any.
        credential_ref: Option<String>,
    },
    /// Store a Git credential (HTTPS token or SSH private key) in the
    /// controller's secret store. The value is read from standard input
    /// and never placed in a process argument; the reference is printed.
    DesiredSourceCredential,
    /// List the recorded desired revisions.
    DesiredHistory,
    /// Read the Registry settings (auto-activation and change mode).
    DesiredSettings,
    /// Change the Registry settings; only the named ones change.
    DesiredSettingsSet {
        /// `registry.autoActivate`, when given.
        auto_activate: Option<bool>,
        /// `registry.changeMode` (`direct` or `pull-request`), when given.
        change_mode: Option<String>,
    },
    /// Fetch, activate, or roll back a desired revision as a durable
    /// operation.
    DesiredMutate {
        /// `fetch`, `activate`, or `rollback`.
        action: String,
        /// The commit SHA.
        commit_sha: String,
        /// The content digest; required by `activate` and `rollback`.
        content_digest: Option<String>,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// List the active desired revision's resources.
    DesiredResources {
        /// Only resources of this kind.
        kind: Option<String>,
        /// Resume after this resource id.
        cursor: Option<String>,
        /// Maximum entries to request.
        limit: Option<u32>,
    },
    /// Manage Fleet's authored and referenced skill catalog.
    SkillsCatalog {
        /// Catalog action: list, get, create, update, publish, or versions.
        action: String,
        /// Catalog entry id, when the action addresses one.
        id: Option<String>,
        /// Catalog content for create and update.
        content: Option<Value>,
    },
    /// Deploy a skill to agents through the Skills Manager CLI.
    SkillsDeploy {
        /// The machine to act on.
        machine: String,
        /// The SSH endpoint id to act through.
        endpoint: String,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// The skill to deploy.
        skill: String,
        /// The agents to deploy to.
        agents: Vec<String>,
        /// An external skills root, when one is named.
        skills_root: Option<String>,
        /// Keep the operation a dry run.
        dry_run: bool,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Undeploy a skill from agents through the Skills Manager CLI.
    SkillsUndeploy {
        /// The machine to act on.
        machine: String,
        /// The SSH endpoint id to act through.
        endpoint: String,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// The skill to undeploy.
        skill: String,
        /// The agents to undeploy from.
        agents: Vec<String>,
        /// An external skills root, when one is named.
        skills_root: Option<String>,
        /// Keep the operation a dry run.
        dry_run: bool,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Execute a Skills Manager library or preset operation.
    SkillsLibraryOperation {
        machine: String,
        endpoint: String,
        auth: OnboardAuthArg,
        action: String,
        reference: Option<String>,
        references: Vec<String>,
        source_url: Option<String>,
        path: Option<String>,
        paths: Vec<String>,
        git_subpath: Option<String>,
        branch: Option<String>,
        name: Option<String>,
        description: Option<String>,
        icon: Option<String>,
        local: bool,
        git: bool,
        sync: bool,
        sync_preset: Option<String>,
        force: bool,
        agents: Vec<String>,
        skills_root: Option<String>,
        dry_run: bool,
        confirm: bool,
        wait: bool,
        timeout: Option<u64>,
    },
    /// Run a Frogenv action on a machine: status, a ceremony, sync, or
    /// an environment-bound command.
    FrogenvOperation {
        /// The machine to act on.
        machine: String,
        /// The SSH endpoint id to act through.
        endpoint: String,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// The action to run.
        action: String,
        /// The checkout root, for env run.
        root: Option<String>,
        /// The command arguments, for env run.
        command: Vec<String>,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Run a mise action on a machine: inventory, status, install, or a
    /// project command through `mise exec`.
    MiseOperation {
        /// The machine to act on.
        machine: String,
        /// The SSH endpoint id to act through.
        endpoint: String,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// The action to run.
        action: String,
        /// The tool to install, for install.
        tool: Option<String>,
        /// The pinned version, for install.
        version: Option<String>,
        /// The checkout root, for exec.
        root: Option<String>,
        /// The command arguments, for exec.
        command: Vec<String>,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Execute an apply plan on a machine. The plan JSON is read from
    /// standard input.
    ApplyWorkflow {
        /// The machine to apply on.
        machine: String,
        /// The SSH endpoint id to act through.
        endpoint: String,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// The plan's identity.
        plan_id: String,
        /// Wait for the workflow to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Compute a machine's plan from the active desired revision.
    Plan {
        /// The machine to plan for.
        machine: String,
    },
    /// Apply a controller-computed plan by its identity.
    ApplyPlan {
        /// The machine to apply on.
        machine: String,
        /// The plan identity `plan` returned.
        plan_id: String,
        /// The SSH endpoint id to act through.
        endpoint: String,
        /// How the endpoint authenticates.
        auth: OnboardAuthArg,
        /// Approvals as `(action order, kind)`.
        approvals: Vec<(u32, String)>,
        /// Wait for the workflow to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Show the Tailscale integration's status (configured or not).
    TailnetStatus,
    /// Configure the Tailscale OAuth client. The secret is read from
    /// standard input and never placed in a process argument.
    TailnetConfigure {
        /// The OAuth client identifier.
        client_id: String,
    },
    /// Remove the stored Tailscale OAuth client.
    TailnetClear,
    /// List tailnet devices, correlated with Fleet machines by evidence
    /// only.
    TailnetDevices {
        /// Maximum entries to request.
        limit: Option<u32>,
    },
    /// Import a tailnet device as an SSH onboarding draft; the standard
    /// onboarding flow (test, confirm, add) takes it from there.
    TailnetImport {
        /// The device's node id.
        node_id: String,
        /// The SSH login user on the target machine.
        user: String,
        /// The SSH port; 22 when omitted.
        port: Option<u16>,
    },
    /// External provider accounts (Coolify, Cloudflare): `accounts ...`.
    Accounts(accounts::AccountsAction),
    /// Running services (Coolify, Docker, Registry joined): `services ...`.
    Services(services::ServicesAction),
    /// The descriptive Registry: reads over the API, edits in a local
    /// checkout of the Fleet repository: `registry ...`.
    Registry(registry::RegistryAction),
    /// The action broker's approval inbox: `requests ...` (FM-1041).
    Requests(requests::RequestsAction),
    /// DNS zones, records, and brokered record changes: `dns ...` (FM-1042).
    Dns(dns::DnsAction),
    /// The USB hardware inventory: `hardware list|refresh` (FM-1111) and the
    /// operator's `hardware override-release` (FM-1124).
    Hardware(hardware::HardwareAction),
    /// Mid-run hotplug of a Lab lease's reserved USB device:
    /// `lab hardware attach|detach` (FM-1126).
    LabHardware(lab_hardware::LabHardwareAction),
    /// Attach and detach a USB device on a persistent machine's guest:
    /// `machines usb attach|detach` (FM-1125).
    MachineUsb(machine_usb::MachineUsbAction),
    /// Remove a machine from Fleet, reviewed: `machines remove` (#616).
    MachineRemove(machine_remove::MachineRemoveArgs),
    /// Add the machine this runs on to Fleet: `machines join`.
    MachinesJoin(machine_join::JoinArgs),
    /// The per-user Windows node on this machine: `node install|status|uninstall`.
    Node(node_install::NodeAction),
    /// Print the controller's SSH public key: `system ssh-public-key`.
    SystemSshPublicKey,
    /// Revoke a machine's node identity: `nodes revoke` (#616).
    NodesRevoke {
        /// The machine whose node identity to revoke.
        machine_id: String,
        /// Skip the confirmation.
        yes: bool,
    },
    /// Agent SSH access to machines with Fleet-held keys: `machines exec|put|collect|files|file-get|endpoint-auth|ssh-key` (#493).
    MachineAccess(machine_access::MachineAccessAction),
    /// List the configured Proxmox accounts.
    ProxmoxAccounts,
    /// Create a Proxmox account. The token secret is read from standard
    /// input and never placed in a process argument.
    ProxmoxCreate {
        /// The operator-facing account name.
        name: String,
        /// The PVE host (IP or DNS name).
        host: String,
        /// The API port; 8006 when omitted.
        port: Option<u16>,
        /// The API token id (`user@realm!tokenname`).
        token_id: String,
    },
    /// Remove a Proxmox account and its secret.
    ProxmoxDelete {
        /// The account's identity.
        account_id: String,
    },
    /// Observe a host's certificate fingerprint without sending any
    /// credential.
    ProxmoxObserve {
        /// The account's identity.
        account_id: String,
    },
    /// Confirm the observed fingerprint as the account's trust anchor.
    ProxmoxConfirm {
        /// The account's identity.
        account_id: String,
        /// The fingerprint as observed (colons optional).
        fingerprint: String,
    },
    /// Discover the cluster through one trusted account.
    ProxmoxDiscover {
        /// The account's identity.
        account_id: String,
    },
    /// List per-node capacity observations through one trusted account.
    ProxmoxNodes {
        /// The account's identity.
        account_id: String,
    },
    /// Open a console session for one guest and print the browser URL
    /// (FM-495).
    ProxmoxConsole {
        /// The account's identity.
        account_id: String,
        /// The node the guest runs on.
        node: String,
        /// The guest's VMID.
        vmid: u32,
    },
    /// Report which Fleet capability tiers the account's token can perform.
    ProxmoxPrivileges {
        /// The account's identity.
        account_id: String,
    },
    /// List the account's guests with their Fleet-machine association
    /// candidates (evidence only).
    ProxmoxGuests {
        /// The account's identity.
        account_id: String,
    },
    /// List the account's recent PVE tasks, newest first, each linked to
    /// the Fleet operation that started it (FM-609).
    ProxmoxTasks {
        /// The account's identity.
        account_id: String,
        /// Only this node's tasks.
        node: Option<String>,
        /// Only this guest's tasks.
        vmid: Option<u32>,
        /// Only tasks in this status: running, ok, error, or unknown.
        status: Option<String>,
        /// The previous page's last UPID.
        cursor: Option<String>,
        /// The page size.
        limit: Option<u32>,
    },
    /// Record one guest's facts onto a confirmed Fleet machine.
    ProxmoxObserveGuest {
        /// The account's identity.
        account_id: String,
        /// The guest's VMID.
        vmid: u32,
        /// The machine the guest is confirmed to be.
        machine_id: String,
    },
    /// Review then run a destructive-adjacent operation on a guest.
    ProxmoxDestructive {
        /// The action: snapshot, snapshot-revert, snapshot-delete, clone,
        /// template, destroy, or task-cancel.
        action: String,
        /// The account's identity.
        account_id: String,
        /// The guest's hosting node.
        node: String,
        /// The guest's VMID.
        vmid: u32,
        /// The action-specific parameters as JSON. Destroy derives these
        /// from its flags; other actions read them from standard input.
        params: Option<String>,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// List image recipe drafts.
    ImagesRecipes,
    /// Lists immutable build records, optionally filtered by version.
    ImagesBuilds {
        /// Immutable recipe version filter.
        version_id: Option<String>,
        /// Maximum records per page.
        limit: Option<u32>,
        /// Continuation build identity.
        cursor: Option<String>,
    },
    /// Reads one immutable build record.
    ImagesBuildShow {
        /// Build identity.
        build_id: String,
    },
    /// Create an image recipe draft. The recipe content is read from
    /// standard input as JSON.
    ImagesCreate {
        /// The recipe name.
        name: String,
        /// The recipe description.
        description: String,
        /// The PVE node the recipe builds on.
        node: String,
        /// The PVE storage pool the build writes to.
        storage_pool: String,
        /// What the recipe builds from: iso or clone.
        source: String,
    },
    /// Publish a recipe draft: freeze an immutable version.
    ImagesPublish {
        /// The recipe's identity.
        recipe_id: String,
        /// The audited opt-in that lets the version build with
        /// `insecure_skip_tls_verify` (#284).
        allow_insecure_tls: bool,
    },
    /// List a recipe's published versions.
    ImagesVersions {
        /// The recipe's identity.
        recipe_id: String,
    },
    /// List Lab template drafts.
    LabTemplates,
    /// Create a Lab template draft. The content fields ride the flags.
    LabCreate {
        /// The template name.
        name: String,
        /// The template description.
        description: String,
        /// The pinned image version id.
        image_version_id: String,
        /// The vCPU count.
        cores: u32,
        /// The memory in MiB.
        memory_mib: u32,
        /// The disk size in GiB.
        disk_gib: u32,
        /// The readiness probe.
        readiness_probe: String,
        /// The SSH probe command, for the `ssh_exec` probe.
        readiness_command: Option<String>,
        /// The readiness deadline in seconds.
        readiness_deadline_seconds: u32,
        /// The default TTL in seconds.
        ttl_seconds: u32,
        /// The cleanup strategy.
        cleanup: String,
        /// The virtual audio device model (driver `none`), when declared.
        audio: Option<String>,
        /// The guest operating system (`linux` or `windows`), when declared.
        guest_os: Option<String>,
        /// The SSH account preconfigured in the image, when not `root`.
        ssh_user: Option<String>,
        /// The local Windows account whose desktop session
        /// `--session interactive` runs in (a name, never a password).
        interactive_user: Option<String>,
    },
    /// Publish a Lab template draft.
    LabPublish {
        /// The template's identity.
        template_id: String,
    },
    /// Start provisioning a published template version.
    LabProvision {
        /// The template version's identity.
        version_id: String,
    },
    /// Start provisioning a requested lease, through a configured Proxmox
    /// account or the one placement selects.
    LabLeaseProvision {
        /// The lease to provision.
        lease_id: String,
        /// The configured Proxmox account to use; placement selects one when
        /// absent.
        account_id: Option<String>,
    },
    /// List the provisioning records.
    LabProvisions,
    /// List the Lab leases, narrowed by the filters given.
    LabLeases {
        /// Only leases serving this project.
        project: Option<String>,
        /// Only leases whose purpose is exactly this.
        purpose: Option<String>,
        /// Only leases whose purpose starts with this.
        purpose_prefix: Option<String>,
        /// Only leases in these states.
        states: Vec<String>,
        /// Only leases owned by this principal.
        owner: Option<String>,
    },
    /// Create a Lab lease from a published template version.
    LabLeaseCreate {
        /// The template version to lease from.
        version_id: String,
        /// The purpose the lease records.
        purpose: String,
        /// The project the lease serves, when given.
        project: Option<String>,
        /// A key that makes a retried creation return the same lease.
        idempotency_key: Option<String>,
    },
    /// Create a lease and provision it in one step (FM-720), optionally
    /// waiting until it is ready.
    LabNew {
        /// The published template version.
        version_id: String,
        /// What the lease is for.
        purpose: String,
        /// The project it serves, when any.
        project: Option<String>,
        /// The Proxmox account; the only trusted account when omitted.
        account: Option<String>,
        /// A key that makes a retried creation return the same lease.
        idempotency_key: Option<String>,
        /// Wait until the lease is ready (or failed).
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// One lease with its guest's connection details.
    LabStatus {
        /// The lease's identity.
        lease_id: String,
    },
    /// Run a command on a ready lease's guest.
    LabExec {
        /// The lease's identity.
        lease_id: String,
        /// The command, shell-quoted from the words after `--`.
        script: String,
        /// The command's deadline, in seconds.
        timeout: Option<u64>,
        /// Wait for the result and exit with the command's exit code.
        wait: bool,
        /// `interactive` runs in the template's interactive user's desktop
        /// session (Windows); absent is the SSH login's own session.
        session: Option<String>,
    },
    /// Start a command that outlives one exec and return its handle (#394).
    LabExecDetach {
        /// The lease's identity.
        lease_id: String,
        /// The command, shell-quoted from the words after `--`.
        script: String,
        /// The bound in seconds; the controller defaults and caps it at
        /// the lease's remaining TTL.
        timeout: Option<u64>,
        /// A key making a retry return the same handle.
        idempotency_key: Option<String>,
        /// `interactive` runs in the template's interactive user's desktop
        /// session (Windows); absent is the SSH login's own session.
        session: Option<String>,
    },
    /// The state, exit code, and output tails of a detached command.
    LabExecStatus {
        /// The handle `lab exec --detach` returned.
        handle: String,
        /// Poll until the command reaches a terminal state, then exit with
        /// its exit code.
        wait: bool,
        /// How long `--wait` polls, in seconds.
        timeout: Option<u64>,
    },
    /// Release a lease and optionally wait until its cleanup finished.
    LabDestroy {
        /// The lease's identity.
        lease_id: String,
        /// Keep the VM out of automatic cleanup (elevated).
        keep: bool,
        /// Wait until the lease is released (or `cleanup_failed`).
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// List the Lab pools (FM-717).
    LabPools,
    /// Show one Lab pool and its members.
    LabPoolShow {
        /// The pool's identity.
        pool_id: String,
    },
    /// Create a pool for a template version whose cleanup is `revert`.
    LabPoolCreate {
        /// The published template version.
        template_version_id: String,
        /// The Proxmox account the members are reached through.
        account_id: String,
        /// The baseline snapshot name.
        baseline: String,
        /// The declared size.
        size: u64,
    },
    /// Delete an empty pool.
    LabPoolDelete {
        /// The pool's identity.
        pool_id: String,
    },
    /// Register guests as pool members and queue their verification.
    LabPoolFill {
        /// The pool's identity.
        pool_id: String,
        /// The members' VMIDs.
        vmids: Vec<u64>,
        /// Wait for the verification and report its outcome.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Drain the named members from a pool, or every member with `--all`.
    LabPoolDrain {
        /// The pool's identity.
        pool_id: String,
        /// The members' VMIDs; empty with `all`.
        vmids: Vec<u64>,
        /// Drain every member.
        all: bool,
    },
    /// Re-arm the cleanup of a `cleanup_failed` lease and queue its next
    /// attempt, optionally waiting for that attempt to finish.
    LabCleanupRetry {
        /// The lease's identity.
        lease_id: String,
        /// Wait for the queued cleanup attempt and report the lease.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Release a lease (or keep its VM with the elevated permission).
    LabLeaseRelease {
        /// The lease's identity.
        lease_id: String,
        /// Whether to keep the VM out of automatic cleanup.
        keep: bool,
    },
    /// Extend a ready Lab lease by seconds, bounded by its maximum lifetime.
    LabLeaseExtend {
        /// The lease's identity.
        lease_id: String,
        /// Seconds to add to the current expiry.
        by_seconds: u32,
    },
    /// Run the expiry sweeper.
    LabSweep,
    /// Issue a delegated credential (ADR 0011). The token is printed once.
    CredentialsIssue {
        /// The owner label of the leases it creates.
        owner: String,
        /// The lifetime in seconds.
        ttl_seconds: u64,
        /// Allowed Lab template ids.
        templates: Vec<String>,
        /// Allowed Lab template version ids.
        versions: Vec<String>,
        /// A free-text label.
        label: String,
    },
    /// List the delegated credentials' metadata. Tokens are never listed.
    CredentialsList,
    /// Revoke a delegated credential.
    CredentialsRevoke {
        /// The credential's identity.
        credential_id: String,
    },
    /// List stored Lab artifacts, narrowed by lease and/or project (FM-721).
    LabArtifacts {
        /// Only artifacts from this lease.
        lease: Option<String>,
        /// Only artifacts from leases serving this project.
        project: Option<String>,
        /// The `nextCursor` of the previous page.
        cursor: Option<String>,
        /// The page size.
        limit: Option<u32>,
    },
    /// Copy declared guest files from a ready lease into the artifact store.
    LabCollect {
        /// The lease's identity.
        lease_id: String,
        /// The absolute guest paths to copy.
        paths: Vec<String>,
        /// Wait for the collection and exit non-zero unless every path was
        /// stored.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Copy one local regular file into a ready lease's guest.
    LabPut {
        /// The lease's identity.
        lease_id: String,
        /// The local file to send.
        local_path: String,
        /// The absolute guest path to create.
        guest_path: String,
        /// Replace an existing regular file at the guest path.
        overwrite: bool,
        /// Wait for the copy and exit non-zero unless it succeeded.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Download one artifact, verify its sha256, and write it to a file.
    LabArtifactGet {
        /// The artifact's identity.
        artifact_id: String,
        /// Where to write it.
        out: String,
    },
    /// List the names of the `images/<name>` build secrets.
    ImagesSecretList,
    /// Create or replace one build secret; the value is read from stdin.
    ImagesSecretSet {
        /// The record name without the `images/` prefix.
        name: String,
    },
    /// Delete one build secret.
    ImagesSecretRemove {
        /// The record name without the `images/` prefix.
        name: String,
    },
    /// List the build addresses that are held or quarantined.
    ImagesAddresses,
    /// End the quarantine of one build address early.
    ImagesAddressClear {
        /// The quarantined IPv4 address.
        address: String,
    },
    /// Promote one version as the recipe's built image.
    ImagesPromote {
        /// The version's identity.
        version_id: String,
    },
    /// Show one version with its structured view.
    ImagesVersion {
        /// The version's identity.
        version_id: String,
    },
    /// Start a build of one published version as a durable operation.
    ImagesBuild {
        /// The published recipe version to build.
        version_id: String,
        /// The target account recorded in immutable build provenance.
        account_id: Option<String>,
        /// Wait for the build to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Run a lifecycle action on a guest as a durable operation.
    ProxmoxLifecycle {
        /// The action: start, stop, shutdown, or reboot.
        action: String,
        /// The account's identity.
        account_id: String,
        /// The guest's hosting node.
        node: String,
        /// The guest's VMID.
        vmid: u32,
        /// Wait for the operation to finish.
        wait: bool,
        /// How long to wait, in seconds.
        timeout: Option<u64>,
    },
    /// Start the audited "Install Fleet Node" bootstrap on an agentless
    /// machine: download the checksummed service package on the node,
    /// install the systemd service, enroll, and wait for the gateway
    /// session.
    MachinesInstallNode {
        /// The machine gaining the node.
        machine_id: String,
        /// The SSH endpoint id to bootstrap over.
        endpoint: String,
        /// How the controller authenticates to the endpoint.
        auth: OnboardAuthArg,
        /// Where the service archive downloads from. Absent together with
        /// the digest in the orchestrated install: the controller selects
        /// the package for the machine's own platform.
        artifact_url: Option<String>,
        /// The archive's expected sha256 (mandatory in explicit mode).
        artifact_sha256: Option<String>,
        /// The controller URL the daemon connects to; the CLI defaults it
        /// to its own `--url` (the node must reach the same controller).
        controller_url: Option<String>,
        /// The whole-install deadline, in seconds.
        install_timeout: u64,
        /// How long to wait for the gateway session, in seconds.
        connect_wait: Option<u64>,
        /// Poll the operation to a terminal state.
        wait: bool,
        /// The poll bound, in seconds (with `--wait`).
        poll_timeout: u64,
    },
}

/// How the CLI spells the draft's authentication mode.
#[derive(Clone, Debug, PartialEq)]
pub enum OnboardAuthArg {
    /// The controller's running agent supplies the key.
    Agent,
    /// An identity file, by path.
    IdentityFile(String),
}

/// Parses the command line alone: without `--url` the controller is
/// [`DEFAULT_URL`], whatever `FLEET_URL` or the config file say. The binary
/// uses [`parse_with_environment`]; this hermetic form is for tests and
/// embedders.
///
/// # Errors
///
/// Fails with a caller-safe usage message on anything unexpected.
pub fn parse(args: &[String]) -> Result<Invocation, CliError> {
    parse_with_environment(args, &controller_url::ClientEnvironment::none())
}

/// Parses the command line, resolving the controller URL from `--url`, then
/// `FLEET_URL`, then the config file, then [`DEFAULT_URL`] (see
/// [`controller_url`]).
///
/// # Errors
///
/// Fails with a caller-safe usage message on anything unexpected, and with
/// a message naming the source when the chosen URL is invalid or the config
/// file cannot be read.
#[allow(clippy::too_many_lines)]
pub fn parse_with_environment(
    args: &[String],
    environment: &controller_url::ClientEnvironment,
) -> Result<Invocation, CliError> {
    let mut url_flag: Option<String> = None;
    let mut socket = DEFAULT_SOCKET.to_owned();
    let mut output = Output::Text;
    let mut rest = Vec::new();
    let mut index = 0;
    // `--version`/`--help` are parsed only before the command word: after
    // the first positional, everything belongs to the subcommand, so a
    // subcommand's own `--version` (mise install) is never mistaken for
    // the CLI's own. The connection/output globals must precede the
    // command word, matching the documented grammar.
    let mut command_started = false;
    while index < args.len() {
        if command_started {
            rest.push(args[index].clone());
            index += 1;
            continue;
        }
        match args[index].as_str() {
            "--help" | "-h" | "--version" | "-V" => {
                // Handled by the binary before parsing; treat as usage here.
                return Err(CliError { message: usage() });
            }
            "--url" => {
                index += 1;
                let value = args.get(index).ok_or_else(|| CliError {
                    message: "--url requires a value".to_owned(),
                })?;
                url_flag = Some(value.clone());
            }
            "--socket" => {
                index += 1;
                let value = args.get(index).ok_or_else(|| CliError {
                    message: "--socket requires a path".to_owned(),
                })?;
                value.clone_into(&mut socket);
            }
            "--output" => {
                index += 1;
                let value = args.get(index).ok_or_else(|| CliError {
                    message: "--output requires json or text".to_owned(),
                })?;
                output = match value.as_str() {
                    "json" => Output::Json,
                    "text" => Output::Text,
                    other => {
                        return Err(CliError {
                            message: format!("--output must be json or text, not {other:?}"),
                        });
                    }
                };
            }
            _ => {
                command_started = true;
                rest.push(args[index].clone());
            }
        }
        index += 1;
    }

    let url_explicit = url_flag.is_some();
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    if let Some(text) = help_text(&words) {
        // Help never reaches the controller, so a broken FLEET_URL or
        // config file must not stand between the caller and the usage. An
        // explicit --url is the caller's own argument and is still checked.
        let (url, url_source) = if url_flag.is_some() {
            controller_url::resolve(url_flag.as_deref(), environment)?
        } else {
            controller_url::resolve(None, environment)
                .unwrap_or_else(|_| (DEFAULT_URL.to_owned(), controller_url::UrlSource::Default))
        };
        return Ok(Invocation {
            url,
            url_source,
            url_explicit,
            socket,
            output,
            command: Command::Help { text },
        });
    }
    // `machines install-node` defaults its --controller-url to this URL.
    let (url, url_source) = controller_url::resolve(url_flag.as_deref(), environment)?;
    reject_flag_as_id(&words)?;
    let command = match words.as_slice() {
        ["status"] => Command::Status,
        ["system"] => Command::System,
        ["events"] => Command::Events,
        ["events", "--output", format] => {
            output = match *format {
                "json" => Output::Json,
                "text" => Output::Text,
                other => {
                    return Err(CliError {
                        message: format!("events --output must be json or text, not {other:?}"),
                    });
                }
            };
            Command::Events
        }
        ["events", rest @ ..] => {
            return Err(CliError {
                message: format!(
                    "events accepts only --output json|text; got {}",
                    rest.join(" ")
                ),
            });
        }
        ["operations", "list"] => Command::OperationsList { limit: None },
        ["operations", "list", "--limit", value] => Command::OperationsList {
            limit: Some(value.parse().map_err(|_| CliError {
                message: format!("--limit must be a number, not {value:?}"),
            })?),
        },
        ["operations", "get", id] => Command::OperationsGet {
            id: (*id).to_owned(),
        },
        ["operations", "cancel", id] => Command::OperationsCancel {
            id: (*id).to_owned(),
        },
        ["audit", "list", rest @ ..] => parse_audit_list(rest, &mut output)?,
        ["skills", "matrix"] => Command::SkillsMatrix,
        ["desired", "status"] => Command::DesiredStatus,
        ["desired", "source"] => Command::DesiredSourceGet,
        ["desired", "source", "credential"] => Command::DesiredSourceCredential,
        ["desired", "source", "set", remote] => Command::DesiredSourceSet {
            remote: (*remote).to_owned(),
            credential_ref: None,
        },
        [
            "desired",
            "source",
            "set",
            remote,
            "--credential",
            reference,
        ] => Command::DesiredSourceSet {
            remote: (*remote).to_owned(),
            credential_ref: Some((*reference).to_owned()),
        },
        ["desired", "history"] => Command::DesiredHistory,
        ["desired", "settings"] => Command::DesiredSettings,
        ["desired", "settings", "set", rest @ ..] => parse_desired_settings_set(rest)?,
        [
            "desired",
            verb @ ("fetch" | "activate" | "rollback"),
            rest @ ..,
        ] => parse_desired_mutation(verb, rest)?,
        ["desired", "resources", rest @ ..] => parse_desired_resources(rest)?,
        ["skills", "catalog", rest @ ..] => parse_skills_catalog(rest)?,
        ["skills", "list", machine_id] => Command::SkillsList {
            machine: (*machine_id).to_owned(),
        },
        ["machines", "join", rest @ ..] => machine_join::parse_join(rest, &mut output)?,
        ["node", rest @ ..] => node_install::parse(rest, &mut output)?,
        ["system", "ssh-public-key", rest @ ..] => {
            machine_join::parse_public_key(rest, &mut output)?
        }
        ["machines", "list", rest @ ..] => parse_machines_list(rest)?,
        ["machines", "get", id] => Command::MachinesGet {
            id: (*id).to_owned(),
        },
        [
            "machines",
            "link-guest",
            id,
            "--account",
            account,
            "--kind",
            kind,
            "--vmid",
            vmid,
        ] => Command::MachinesLinkGuest {
            id: (*id).to_owned(),
            account: (*account).to_owned(),
            kind: (*kind).to_owned(),
            vmid: vmid
                .parse::<u32>()
                .ok()
                .filter(|value| *value > 0)
                .ok_or_else(|| CliError {
                    message: "--vmid must be a positive number".to_owned(),
                })?,
        },
        ["machines", "unlink-guest", id] => Command::MachinesUnlinkGuest {
            id: (*id).to_owned(),
        },
        [
            "machines",
            verb @ ("exec" | "put" | "collect" | "terminal" | "files" | "file-get"
            | "endpoint-auth" | "endpoint-os" | "ssh-key" | "create" | "product-key"
            | "abandon" | "persistent"),
            rest @ ..,
        ] => machine_access::parse(verb, rest, &mut output)?,
        ["machines", "usb", rest @ ..] => machine_usb::parse(rest, &mut output)?,
        ["machines", "remove", rest @ ..] => machine_remove::parse_remove(rest, &mut output)?,
        ["nodes", rest @ ..] => machine_remove::parse_nodes(rest, &mut output)?,
        ["machines", "onboard", verb, rest @ ..] => parse_onboard_command(verb, rest)?,
        ["skills", verb, machine_id, rest @ ..] => parse_skills_command(verb, machine_id, rest)?,
        ["frogenv", action, machine_id, rest @ ..] => {
            parse_frogenv_command(action, machine_id, rest)?
        }
        ["mise", action, machine_id, rest @ ..] => parse_mise_command(action, machine_id, rest)?,
        ["apply", machine_id, rest @ ..] => parse_apply_command(machine_id, rest)?,
        ["plan", machine_id] => Command::Plan {
            machine: (*machine_id).to_owned(),
        },
        ["apply-plan", machine_id, rest @ ..] => parse_apply_plan_command(machine_id, rest)?,
        ["machines", "install-node", machine_id, rest @ ..] => {
            parse_install_node(machine_id, rest, &url)?
        }
        ["tailnet", verb, rest @ ..] => parse_tailnet_command(verb, rest)?,
        ["accounts", rest @ ..] => accounts::parse(rest, &mut output)?,
        ["registry", rest @ ..] => registry::parse(rest, &mut output)?,
        ["requests", rest @ ..] => requests::parse(rest, &mut output)?,
        ["dns", rest @ ..] => dns::parse(rest, &mut output)?,
        ["hardware", rest @ ..] => hardware::parse(rest, &mut output)?,
        ["services", rest @ ..] => services::parse(rest, &mut output)?,
        ["proxmox", "tasks", rest @ ..] => proxmox_tasks::parse(rest, &mut output)?,
        ["proxmox", "privileges", rest @ ..] => proxmox_privileges::parse(rest, &mut output)?,
        ["proxmox", "console", rest @ ..] => proxmox_console::parse(rest, &mut output)?,
        ["proxmox", verb, rest @ ..] => parse_proxmox_command(verb, rest)?,
        ["images", verb, rest @ ..] => parse_images_command(verb, rest)?,
        ["lab", "hardware", rest @ ..] => lab_hardware::parse(rest, &mut output)?,
        ["lab", verb, rest @ ..] => parse_lab_command(verb, rest)?,
        ["credentials", verb, rest @ ..] => parse_credentials_command(verb, rest)?,
        ["projects", verb, rest @ ..] => parse_projects_command(verb, rest)?,
        _ => return Err(CliError { message: usage() }),
    };
    Ok(Invocation {
        url,
        url_source,
        url_explicit,
        socket,
        output,
        command,
    })
}

/// Parses `credentials issue|list|revoke` (ADR 0011).
fn parse_credentials_command(verb: &str, rest: &[&str]) -> Result<Command, CliError> {
    match (verb, rest) {
        ("list", []) => Ok(Command::CredentialsList),
        ("revoke", [credential_id]) if !credential_id.starts_with('-') => {
            Ok(Command::CredentialsRevoke {
                credential_id: (*credential_id).to_owned(),
            })
        }
        ("issue", flags) => {
            let (mut owner, mut ttl_seconds, mut label) = (None, None, String::new());
            let (mut templates, mut versions) = (Vec::new(), Vec::new());
            let mut words = flags.iter().copied();
            while let Some(flag) = words.next() {
                let mut value = |name: &str| -> Result<String, CliError> {
                    words.next().map(str::to_owned).ok_or_else(|| CliError {
                        message: format!("{name} requires a value"),
                    })
                };
                match flag {
                    "--owner" => owner = Some(value("--owner")?),
                    "--ttl" => {
                        let raw = value("--ttl")?;
                        ttl_seconds = Some(raw.parse::<u64>().map_err(|_| CliError {
                            message: format!("--ttl must be a number of seconds, not {raw:?}"),
                        })?);
                    }
                    "--template" => templates.push(value("--template")?),
                    "--version" => versions.push(value("--version")?),
                    "--label" => label = value("--label")?,
                    other => return Err(unknown_lab_flag(other)),
                }
            }
            let owner = owner.ok_or_else(|| CliError {
                message: format!("credentials issue requires --owner\n\n{}", usage()),
            })?;
            let ttl_seconds = ttl_seconds.ok_or_else(|| CliError {
                message: format!("credentials issue requires --ttl\n\n{}", usage()),
            })?;
            Ok(Command::CredentialsIssue {
                owner,
                ttl_seconds,
                templates,
                versions,
                label,
            })
        }
        _ => Err(CliError { message: usage() }),
    }
}

/// Parses `desired fetch|activate|rollback`: the revision arguments and
/// the shared `--wait` / `--timeout` flags.
fn parse_desired_mutation(verb: &str, rest: &[&str]) -> Result<Command, CliError> {
    let (mut wait, mut timeout) = (false, None);
    let mut positional = Vec::new();
    let mut flags = rest.iter().copied();
    while let Some(word) = flags.next() {
        match word {
            "--wait" => wait = true,
            "--timeout" => {
                let raw = flags.next().ok_or_else(|| CliError {
                    message: "--timeout requires a value".to_owned(),
                })?;
                timeout = Some(raw.parse().map_err(|_| CliError {
                    message: format!("--timeout must be a number, not {raw:?}"),
                })?);
            }
            other if other.starts_with("--") => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
            other => positional.push(other),
        }
    }
    let wanted = if verb == "fetch" { 1 } else { 2 };
    if positional.len() != wanted {
        return Err(CliError { message: usage() });
    }
    Ok(Command::DesiredMutate {
        action: verb.to_owned(),
        commit_sha: positional[0].to_owned(),
        content_digest: positional.get(1).map(|digest| (*digest).to_owned()),
        wait,
        timeout,
    })
}

/// Parses `desired settings set`: `--auto-activate true|false` and
/// `--change-mode direct|pull-request`, at least one.
fn parse_desired_settings_set(rest: &[&str]) -> Result<Command, CliError> {
    let mut auto_activate = None;
    let mut change_mode = None;
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        match (*word, words.next()) {
            ("--auto-activate", Some(&"true")) => auto_activate = Some(true),
            ("--auto-activate", Some(&"false")) => auto_activate = Some(false),
            ("--change-mode", Some(&mode @ ("direct" | "pull-request"))) => {
                change_mode = Some(mode.to_owned());
            }
            _ => {
                return Err(CliError {
                    message: "usage: fleetctl desired settings set [--auto-activate true|false] [--change-mode direct|pull-request]".to_owned(),
                });
            }
        }
    }
    if auto_activate.is_none() && change_mode.is_none() {
        return Err(CliError {
            message: "name at least one of --auto-activate or --change-mode".to_owned(),
        });
    }
    Ok(Command::DesiredSettingsSet {
        auto_activate,
        change_mode,
    })
}

/// Parses `desired resources` filters.
fn parse_desired_resources(rest: &[&str]) -> Result<Command, CliError> {
    let (mut kind, mut cursor, mut limit) = (None, None, None);
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--kind" => kind = Some(value("kind")?.to_owned()),
            "--cursor" => cursor = Some(value("cursor")?.to_owned()),
            "--limit" => {
                let raw = value("limit")?;
                limit = Some(raw.parse().map_err(|_| CliError {
                    message: format!("--limit must be a number, not {raw:?}"),
                })?);
            }
            other => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
        }
    }
    Ok(Command::DesiredResources {
        kind,
        cursor,
        limit,
    })
}

/// Parses `audit list` query filters.
fn parse_audit_list(rest: &[&str], output: &mut Output) -> Result<Command, CliError> {
    let mut actor = None;
    let mut action = None;
    let mut resource = None;
    let mut outcome = None;
    let mut from = None;
    let mut to = None;
    let mut cursor = None;
    let mut limit = None;
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--actor" => actor = Some(value("actor")?.to_owned()),
            "--action" => action = Some(value("action")?.to_owned()),
            "--resource" => resource = Some(value("resource")?.to_owned()),
            "--outcome" => outcome = Some(value("outcome")?.to_owned()),
            "--cursor" => cursor = Some(value("cursor")?.to_owned()),
            "--from" | "--to" => {
                let name = flag.trim_start_matches('-');
                let raw = value(name)?;
                let parsed = raw.parse().map_err(|_| CliError {
                    message: format!("--{name} must be epoch milliseconds, not {raw:?}"),
                })?;
                if flag == "--from" {
                    from = Some(parsed);
                } else {
                    to = Some(parsed);
                }
            }
            "--limit" => {
                let raw = value("limit")?;
                limit = Some(raw.parse().map_err(|_| CliError {
                    message: format!("--limit must be a number, not {raw:?}"),
                })?);
            }
            "--output" => {
                let format = flags.next().ok_or_else(|| CliError {
                    message: "--output requires json or text".to_owned(),
                })?;
                *output = match format {
                    "json" => Output::Json,
                    "text" => Output::Text,
                    other => {
                        return Err(CliError {
                            message: format!("--output must be json or text, not {other:?}"),
                        });
                    }
                };
            }
            other => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
        }
    }
    Ok(Command::AuditList {
        actor,
        action,
        resource,
        outcome,
        from,
        to,
        cursor,
        limit,
    })
}

/// Parses the flags of `machines list`; each takes one value.
fn parse_machines_list(rest: &[&str]) -> Result<Command, CliError> {
    let mut tag: Option<String> = None;
    let mut group: Option<String> = None;
    let mut capability: Option<String> = None;
    let mut status: Option<String> = None;
    let mut cursor: Option<String> = None;
    let mut limit = None;
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--tag" => tag = Some(value("tag")?.to_owned()),
            "--group" => group = Some(value("group")?.to_owned()),
            "--capability" => capability = Some(value("capability")?.to_owned()),
            "--status" => status = Some(value("status")?.to_owned()),
            "--cursor" => cursor = Some(value("cursor")?.to_owned()),
            "--limit" => {
                let parsed = value("limit")?;
                limit = Some(parsed.parse().map_err(|_| CliError {
                    message: format!("--limit must be a number, not {parsed:?}"),
                })?);
            }
            other => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
        }
    }
    Ok(Command::MachinesList {
        tag,
        group,
        capability,
        status,
        cursor,
        limit,
    })
}

/// Parses one `fleetctl projects` subcommand.
#[allow(clippy::too_many_lines)]
fn parse_projects_command(verb: &str, rest: &[&str]) -> Result<Command, CliError> {
    match verb {
        "list" => {
            let mut remote_prefix = None;
            let mut name_substring = None;
            let mut limit = None;
            let mut flags = rest.iter().copied();
            while let Some(flag) = flags.next() {
                match flag {
                    "--remote-prefix" => {
                        remote_prefix = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--remote-prefix requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--name-substring" => {
                        name_substring = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--name-substring requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--limit" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--limit requires a value".to_owned(),
                        })?;
                        limit = Some(value.parse().map_err(|_| CliError {
                            message: format!("--limit must be a number, not {value:?}"),
                        })?);
                    }
                    other => {
                        return Err(CliError {
                            message: format!(
                                "unknown flag {other:?}; see the usage below\n\n{}",
                                usage()
                            ),
                        });
                    }
                }
            }
            Ok(Command::ProjectsList {
                remote_prefix,
                name_substring,
                limit,
            })
        }
        "get" => match rest {
            [id] => Ok(Command::ProjectsGet {
                id: (*id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "create" => match rest {
            ["--remote", remote, "--name", name] => Ok(Command::ProjectsCreate {
                remote: (*remote).to_owned(),
                name: (*name).to_owned(),
                description: None,
            }),
            [
                "--remote",
                remote,
                "--name",
                name,
                "--description",
                description,
            ] => Ok(Command::ProjectsCreate {
                remote: (*remote).to_owned(),
                name: (*name).to_owned(),
                description: Some((*description).to_owned()),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "update" => match rest {
            // A rename without --description preserves the current
            // description: the CLI cannot know it, so it must not clear it.
            [id, "--name", name] => Ok(Command::ProjectsUpdate {
                id: (*id).to_owned(),
                name: (*name).to_owned(),
                description: None,
            }),
            [id, "--name", name, "--description", description] => Ok(Command::ProjectsUpdate {
                id: (*id).to_owned(),
                name: (*name).to_owned(),
                description: Some((*description).to_owned()),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "delete" => match rest {
            [id] => Ok(Command::ProjectsDelete {
                id: (*id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "discover" => match rest {
            [id, machine_id, rest @ ..] => {
                let (flags, wait, timeout) = parse_checkout_flags(rest)?;
                Ok(Command::ProjectsDiscover {
                    id: (*id).to_owned(),
                    machine: (*machine_id).to_owned(),
                    endpoint: flags.endpoint,
                    auth: flags.auth,
                    identity: flags.identity,
                    wait,
                    timeout,
                })
            }
            _ => Err(CliError { message: usage() }),
        },
        "record" => match rest {
            [id, machine_id] => Ok(Command::ProjectsRecord {
                id: (*id).to_owned(),
                machine: (*machine_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "ready" => match rest {
            [id, machine_id, "--root", root, rest @ ..] => {
                // --dry-run is a ready-only flag and is consumed before
                // the shared parser sees the rest, so a documented
                // invocation is never refused as an unknown flag.
                let dry_run = rest.contains(&"--dry-run");
                let remaining: Vec<&str> = rest
                    .iter()
                    .copied()
                    .filter(|flag| *flag != "--dry-run")
                    .collect();
                let (flags, wait, timeout) = parse_checkout_flags(&remaining)?;
                Ok(Command::ProjectsReady {
                    id: (*id).to_owned(),
                    machine: (*machine_id).to_owned(),
                    endpoint: flags.endpoint,
                    root: (*root).to_owned(),
                    dry_run,
                    auth: flags.auth,
                    wait,
                    timeout,
                })
            }
            _ => Err(CliError { message: usage() }),
        },
        "clone" => match rest {
            [id, machine_id, "--root", root, rest @ ..] => {
                let (flags, wait, timeout) = parse_checkout_flags(rest)?;
                let branch = flags.branch;
                Ok(Command::ProjectsClone {
                    id: (*id).to_owned(),
                    machine: (*machine_id).to_owned(),
                    endpoint: flags.endpoint,
                    root: (*root).to_owned(),
                    branch,
                    auth: flags.auth,
                    identity: flags.identity,
                    wait,
                    timeout,
                })
            }
            _ => Err(CliError { message: usage() }),
        },
        "pull" => match rest {
            [id, machine_id, "--root", root, rest @ ..] => {
                let (flags, wait, timeout) = parse_checkout_flags(rest)?;
                Ok(Command::ProjectsPull {
                    id: (*id).to_owned(),
                    machine: (*machine_id).to_owned(),
                    endpoint: flags.endpoint,
                    root: (*root).to_owned(),
                    auth: flags.auth,
                    identity: flags.identity,
                    wait,
                    timeout,
                })
            }
            _ => Err(CliError { message: usage() }),
        },
        "status" => match rest {
            [id, machine_id, "--root", root, rest @ ..] => {
                let (flags, wait, timeout) = parse_checkout_flags(rest)?;
                Ok(Command::ProjectsStatus {
                    id: (*id).to_owned(),
                    machine: (*machine_id).to_owned(),
                    endpoint: flags.endpoint,
                    root: (*root).to_owned(),
                    auth: flags.auth,
                    identity: flags.identity,
                    wait,
                    timeout,
                })
            }
            _ => Err(CliError { message: usage() }),
        },
        "write-config" => match rest {
            [
                id,
                machine_id,
                "--root",
                root,
                "--file",
                file_name,
                rest @ ..,
            ] => {
                let (flags, wait, timeout) = parse_checkout_flags(rest)?;
                Ok(Command::ProjectsWriteConfig {
                    id: (*id).to_owned(),
                    machine: (*machine_id).to_owned(),
                    endpoint: flags.endpoint,
                    root: (*root).to_owned(),
                    file_name: (*file_name).to_owned(),
                    auth: flags.auth,
                    identity: flags.identity,
                    wait,
                    timeout,
                })
            }
            _ => Err(CliError { message: usage() }),
        },
        _ => Err(CliError { message: usage() }),
    }
}

/// The endpoint/auth flags the checkout commands share.
struct CheckoutEndpointFlags {
    endpoint: String,
    auth: OnboardAuthArg,
    identity: Option<String>,
    branch: Option<String>,
}

/// Parses the flags shared by the checkout commands: `--endpoint`,
/// `--auth`, `--identity`, and (clone only) `--branch`. Returns the flags
/// plus the wait/timeout pair.
fn parse_checkout_flags(
    rest: &[&str],
) -> Result<(CheckoutEndpointFlags, bool, Option<u64>), CliError> {
    let mut endpoint: Option<String> = None;
    let mut auth: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut branch: Option<String> = None;
    let mut wait = false;
    let mut timeout: Option<u64> = None;
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--endpoint" => endpoint = Some(value("endpoint")?.to_owned()),
            "--auth" => auth = Some(value("auth")?.to_owned()),
            "--identity" => identity = Some(value("identity")?.to_owned()),
            "--branch" => branch = Some(value("branch")?.to_owned()),
            "--wait" => wait = true,
            "--timeout" => {
                let parsed = value("timeout")?;
                timeout = Some(parsed.parse().map_err(|_| CliError {
                    message: format!("--timeout must be a number, not {parsed:?}"),
                })?);
            }
            other => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
        }
    }
    let auth_arg = resolve_auth_argument(auth.as_deref(), identity.clone())?;
    Ok((
        CheckoutEndpointFlags {
            endpoint: endpoint.ok_or_else(|| CliError {
                message: "--endpoint <endpoint-id> is required".to_owned(),
            })?,
            auth: auth_arg,
            identity,
            branch,
        },
        wait,
        timeout,
    ))
}

/// Parses one `fleetctl tailnet` subcommand.
fn parse_tailnet_command(verb: &str, rest: &[&str]) -> Result<Command, CliError> {
    match verb {
        "status" => match rest {
            [] => Ok(Command::TailnetStatus),
            _ => Err(CliError { message: usage() }),
        },
        "configure" => match rest {
            ["--client-id", client_id] => Ok(Command::TailnetConfigure {
                client_id: (*client_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "clear" => match rest {
            [] => Ok(Command::TailnetClear),
            _ => Err(CliError { message: usage() }),
        },
        "devices" => {
            let mut limit = None;
            let mut flags = rest.iter().copied();
            while let Some(flag) = flags.next() {
                match flag {
                    "--limit" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--limit requires a value".to_owned(),
                        })?;
                        limit = Some(value.parse().map_err(|_| CliError {
                            message: format!("--limit must be a number, not {value:?}"),
                        })?);
                    }
                    other => {
                        return Err(CliError {
                            message: format!(
                                "unknown flag {other:?}; see the usage below\n\n{}",
                                usage()
                            ),
                        });
                    }
                }
            }
            Ok(Command::TailnetDevices { limit })
        }
        "import" => match rest {
            [node_id, "--user", user] => Ok(Command::TailnetImport {
                node_id: (*node_id).to_owned(),
                user: (*user).to_owned(),
                port: None,
            }),
            [node_id, "--user", user, "--port", port] => {
                let parsed = port.parse::<u16>().map_err(|_| CliError {
                    message: format!("--port must be a number, not {port:?}"),
                })?;
                Ok(Command::TailnetImport {
                    node_id: (*node_id).to_owned(),
                    user: (*user).to_owned(),
                    port: Some(parsed),
                })
            }
            _ => Err(CliError { message: usage() }),
        },
        _ => Err(CliError { message: usage() }),
    }
}

/// Parses one `fleetctl lab` subcommand.
#[allow(clippy::too_many_lines)]
/// Parses a numeric flag value.
fn lab_number(name: &str, value: Option<&str>) -> Result<u64, CliError> {
    let value = value.ok_or_else(|| CliError {
        message: format!("--{name} requires a value"),
    })?;
    value.parse().map_err(|_| CliError {
        message: format!("--{name} must be a number, not {value:?}"),
    })
}

fn unknown_lab_flag(flag: &str) -> CliError {
    CliError {
        message: format!("unknown flag {flag:?}; see the usage below\n\n{}", usage()),
    }
}

/// `lab create <template-version> --purpose <text> [--project <id>]
/// [--account <id>] [--idempotency-key <key>] [--wait] [--timeout <s>]`.
fn parse_lab_new(rest: &[&str]) -> Result<Command, CliError> {
    let (version_id, flags) = rest
        .split_first()
        .ok_or_else(|| CliError { message: usage() })?;
    let (mut purpose, mut project, mut account, mut wait, mut timeout) =
        (None, None, None, false, None);
    let mut idempotency_key = None;
    let mut flags = flags.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().map(str::to_owned).ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--purpose" => purpose = Some(value("purpose")?),
            "--project" => project = Some(value("project")?),
            "--account" => account = Some(value("account")?),
            "--idempotency-key" => idempotency_key = Some(value("idempotency-key")?),
            "--wait" => wait = true,
            "--timeout" => timeout = Some(lab_number("timeout", flags.next())?),
            other => return Err(unknown_lab_flag(other)),
        }
    }
    Ok(Command::LabNew {
        version_id: (*version_id).to_owned(),
        purpose: purpose.ok_or_else(|| CliError {
            message: "--purpose is required: record what the lease is for".to_owned(),
        })?,
        project,
        account,
        idempotency_key,
        wait,
        timeout,
    })
}

/// `lab exec <lease> [--session interactive] [--timeout <s>] [--wait] --
/// <command> [args...]`, or
/// `lab exec <lease> --detach [--timeout <s>] [--idempotency-key <key>]
/// [--script] -- <command> [args...]`; with `--script` the one word after
/// `--` is sent untouched (a PowerShell script for a Windows lease).
fn parse_lab_exec(rest: &[&str]) -> Result<Command, CliError> {
    let (lease_id, flags) = rest
        .split_first()
        .ok_or_else(|| CliError { message: usage() })?;
    let (mut timeout, mut wait, mut words) = (None, false, Vec::new());
    let (mut detach, mut idempotency_key) = (false, None);
    let (mut raw, mut session) = (false, None);
    let mut flags = flags.iter().copied();
    while let Some(flag) = flags.next() {
        match flag {
            "--wait" => wait = true,
            "--session" => {
                let value = flags.next().ok_or_else(|| CliError {
                    message: "--session needs a value: service or interactive".to_owned(),
                })?;
                if !matches!(value, "service" | "interactive") {
                    return Err(CliError {
                        message: "--session must be service or interactive".to_owned(),
                    });
                }
                session = Some(value.to_owned());
            }
            "--detach" => detach = true,
            "--script" => raw = true,
            "--timeout" => timeout = Some(lab_number("timeout", flags.next())?),
            "--idempotency-key" => {
                idempotency_key = Some(
                    flags
                        .next()
                        .ok_or_else(|| CliError {
                            message: "--idempotency-key needs a value".to_owned(),
                        })?
                        .to_owned(),
                );
            }
            "--" => {
                words = flags.by_ref().collect();
                break;
            }
            other => return Err(unknown_lab_flag(other)),
        }
    }
    if words.is_empty() {
        return Err(CliError {
            message: "a command must follow `--`".to_owned(),
        });
    }
    // The default joins the words into one POSIX shell command. `--script`
    // sends the one word after `--` exactly as given, which is how a command
    // for a Windows guest (PowerShell, where POSIX quoting is wrong) is sent.
    let script = if raw {
        let [only] = words.as_slice() else {
            return Err(CliError {
                message: "--script takes exactly one word after `--`: the script text".to_owned(),
            });
        };
        (*only).to_owned()
    } else {
        shell_join(&words)
    };
    if detach {
        if wait {
            return Err(CliError {
                message: "--detach returns a handle at once; poll it with `lab exec-status <handle> --wait`"
                    .to_owned(),
            });
        }
        return Ok(Command::LabExecDetach {
            lease_id: (*lease_id).to_owned(),
            script,
            timeout,
            idempotency_key,
            session,
        });
    }
    if idempotency_key.is_some() {
        return Err(CliError {
            message: "--idempotency-key applies to `lab exec --detach`".to_owned(),
        });
    }
    Ok(Command::LabExec {
        lease_id: (*lease_id).to_owned(),
        script,
        timeout,
        wait,
        session,
    })
}

/// `lab exec-status <handle> [--wait] [--timeout <s>]`.
fn parse_lab_exec_status(rest: &[&str]) -> Result<Command, CliError> {
    let (handle, flags) = rest
        .split_first()
        .ok_or_else(|| CliError { message: usage() })?;
    let (mut wait, mut timeout) = (false, None);
    let mut flags = flags.iter().copied();
    while let Some(flag) = flags.next() {
        match flag {
            "--wait" => wait = true,
            "--timeout" => timeout = Some(lab_number("timeout", flags.next())?),
            other => return Err(unknown_lab_flag(other)),
        }
    }
    if handle.is_empty()
        || handle.len() > 64
        || !handle
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(CliError {
            message: "a detached-exec handle is 1 to 64 letters, digits, `-` or `_`".to_owned(),
        });
    }
    Ok(Command::LabExecStatus {
        handle: (*handle).to_owned(),
        wait,
        timeout,
    })
}

/// `lab destroy <lease> [--keep] [--wait] [--timeout <s>]`.
fn parse_lab_destroy(rest: &[&str]) -> Result<Command, CliError> {
    let (lease_id, flags) = rest
        .split_first()
        .ok_or_else(|| CliError { message: usage() })?;
    let (mut keep, mut wait, mut timeout) = (false, false, None);
    let mut flags = flags.iter().copied();
    while let Some(flag) = flags.next() {
        match flag {
            "--keep" => keep = true,
            "--wait" => wait = true,
            "--timeout" => timeout = Some(lab_number("timeout", flags.next())?),
            other => return Err(unknown_lab_flag(other)),
        }
    }
    Ok(Command::LabDestroy {
        lease_id: (*lease_id).to_owned(),
        keep,
        wait,
        timeout,
    })
}

/// `lab pool list|show|create|delete|fill|drain` (FM-717).
fn parse_lab_pool(rest: &[&str]) -> Result<Command, CliError> {
    let value = |flag: &str, value: Option<&str>| {
        value.map(str::to_owned).ok_or_else(|| CliError {
            message: format!("{flag} requires a value"),
        })
    };
    match rest {
        ["list"] => Ok(Command::LabPools),
        ["show", pool_id] => Ok(Command::LabPoolShow {
            pool_id: (*pool_id).to_owned(),
        }),
        ["delete", pool_id] => Ok(Command::LabPoolDelete {
            pool_id: (*pool_id).to_owned(),
        }),
        ["create", flags @ ..] => {
            let (mut version, mut account, mut baseline, mut size) = (None, None, None, None);
            let mut flags = flags.iter().copied();
            while let Some(flag) = flags.next() {
                match flag {
                    "--template-version" => version = Some(value(flag, flags.next())?),
                    "--account" => account = Some(value(flag, flags.next())?),
                    "--baseline" => baseline = Some(value(flag, flags.next())?),
                    "--size" => size = Some(lab_number("size", flags.next())?),
                    other => return Err(unknown_lab_flag(other)),
                }
            }
            let missing = |name: &str| CliError {
                message: format!("lab pool create requires {name}\n\n{}", usage()),
            };
            Ok(Command::LabPoolCreate {
                template_version_id: version.ok_or_else(|| missing("--template-version"))?,
                account_id: account.ok_or_else(|| missing("--account"))?,
                baseline: baseline.ok_or_else(|| missing("--baseline"))?,
                size: size.ok_or_else(|| missing("--size"))?,
            })
        }
        ["fill", pool_id, flags @ ..] => {
            let (mut vmids, mut wait, mut timeout) = (Vec::new(), false, None);
            let mut flags = flags.iter().copied();
            while let Some(flag) = flags.next() {
                match flag {
                    "--vmid" => vmids.push(lab_number("vmid", flags.next())?),
                    "--wait" => wait = true,
                    "--timeout" => timeout = Some(lab_number("timeout", flags.next())?),
                    other => return Err(unknown_lab_flag(other)),
                }
            }
            Ok(Command::LabPoolFill {
                pool_id: (*pool_id).to_owned(),
                vmids,
                wait,
                timeout,
            })
        }
        ["drain", pool_id, flags @ ..] => {
            let (mut vmids, mut all) = (Vec::new(), false);
            let mut flags = flags.iter().copied();
            while let Some(flag) = flags.next() {
                match flag {
                    "--vmid" => vmids.push(lab_number("vmid", flags.next())?),
                    "--all" => all = true,
                    other => return Err(unknown_lab_flag(other)),
                }
            }
            if all != vmids.is_empty() {
                return Err(CliError {
                    message: format!(
                        "lab pool drain needs --vmid <vmid>... or --all, not both\n\n{}",
                        usage()
                    ),
                });
            }
            Ok(Command::LabPoolDrain {
                pool_id: (*pool_id).to_owned(),
                vmids,
                all,
            })
        }
        _ => Err(CliError { message: usage() }),
    }
}

/// `lab cleanup-retry <lease> [--wait] [--timeout <s>]`.
fn parse_lab_cleanup_retry(rest: &[&str]) -> Result<Command, CliError> {
    let (lease_id, flags) = rest
        .split_first()
        .ok_or_else(|| CliError { message: usage() })?;
    let (mut wait, mut timeout) = (false, None);
    let mut flags = flags.iter().copied();
    while let Some(flag) = flags.next() {
        match flag {
            "--wait" => wait = true,
            "--timeout" => timeout = Some(lab_number("timeout", flags.next())?),
            other => return Err(unknown_lab_flag(other)),
        }
    }
    Ok(Command::LabCleanupRetry {
        lease_id: (*lease_id).to_owned(),
        wait,
        timeout,
    })
}

/// Joins words into one POSIX shell command, single-quoting every word
/// that is not plainly safe, so `lab exec <lease> -- echo "a b"` runs
/// exactly those two words remotely.
#[must_use]
pub fn shell_join(words: &[&str]) -> String {
    words
        .iter()
        .map(|word| {
            if !word.is_empty()
                && word
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_./=:,@%+".contains(&b))
            {
                (*word).to_owned()
            } else {
                format!("'{}'", word.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[allow(clippy::too_many_lines)]
fn parse_lab_command(verb: &str, rest: &[&str]) -> Result<Command, CliError> {
    match verb {
        "templates" => match rest {
            [] => Ok(Command::LabTemplates),
            _ => Err(CliError { message: usage() }),
        },
        // `lab create <template-version>` creates a lease (FM-720); the
        // template form, recognised by its flags, is the deprecated alias of
        // `lab template-create`.
        "create" if rest.first().is_some_and(|first| !first.starts_with("--")) => {
            parse_lab_new(rest)
        }
        "status" => match rest {
            [lease_id] => Ok(Command::LabStatus {
                lease_id: (*lease_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "exec" => parse_lab_exec(rest),
        "exec-status" => parse_lab_exec_status(rest),
        "destroy" => parse_lab_destroy(rest),
        "cleanup-retry" => parse_lab_cleanup_retry(rest),
        "pool" => parse_lab_pool(rest),
        "create" | "template-create" => {
            let mut name = None;
            let mut description = None;
            let mut image_version_id = None;
            let mut cores = None;
            let mut memory_mib = None;
            let mut disk_gib = None;
            let mut readiness_probe = None;
            let readiness_command = None;
            let mut readiness_deadline_seconds = None;
            let mut ttl_seconds = None;
            let mut cleanup = None;
            let mut audio = None;
            let mut guest_os = None;
            let mut ssh_user = None;
            let mut interactive_user = None;
            let mut flags = rest.iter().copied();
            while let Some(flag) = flags.next() {
                match flag {
                    "--name" => {
                        name = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--name requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--description" => {
                        description = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--description requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--image-version" => {
                        image_version_id = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--image-version requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--cores" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--cores requires a value".to_owned(),
                        })?;
                        cores = Some(value.parse().map_err(|_| CliError {
                            message: format!("--cores must be a number, not {value:?}"),
                        })?);
                    }
                    "--memory" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--memory requires a value".to_owned(),
                        })?;
                        memory_mib = Some(value.parse().map_err(|_| CliError {
                            message: format!("--memory must be a number, not {value:?}"),
                        })?);
                    }
                    "--disk" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--disk requires a value".to_owned(),
                        })?;
                        disk_gib = Some(value.parse().map_err(|_| CliError {
                            message: format!("--disk must be a number, not {value:?}"),
                        })?);
                    }
                    "--probe" => {
                        readiness_probe = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--probe requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--readiness-deadline" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--readiness-deadline requires a value".to_owned(),
                        })?;
                        readiness_deadline_seconds = Some(value.parse().map_err(|_| CliError {
                            message: format!(
                                "--readiness-deadline must be a number, not {value:?}"
                            ),
                        })?);
                    }
                    "--ttl" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--ttl requires a value".to_owned(),
                        })?;
                        ttl_seconds = Some(value.parse().map_err(|_| CliError {
                            message: format!("--ttl must be a number, not {value:?}"),
                        })?);
                    }
                    "--audio" => {
                        audio = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--audio requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--guest-os" => {
                        guest_os = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--guest-os requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--interactive-user" => {
                        interactive_user = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--interactive-user requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--ssh-user" => {
                        ssh_user = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--ssh-user requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--cleanup" => {
                        cleanup = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--cleanup requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    other => {
                        return Err(CliError {
                            message: format!(
                                "unknown flag {other:?}; see the usage below\n\n{}",
                                usage()
                            ),
                        });
                    }
                }
            }
            Ok(Command::LabCreate {
                name: name.ok_or_else(|| CliError {
                    message: "--name is required".to_owned(),
                })?,
                description: description.ok_or_else(|| CliError {
                    message: "--description is required".to_owned(),
                })?,
                image_version_id: image_version_id.ok_or_else(|| CliError {
                    message: "--image-version is required".to_owned(),
                })?,
                cores: cores.ok_or_else(|| CliError {
                    message: "--cores is required".to_owned(),
                })?,
                memory_mib: memory_mib.ok_or_else(|| CliError {
                    message: "--memory is required".to_owned(),
                })?,
                disk_gib: disk_gib.ok_or_else(|| CliError {
                    message: "--disk is required".to_owned(),
                })?,
                readiness_probe: readiness_probe.ok_or_else(|| CliError {
                    message: "--probe is required".to_owned(),
                })?,
                readiness_command,
                readiness_deadline_seconds: readiness_deadline_seconds.ok_or_else(|| CliError {
                    message: "--readiness-deadline is required".to_owned(),
                })?,
                ttl_seconds: ttl_seconds.ok_or_else(|| CliError {
                    message: "--ttl is required".to_owned(),
                })?,
                cleanup: cleanup.ok_or_else(|| CliError {
                    message: "--cleanup is required".to_owned(),
                })?,
                audio,
                guest_os,
                ssh_user,
                interactive_user,
            })
        }
        "publish" => match rest {
            [template_id] => Ok(Command::LabPublish {
                template_id: (*template_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "provision" => match rest {
            [version_id] => Ok(Command::LabProvision {
                version_id: (*version_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "provision-lease" => match rest {
            [lease_id] => Ok(Command::LabLeaseProvision {
                lease_id: (*lease_id).to_owned(),
                account_id: None,
            }),
            [lease_id, "--account", account_id] => Ok(Command::LabLeaseProvision {
                lease_id: (*lease_id).to_owned(),
                account_id: Some((*account_id).to_owned()),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "provisions" => match rest {
            [] => Ok(Command::LabProvisions),
            _ => Err(CliError { message: usage() }),
        },
        "leases" => parse_lab_leases(rest),
        "lease" => parse_lab_lease(rest),
        "release" => match rest {
            [lease_id] => Ok(Command::LabLeaseRelease {
                lease_id: (*lease_id).to_owned(),
                keep: false,
            }),
            [lease_id, "--keep"] => Ok(Command::LabLeaseRelease {
                lease_id: (*lease_id).to_owned(),
                keep: true,
            }),
            _ => Err(CliError { message: usage() }),
        },
        "extend" => match rest {
            [lease_id, "--seconds", seconds] => {
                let by_seconds = seconds.parse::<u32>().map_err(|_| CliError {
                    message: "--seconds must be a positive integer".to_owned(),
                })?;
                if by_seconds == 0 {
                    return Err(CliError {
                        message: "--seconds must be a positive integer".to_owned(),
                    });
                }
                Ok(Command::LabLeaseExtend {
                    lease_id: (*lease_id).to_owned(),
                    by_seconds,
                })
            }
            _ => Err(CliError { message: usage() }),
        },
        "sweep" => match rest {
            [] => Ok(Command::LabSweep),
            _ => Err(CliError { message: usage() }),
        },
        "artifacts" => parse_lab_artifacts(rest),
        "collect" => parse_lab_collect(rest),
        "put" => parse_lab_put(rest),
        "artifact-get" => match rest {
            [artifact_id, "--out", out] if !artifact_id.starts_with("--") => {
                Ok(Command::LabArtifactGet {
                    artifact_id: (*artifact_id).to_owned(),
                    out: (*out).to_owned(),
                })
            }
            _ => Err(CliError { message: usage() }),
        },
        _ => Err(CliError { message: usage() }),
    }
}

/// `lab leases [--project <id>] [--purpose <text>] [--purpose-prefix <text>]
/// [--state <state>[,<state>]]... [--owner <id>]`.
fn parse_lab_leases(rest: &[&str]) -> Result<Command, CliError> {
    let (mut project, mut purpose, mut purpose_prefix, mut owner) = (None, None, None, None);
    let mut states = Vec::new();
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().map(str::to_owned).ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--project" => project = Some(value("project")?),
            "--purpose" => purpose = Some(value("purpose")?),
            "--purpose-prefix" => purpose_prefix = Some(value("purpose-prefix")?),
            "--owner" => owner = Some(value("owner")?),
            "--state" => states.extend(
                value("state")?
                    .split(',')
                    .map(|state| state.trim().to_owned()),
            ),
            other => return Err(unknown_lab_flag(other)),
        }
    }
    Ok(Command::LabLeases {
        project,
        purpose,
        purpose_prefix,
        states,
        owner,
    })
}

/// `lab lease <template-version> --purpose <text> [--project <id>]
/// [--idempotency-key <key>]`.
fn parse_lab_lease(rest: &[&str]) -> Result<Command, CliError> {
    let (version_id, flags) = rest
        .split_first()
        .ok_or_else(|| CliError { message: usage() })?;
    if version_id.starts_with("--") {
        return Err(CliError { message: usage() });
    }
    let (mut purpose, mut project, mut idempotency_key) = (None, None, None);
    let mut flags = flags.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().map(str::to_owned).ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--purpose" => purpose = Some(value("purpose")?),
            "--project" => project = Some(value("project")?),
            "--idempotency-key" => idempotency_key = Some(value("idempotency-key")?),
            _ => return Err(CliError { message: usage() }),
        }
    }
    Ok(Command::LabLeaseCreate {
        version_id: (*version_id).to_owned(),
        purpose: purpose.ok_or_else(|| CliError { message: usage() })?,
        project,
        idempotency_key,
    })
}

/// `lab artifacts [--lease <id>] [--project <id>] [--cursor <id>] [--limit <n>]`.
fn parse_lab_artifacts(rest: &[&str]) -> Result<Command, CliError> {
    let (mut lease, mut project, mut cursor, mut limit) = (None, None, None, None);
    let mut flags = rest.iter().copied().peekable();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags
                .next_if(|value| !value.starts_with('-'))
                .map(str::to_owned)
                .ok_or_else(|| CliError {
                    message: format!("--{name} requires a value"),
                })
        };
        match flag {
            "--lease" => lease = Some(value("lease")?),
            "--project" => project = Some(value("project")?),
            "--cursor" => cursor = Some(value("cursor")?),
            "--limit" => {
                let raw = value("limit")?;
                limit = Some(raw.parse::<u32>().map_err(|_| CliError {
                    message: format!("--limit must be a number, not {raw:?}"),
                })?);
            }
            other => return Err(unknown_lab_flag(other)),
        }
    }
    Ok(Command::LabArtifacts {
        lease,
        project,
        cursor,
        limit,
    })
}

/// `lab collect <lease> <path>... [--wait] [--timeout <s>]`.
fn parse_lab_collect(rest: &[&str]) -> Result<Command, CliError> {
    let (lease_id, words) = rest
        .split_first()
        .ok_or_else(|| CliError { message: usage() })?;
    if lease_id.starts_with("--") {
        return Err(CliError { message: usage() });
    }
    let (mut paths, mut wait, mut timeout) = (Vec::new(), false, None);
    let mut words = words.iter().copied();
    while let Some(word) = words.next() {
        match word {
            "--wait" => wait = true,
            "--timeout" => timeout = Some(lab_number("timeout", words.next())?),
            other if other.starts_with("--") => return Err(unknown_lab_flag(other)),
            path => paths.push(path.to_owned()),
        }
    }
    if paths.is_empty() {
        return Err(CliError {
            message: "name at least one absolute guest path to collect".to_owned(),
        });
    }
    Ok(Command::LabCollect {
        lease_id: (*lease_id).to_owned(),
        paths,
        wait,
        timeout,
    })
}

/// `lab put <lease> <local-path> <guest-path> [--overwrite] [--wait] [--timeout <s>]`.
fn parse_lab_put(rest: &[&str]) -> Result<Command, CliError> {
    let (mut positionals, mut overwrite, mut wait, mut timeout) = (Vec::new(), false, false, None);
    let mut words = rest.iter().copied();
    while let Some(word) = words.next() {
        match word {
            "--overwrite" => overwrite = true,
            "--wait" => wait = true,
            "--timeout" => timeout = Some(lab_number("timeout", words.next())?),
            other if other.starts_with("--") => return Err(unknown_lab_flag(other)),
            word => positionals.push(word),
        }
    }
    let [lease_id, local_path, guest_path] = positionals.as_slice() else {
        return Err(CliError { message: usage() });
    };
    Ok(Command::LabPut {
        lease_id: (*lease_id).to_owned(),
        local_path: (*local_path).to_owned(),
        guest_path: (*guest_path).to_owned(),
        overwrite,
        wait,
        timeout,
    })
}

/// Validates a build secret name for use as a path segment: the short
/// name, with an optional `images/` prefix removed. The controller applies
/// the same rule; checking here keeps free text out of the URL.
fn image_secret_name(name: &str) -> Result<String, CliError> {
    let short = name.strip_prefix("images/").unwrap_or(name);
    let valid = !short.is_empty()
        && short.len() <= 128
        && !short.starts_with('.')
        && short
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid {
        Ok(short.to_owned())
    } else {
        Err(CliError {
            message: "a secret name uses letters, digits, '.', '_' and '-' (the images/ prefix is optional)"
                .to_owned(),
        })
    }
}

/// Parses one `fleetctl images` subcommand.
#[allow(clippy::too_many_lines)]
fn parse_images_command(verb: &str, rest: &[&str]) -> Result<Command, CliError> {
    match verb {
        "builds" => {
            let mut version_id = None;
            let mut limit = None;
            let mut cursor = None;
            let mut flags = rest.iter().copied();
            while let Some(flag) = flags.next() {
                let value = flags
                    .next()
                    .filter(|value| !value.is_empty() && !value.starts_with('-'))
                    .ok_or_else(|| CliError {
                        message: format!("{flag} requires a value"),
                    })?;
                match flag {
                    "--version" => version_id = Some(value.to_owned()),
                    "--cursor" => cursor = Some(value.to_owned()),
                    "--limit" => {
                        limit = Some(value.parse().map_err(|_| CliError {
                            message: "--limit must be a number".to_owned(),
                        })?);
                    }
                    _ => return Err(CliError { message: usage() }),
                }
            }
            Ok(Command::ImagesBuilds {
                version_id,
                limit,
                cursor,
            })
        }
        "build-show" => match rest {
            [id] => Ok(Command::ImagesBuildShow {
                build_id: (*id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },

        "recipes" => match rest {
            [] => Ok(Command::ImagesRecipes),
            _ => Err(CliError { message: usage() }),
        },
        "create" => match rest {
            [
                "--name",
                name,
                "--description",
                description,
                "--node",
                node,
                "--storage-pool",
                pool,
                "--source",
                source,
            ] => Ok(Command::ImagesCreate {
                name: (*name).to_owned(),
                description: (*description).to_owned(),
                node: (*node).to_owned(),
                storage_pool: (*pool).to_owned(),
                source: (*source).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "publish" => match rest {
            [recipe_id] => Ok(Command::ImagesPublish {
                recipe_id: (*recipe_id).to_owned(),
                allow_insecure_tls: false,
            }),
            [recipe_id, "--allow-insecure-tls"] => Ok(Command::ImagesPublish {
                recipe_id: (*recipe_id).to_owned(),
                allow_insecure_tls: true,
            }),
            _ => Err(CliError { message: usage() }),
        },
        "versions" => match rest {
            [recipe_id] => Ok(Command::ImagesVersions {
                recipe_id: (*recipe_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "addresses" => match rest {
            [] => Ok(Command::ImagesAddresses),
            _ => Err(CliError { message: usage() }),
        },
        "secret" => match rest {
            ["list"] => Ok(Command::ImagesSecretList),
            ["set", name] => Ok(Command::ImagesSecretSet {
                name: image_secret_name(name)?,
            }),
            ["rm", name] => Ok(Command::ImagesSecretRemove {
                name: image_secret_name(name)?,
            }),
            _ => Err(CliError { message: usage() }),
        },
        "address-clear" => match rest {
            [address] => {
                let parsed: std::net::Ipv4Addr = address.parse().map_err(|_| CliError {
                    message: "address-clear takes an IPv4 address".to_owned(),
                })?;
                Ok(Command::ImagesAddressClear {
                    address: parsed.to_string(),
                })
            }
            _ => Err(CliError { message: usage() }),
        },
        "promote" => match rest {
            [version_id] => Ok(Command::ImagesPromote {
                version_id: (*version_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "version" => match rest {
            [version_id] => Ok(Command::ImagesVersion {
                version_id: (*version_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "build" => {
            let mut version_id = None;
            let mut account_id = None;
            let mut wait = false;
            let mut timeout = None;
            let mut flags = rest.iter().copied();
            while let Some(flag) = flags.next() {
                match flag {
                    "--wait" => wait = true,
                    "--account" => {
                        let value = flags
                            .next()
                            .filter(|value| !value.is_empty() && !value.starts_with('-'))
                            .ok_or_else(|| CliError {
                                message: "--account requires an account id".to_owned(),
                            })?;
                        account_id = Some(value.to_owned());
                    }
                    "--timeout" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--timeout requires a value".to_owned(),
                        })?;
                        timeout = Some(value.parse().map_err(|_| CliError {
                            message: format!("--timeout must be a number, not {value:?}"),
                        })?);
                    }
                    other if version_id.is_none() && !other.starts_with('-') => {
                        version_id = Some((*other).to_owned());
                    }
                    other => {
                        return Err(CliError {
                            message: format!(
                                "unknown flag {other:?}; see the usage below\n\n{}",
                                usage()
                            ),
                        });
                    }
                }
            }
            Ok(Command::ImagesBuild {
                version_id: version_id.ok_or_else(|| CliError {
                    message: "a version id is required".to_owned(),
                })?,
                account_id,
                wait,
                timeout,
            })
        }
        _ => Err(CliError { message: usage() }),
    }
}

/// Parses one `fleetctl proxmox` subcommand.
#[allow(clippy::too_many_lines)]
fn parse_proxmox_command(verb: &str, rest: &[&str]) -> Result<Command, CliError> {
    match verb {
        "accounts" => match rest {
            [] => Ok(Command::ProxmoxAccounts),
            _ => Err(CliError { message: usage() }),
        },
        "create" => {
            let mut name = None;
            let mut host = None;
            let mut port = None;
            let mut token_id = None;
            let mut flags = rest.iter().copied();
            while let Some(flag) = flags.next() {
                match flag {
                    "--name" => {
                        name = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--name requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--host" => {
                        host = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--host requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--port" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--port requires a value".to_owned(),
                        })?;
                        port = Some(value.parse().map_err(|_| CliError {
                            message: format!("--port must be a number, not {value:?}"),
                        })?);
                    }
                    "--token-id" => {
                        token_id = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--token-id requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    other => {
                        return Err(CliError {
                            message: format!(
                                "unknown flag {other:?}; see the usage below\n\n{}",
                                usage()
                            ),
                        });
                    }
                }
            }
            Ok(Command::ProxmoxCreate {
                name: name.ok_or_else(|| CliError {
                    message: "--name is required".to_owned(),
                })?,
                host: host.ok_or_else(|| CliError {
                    message: "--host is required".to_owned(),
                })?,
                port,
                token_id: token_id.ok_or_else(|| CliError {
                    message: "--token-id is required".to_owned(),
                })?,
            })
        }
        "delete" => match rest {
            [account_id] => Ok(Command::ProxmoxDelete {
                account_id: (*account_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "observe" => match rest {
            [account_id] => Ok(Command::ProxmoxObserve {
                account_id: (*account_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "confirm" => match rest {
            [account_id, "--fingerprint", fingerprint] => Ok(Command::ProxmoxConfirm {
                account_id: (*account_id).to_owned(),
                fingerprint: (*fingerprint).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "discover" => match rest {
            [account_id] => Ok(Command::ProxmoxDiscover {
                account_id: (*account_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "nodes" => match rest {
            [account_id] => Ok(Command::ProxmoxNodes {
                account_id: (*account_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "guests" => match rest {
            [account_id] => Ok(Command::ProxmoxGuests {
                account_id: (*account_id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "observe-guest" => match rest {
            [account_id, vmid, "--machine", machine_id] => {
                let parsed = vmid.parse::<u32>().map_err(|_| CliError {
                    message: format!("the VMID must be a number, not {vmid:?}"),
                })?;
                Ok(Command::ProxmoxObserveGuest {
                    account_id: (*account_id).to_owned(),
                    vmid: parsed,
                    machine_id: (*machine_id).to_owned(),
                })
            }
            _ => Err(CliError { message: usage() }),
        },
        "destroy" => {
            let [account_id, node, vmid, flags @ ..] = rest else {
                return Err(CliError { message: "Usage: fleetctl proxmox destroy <account> <node> <vmid> [--purge] [--confirm-persistent] [--wait] [--timeout <s>]".to_owned() });
            };
            let vmid = vmid
                .parse::<u32>()
                .ok()
                .filter(|id| (100..=999_999_999).contains(id))
                .ok_or_else(|| CliError {
                    message: "the VMID must be an integer in 100..=999999999".to_owned(),
                })?;
            let mut wait = false;
            let mut purge = false;
            let mut confirm_persistent = false;
            let mut timeout = None;
            let mut flags = flags.iter().copied();
            while let Some(flag) = flags.next() {
                match flag {
                    "--wait" => wait = true,
                    "--purge" => purge = true,
                    "--confirm-persistent" => confirm_persistent = true,
                    "--timeout" => {
                        timeout = Some(
                            flags
                                .next()
                                .and_then(|value| value.parse().ok())
                                .ok_or_else(|| CliError {
                                    message: "--timeout requires a number".to_owned(),
                                })?,
                        );
                    }
                    _ => {
                        return Err(CliError {
                            message: format!("unrecognized destroy flag {flag:?}"),
                        });
                    }
                }
            }
            Ok(Command::ProxmoxDestructive {
                action: "destroy".to_owned(),
                account_id: (*account_id).to_owned(),
                node: (*node).to_owned(),
                vmid,
                params: Some(if confirm_persistent {
                    serde_json::json!({"purge": purge, "confirmPersistent": true}).to_string()
                } else {
                    serde_json::json!({"purge": purge}).to_string()
                }),
                wait,
                timeout,
            })
        }
        "snapshot" | "snapshot-revert" | "snapshot-delete" | "clone" | "template"
        | "task-cancel" | "config" => {
            let mut account_id = None;
            let mut node = None;
            let mut vmid = None;
            let mut wait = false;
            let mut timeout = None;
            let mut flags = rest.iter().copied();
            while let Some(flag) = flags.next() {
                match flag {
                    "--account" => {
                        account_id = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--account requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--node" => {
                        node = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--node requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--vmid" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--vmid requires a value".to_owned(),
                        })?;
                        vmid = Some(value.parse().map_err(|_| CliError {
                            message: format!("--vmid must be a number, not {value:?}"),
                        })?);
                    }
                    "--wait" => wait = true,
                    "--timeout" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--timeout requires a value".to_owned(),
                        })?;
                        timeout = Some(value.parse().map_err(|_| CliError {
                            message: format!("--timeout must be a number, not {value:?}"),
                        })?);
                    }
                    other => {
                        return Err(CliError {
                            message: format!(
                                "unknown flag {other:?}; see the usage below\n\n{}",
                                usage()
                            ),
                        });
                    }
                }
            }
            // The action's parameters arrive as JSON on standard input at
            // request time; the CLI never puts them in argv.
            Ok(Command::ProxmoxDestructive {
                action: verb.to_owned(),
                account_id: account_id.ok_or_else(|| CliError {
                    message: "--account is required".to_owned(),
                })?,
                node: node.ok_or_else(|| CliError {
                    message: "--node is required".to_owned(),
                })?,
                vmid: vmid.ok_or_else(|| CliError {
                    message: "--vmid is required".to_owned(),
                })?,
                params: None,
                wait,
                timeout,
            })
        }
        "start" | "stop" | "shutdown" | "reboot" => {
            let mut account_id = None;
            let mut node = None;
            let mut vmid = None;
            let mut wait = false;
            let mut timeout = None;
            let mut flags = rest.iter().copied();
            while let Some(flag) = flags.next() {
                match flag {
                    "--account" => {
                        account_id = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--account requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--node" => {
                        node = Some(
                            flags
                                .next()
                                .ok_or_else(|| CliError {
                                    message: "--node requires a value".to_owned(),
                                })?
                                .to_owned(),
                        );
                    }
                    "--vmid" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--vmid requires a value".to_owned(),
                        })?;
                        vmid = Some(value.parse().map_err(|_| CliError {
                            message: format!("--vmid must be a number, not {value:?}"),
                        })?);
                    }
                    "--wait" => wait = true,
                    "--timeout" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--timeout requires a value".to_owned(),
                        })?;
                        timeout = Some(value.parse().map_err(|_| CliError {
                            message: format!("--timeout must be a number, not {value:?}"),
                        })?);
                    }
                    other => {
                        return Err(CliError {
                            message: format!(
                                "unknown flag {other:?}; see the usage below\n\n{}",
                                usage()
                            ),
                        });
                    }
                }
            }
            Ok(Command::ProxmoxLifecycle {
                action: verb.to_owned(),
                account_id: account_id.ok_or_else(|| CliError {
                    message: "--account is required".to_owned(),
                })?,
                node: node.ok_or_else(|| CliError {
                    message: "--node is required".to_owned(),
                })?,
                vmid: vmid.ok_or_else(|| CliError {
                    message: "--vmid is required".to_owned(),
                })?,
                wait,
                timeout,
            })
        }
        _ => Err(CliError { message: usage() }),
    }
}

fn parse_skills_catalog(rest: &[&str]) -> Result<Command, CliError> {
    let usage_error = || {
        CliError { message: "skills catalog syntax: list | get <id> | create --content-json <json> | update <id> --content-json <json> | publish <id> | versions <id> | plan --request-json <json> | rollout --request-json <json>".to_owned() }
    };
    match rest {
        ["list"] => Ok(Command::SkillsCatalog {
            action: "list".to_owned(),
            id: None,
            content: None,
        }),
        ["get" | "publish" | "versions", id] => Ok(Command::SkillsCatalog {
            action: rest[0].to_owned(),
            id: Some((*id).to_owned()),
            content: None,
        }),
        ["create", "--content-json", json] => {
            let content = serde_json::from_str(json).map_err(|e| CliError {
                message: format!("--content-json must be valid JSON: {e}"),
            })?;
            Ok(Command::SkillsCatalog {
                action: "create".to_owned(),
                id: None,
                content: Some(content),
            })
        }
        ["update", id, "--content-json", json] => {
            let content = serde_json::from_str(json).map_err(|e| CliError {
                message: format!("--content-json must be valid JSON: {e}"),
            })?;
            Ok(Command::SkillsCatalog {
                action: "update".to_owned(),
                id: Some((*id).to_owned()),
                content: Some(content),
            })
        }
        ["plan" | "rollout", "--request-json", json] => {
            let content = serde_json::from_str(json).map_err(|e| CliError {
                message: format!("--request-json must be valid JSON: {e}"),
            })?;
            Ok(Command::SkillsCatalog {
                action: format!("rollout-{}", rest[0]),
                id: None,
                content: Some(content),
            })
        }
        _ => Err(usage_error()),
    }
}

/// The usage lines for one command: those of `words`' group and verb, the
/// group's lines when the verb has none, the whole usage otherwise. `None`
/// unless `--help`/`-h` appears among the command's own arguments.
fn help_text(words: &[&str]) -> Option<String> {
    let (group, args) = words.split_first()?;
    // Everything after `--` belongs to a remote command (`lab exec ... -- ls -h`).
    let own = args.split(|word| *word == "--").next().unwrap_or(&[]);
    if !own.iter().any(|word| matches!(*word, "--help" | "-h")) {
        return None;
    }
    let full = usage();
    let word_at = |line: &str, index: usize| -> Vec<String> {
        line.split_whitespace()
            .nth(index)
            .map(|word| word.split('|').map(str::to_owned).collect())
            .unwrap_or_default()
    };
    let in_group: Vec<&str> = full
        .lines()
        .filter(|line| line.starts_with("  "))
        .filter(|line| word_at(line, 0).iter().any(|word| word == group))
        .collect();
    if in_group.is_empty() {
        // An unknown command group is the ordinary unknown-command error.
        return None;
    }
    // Narrow by each leading word that names a verb (`lab pool create`),
    // stopping at the first that matches no usage line (an id, a flag).
    let mut shown = in_group;
    for (depth, word) in args.iter().enumerate() {
        if word.starts_with('-') {
            break;
        }
        let narrowed: Vec<&str> = shown
            .iter()
            .copied()
            .filter(|line| {
                word_at(line, depth + 1).iter().any(|name| {
                    name == word
                        // `lab create` is also the deprecated alias of `lab template-create`.
                        || (depth == 0
                            && *group == "lab"
                            && *word == "create"
                            && name == "template-create")
                })
            })
            .collect();
        if narrowed.is_empty() {
            break;
        }
        shown = narrowed;
    }
    shown.dedup();
    Some(format!("Usage:\n{}", shown.join("\n")))
}

/// Verbs whose id positional sits at the given word index, so a leading
/// `-` there is a mistyped flag, never an id.
const ID_POSITIONALS: &[(&str, &[&str], usize)] = &[
    ("operations", &["get", "cancel"], 2),
    (
        "machines",
        &[
            "get",
            "link-guest",
            "unlink-guest",
            "install-node",
            "remove",
        ],
        2,
    ),
    ("nodes", &["revoke"], 2),
    (
        "projects",
        &[
            "get",
            "update",
            "delete",
            "discover",
            "record",
            "ready",
            "clone",
            "pull",
            "status",
            "write-config",
        ],
        2,
    ),
    (
        "proxmox",
        &[
            "delete",
            "observe",
            "confirm",
            "discover",
            "nodes",
            "privileges",
            "guests",
            "tasks",
            "observe-guest",
        ],
        2,
    ),
    (
        "images",
        &[
            "build-show",
            "publish",
            "versions",
            "build",
            "version",
            "promote",
            "address-clear",
        ],
        2,
    ),
    ("desired", &["fetch", "activate", "rollback"], 2),
    (
        "lab",
        &[
            "status",
            "exec",
            "destroy",
            "cleanup-retry",
            "publish",
            "provision",
            "provision-lease",
            "release",
            "extend",
            "lease",
            "collect",
            "put",
            "artifact-get",
        ],
        2,
    ),
    ("lab", &["pool"], 3),
];

/// Refuses an id positional that starts with `-`: an unknown flag is a
/// usage error, never a request for an id like `--bogus`.
fn reject_flag_as_id(words: &[&str]) -> Result<(), CliError> {
    let [group, verb, ..] = words else {
        return Ok(());
    };
    for (name, verbs, index) in ID_POSITIONALS {
        if name != group || !verbs.contains(verb) {
            continue;
        }
        // `lab pool list`/`create` take no id.
        if *index == 3 && !matches!(words.get(2), Some(&("show" | "delete" | "fill" | "drain"))) {
            continue;
        }
        if let Some(word) = words.get(*index)
            && word.starts_with('-')
        {
            return Err(unknown_lab_flag(word));
        }
    }
    Ok(())
}

fn usage() -> String {
    format!(
        "Usage: fleetctl [--url <controller>] [--socket <path>] [--output json|text] <command>\n\nCommands:\n  status\n  system\n  system ssh-public-key [--output json|text] (prints the controller's SSH public key line: the key a machine adds to authorized_keys so the controller can reach it)\n  events [--output json|text]\n  operations list [--limit <n>]\n  operations get <id>\n  operations cancel <id>\n  audit list [--actor <id>] [--action <id>] [--resource <id>] [--outcome <id>] [--from <epoch-ms>] [--to <epoch-ms>] [--cursor <seq>] [--limit <n>] [--output json|text]\n  machines list [--tag <tag>] [--group <group>] [--capability <ns:name>] [--status <state>] [--cursor <id>] [--limit <n>]\n  machines get <id>\n  machines link-guest <id> --account <account-id> --kind qemu|lxc --vmid <vmid>\n  machines unlink-guest <id>\n  machines onboard create --user <user> --host <host> [--port <n>] [--name <name>] [--description <text>] [--tag <tag>]... [--group <group>]... --auth agent|identity-file [--identity <path>]\n  machines onboard list [--limit <n>]\n  machines onboard get <draft-id>\n  machines onboard test <draft-id> [--wait] [--timeout <seconds>]\n  machines onboard discover <draft-id> [--wait] [--timeout <seconds>]\n  machines onboard confirm <draft-id> --fingerprint <SHA256:...>\n  machines onboard add <draft-id>\n  machines onboard cancel <draft-id>\n  projects list [--remote-prefix <p>] [--name-substring <s>] [--limit <n>]\n  projects get <id>\n  projects create --remote <url> --name <name> [--description <text>]\n  projects update <id> --name <name> [--description <text>]\n  projects delete <id>\n  projects discover <id> <machine-id> --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--wait] [--timeout <s>]\n  projects record <id> <machine-id> (the discovery result is read from stdin)\n  projects ready <id> <machine-id> --root <path> [--dry-run] --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--wait] [--timeout <s>]\n  projects clone <id> <machine-id> --root <path> [--branch <name>] --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--wait] [--timeout <s>]\n  projects pull <id> <machine-id> --root <path> --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--wait] [--timeout <s>]\n  projects status <id> <machine-id> --root <path> --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--wait] [--timeout <s>]\n  projects write-config <id> <machine-id> --root <path> --file <name> --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--wait] [--timeout <s>] (contents from stdin)\n  skills list <machine-id>\n  skills matrix\n  plan <machine-id>\n  apply-plan <machine-id> --plan-id <id> [--approve <order>:<kind>]... --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--wait] [--timeout <s>]\n  desired status\n  desired source [set <remote> [--credential <ref>]]\n  desired source credential (the Git token or private key is read from stdin; prints the reference)\n  desired history\n  desired settings [set [--auto-activate true|false] [--change-mode direct|pull-request]]\n  desired fetch <commit-sha> [--wait] [--timeout <s>]\n  desired activate|rollback <commit-sha> <content-digest> [--wait] [--timeout <s>]\n  desired resources [--kind <kind>] [--cursor <id>] [--limit <n>]\n{registry_usage}\n  skills catalog list|get <id>|create --content-json <json>|update <id> --content-json <json>|publish <id>|versions <id>|plan --request-json <json>|rollout --request-json <json>\n  skills probe <machine-id> --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--skills-root <path>] [--artifact-url <url> --artifact-sha256 <digest>] [--wait] [--timeout <s>]\n  skills deploy <machine-id> --skill <id> --agent <id>... --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--skills-root <path>] [--dry-run] [--wait] [--timeout <s>]\n  skills undeploy <machine-id> --skill <id> --agent <id>... --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--skills-root <path>] [--dry-run] [--wait] [--timeout <s>]\n  skills install <machine-id> --reference <ref> [--local|--git] [--name <name>] [--sync|--sync-preset <ref>] --endpoint <endpoint-id> --auth agent|identity-file [--wait] [--timeout <s>]\n  skills update|check <machine-id> [--reference <ref>] --endpoint <endpoint-id> --auth agent|identity-file [--wait] [--timeout <s>] (omitting --reference means --all)\n  skills remove <machine-id> --reference <ref>|--reference-batch <ref>... --yes [--dry-run] --endpoint <endpoint-id> --auth agent|identity-file [--wait] [--timeout <s>]\n  skills adopt <machine-id> --path <path> [--path-batch <path>]... [--source-url <url>] [--git-subpath <path>] [--dry-run] --endpoint <endpoint-id> --auth agent|identity-file\n  skills set-source <machine-id> --reference <ref> --source-url <url> [--path <subpath>] [--branch <branch>] [--force] --endpoint <endpoint-id> --auth agent|identity-file\n  skills preset-create <machine-id> --reference <name> [--description <text>] [--icon <id>] --endpoint <endpoint-id> --auth agent|identity-file\n  skills preset-update <machine-id> --reference <preset> (--name <name>|--description <text>|--icon <id>) --endpoint <endpoint-id> --auth agent|identity-file\n  skills preset-delete <machine-id> --reference <preset> --yes [--dry-run] --endpoint <endpoint-id> --auth agent|identity-file\n  skills preset-add-skill|preset-remove-skill <machine-id> --reference <preset> --path <skill> --endpoint <endpoint-id> --auth agent|identity-file\n  skills preset-deploy|preset-undeploy <machine-id> --reference <preset> [--agent <id>]... [--dry-run] --endpoint <endpoint-id> --auth agent|identity-file\n  frogenv status|setup|login|request|sync <machine-id> --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--wait] [--timeout <s>]\n  frogenv run <machine-id> --root <path> --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--wait] [--timeout <s>] -- <command> [args...]\n  mise inventory|status <machine-id> --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--wait] [--timeout <s>]\n  mise install <machine-id> --tool <name> --version <pin> --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--wait] [--timeout <s>]\n  mise exec <machine-id> --root <path> --endpoint <endpoint-id> --auth agent|identity-file [--wait] [--timeout <s>] -- <command> [args...]\n  apply <machine-id> --plan-id <id> --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--wait] [--timeout <s>] (the plan JSON is read from stdin)\n  tailnet status\n  tailnet configure --client-id <id> (the client secret is read from stdin)\n  tailnet clear\n  tailnet devices [--limit <n>]\n  tailnet import <node-id> --user <user> [--port <n>]\n  accounts list [--kind coolify|cloudflare] [--limit <n>] [--cursor <id>] [--output json|text]\n  accounts get <account-id>\n  accounts create --kind coolify|cloudflare --label <label> [--base-url <url>] [--account-id <cloudflare-account-id>] [--notes <text>] (the token is read from stdin)\n  accounts update <account-id> [--label <label>] [--base-url <url>] [--account-id <id>] [--notes <text>] [--rotate-token] (with --rotate-token the new token is read from stdin)\n  accounts delete <account-id>\n  accounts probe <account-id>\n  services list [--source coolify|docker] [--machine <machine-id>] [--query <text>] [--limit <n>] [--cursor <id>] [--output json|text]\n  services get <service-id> [--output json|text]\n  services start|stop|restart|redeploy <service-id> [--reason <text>] [--idempotency-key <key>] [--wait-approval[=<duration>]] (files a brokered Coolify action request; stop is approve, the rest run at once; redeploy is for applications; with --wait-approval the answer is {{outcome, request, result}}, exit 0 executed, 2 still_pending, 1 otherwise)\n  services templates [--output json|text] (the built-in site templates, each pinned by version and digest)\n  services deploy --template <id> --account <account-id> --server <uuid|name> --project <uuid|name> --environment <name> --domain <host> [--repo <https url> --branch <name>] [--name <name>] [--destination <uuid>] [--dns --dns-target <address|host> [--dns-type A|AAAA|CNAME] [--dns-account <id|label>]] [--reason <text>] [--idempotency-key <key>] [--wait-approval[=<duration>]] (files an approve-class request that creates the Coolify resource, sets the domain, and starts the first deployment; Git templates need a public https repository and a branch; after a success it prints the `fleetctl registry set` patch; --dns also files a Cloudflare DNS request for the domain)\n  services logs <service-id> [--deployment <uuid>] [--lines <n>] (a bounded, redacted deployment log tail; needs a Coolify token with read:sensitive and external_account.config)\n  services settings <service-id> [--output json|text] (environment variable names and flags, never values; an application's domains and health check)\n  services env list <service-id> [--output json|text]\n  services env set <service-id> (--stdin|--file <path>) [--key <name>] [--preview] [--buildtime|--no-buildtime] [--runtime|--no-runtime] [--multiline|--no-multiline] [--literal|--no-literal] [--shown-once|--no-shown-once] [--redeploy] [--reason <text>] [--idempotency-key <key>] [--wait-approval[=<duration>]] (values are read from stdin or a file, never from arguments: with --key the whole input is that variable's value, otherwise KEY=VALUE lines; files an approve-class request that shows names and flags only)\n  services env unset <service-id> <name>... [--preview] [--redeploy] [--reason <text>] [--idempotency-key <key>] [--wait-approval[=<duration>]]\n  services domains set <service-id> (<url>...|--clear) [--redeploy] [--reason <text>] [--idempotency-key <key>] [--wait-approval[=<duration>]] (applications only; files a request with a before/after preview)\n  services health set <service-id> [--enabled|--disabled] [--path <p>] [--port <n>] [--host <h>] [--method GET|HEAD|POST|OPTIONS] [--scheme http|https] [--return-code <n>] [--response-text <t>] [--interval <s>] [--timeout <s>] [--retries <n>] [--start-period <s>] [--redeploy] [--reason <text>] [--idempotency-key <key>] [--wait-approval[=<duration>]] (applications only)\n  requests list [--state pending|approved|denied|expired|executing|succeeded|failed] [--limit <n>] [--output json|text]\n  requests get <request-id> [--wait[=<duration>]] [--output json|text] (a wait is 1s to 1h, default 5m; the answer is {{outcome: executed|denied|expired|failed|still_pending, request}}; exit 0 executed, 2 still_pending, 1 otherwise)\n  requests approve <request-id>\n  requests deny <request-id> [--note <text>]\n  dns zones [--account <id|label>] [--output json|text]\n  dns records <fqdn> [--type A|AAAA|CNAME|TXT|MX|...] [--account <id|label>] [--output json|text]\n  dns observations <fqdn> [--output json|text] (the records last read through Cloudflare, without calling it)\n  dns set <fqdn> --type A|AAAA|CNAME|TXT|MX --content <value> [--ttl <1|60..86400>] [--proxied|--no-proxied] [--priority <n>] [--replaces <existing-value>|--add] [--account <id|label>] [--reason <text>] [--idempotency-key <key>] [--wait-approval[=<duration>]] (files an action request with a preview; the default risk class is approve; with --wait-approval the answer is {{outcome, request, result}}, exit 0 executed, 2 still_pending, 1 otherwise)\n  dns delete <fqdn> --type <type> --content <value> [--priority <n>] [--account <id|label>] [--reason <text>] [--idempotency-key <key>] [--wait-approval[=<duration>]]\n  hardware list [--account <account-id>] [--limit <n>] [--cursor <device-id>] [--output json|text] (the USB devices Fleet inventoried, each with its status and, when unsupported, its reason; reads Fleet's own records, so it is as fresh as the last refresh and says when that is stale; needs hardware.read)\n  hardware refresh --account <account-id> [--output json|text] (reads the account's USB mappings, nodes, guest configs and token permissions from Proxmox and records each device's status; an audited mutation of Fleet's records that changes nothing on Proxmox; needs hardware.refresh)\n  hardware override-release <reservation-id> --confirm-unverified [--output json|text] (frees a reservation stuck in attach_unknown, detach_failed or detaching without Fleet verifying the guest, so the device may still be attached; the elevated, audited override for an operator who has checked the guest, it changes only Fleet's record and never calls Proxmox; the flag is required; needs hardware.override-release, which no Lab credential has)\n  proxmox accounts\n  proxmox create --name <name> --host <host> [--port <n>] --token-id <id> (the token secret is read from stdin)\n  proxmox delete <account-id>\n  proxmox observe <account-id>\n  proxmox confirm <account-id> --fingerprint <SHA256>\n  proxmox discover <account-id>\n  proxmox nodes <account-id>\n  proxmox privileges <account-id> [--output json|text]\n  proxmox console --account <account-id> --node <node> --vmid <vmid> [--output json|text] (opens a console session for a QEMU guest and prints a one-time browser URL for its screen; needs proxmox.console)\n  proxmox guests <account-id>\n  proxmox tasks <account-id> [--node <node>] [--vmid <vmid>] [--status running|ok|error|unknown] [--cursor <upid>] [--limit <n>] [--output json|text]\n  proxmox observe-guest <account-id> <vmid> --machine <machine-id>\n  proxmox start|stop|shutdown|reboot --account <account-id> --node <node> --vmid <vmid> [--wait] [--timeout <s>]\n  proxmox destroy <account> <node> <vmid> [--purge] [--confirm-persistent] [--wait] [--timeout <s>]\n  proxmox snapshot|snapshot-revert|snapshot-delete|clone|template|task-cancel|config --account <account-id> --node <node> --vmid <vmid> [--wait] [--timeout <s>] (the action parameters are read as JSON from stdin)\n  images builds [--version <id>] [--limit <n>] [--cursor <id>]\n  images build-show <id>\n  images recipes\n  images create --name <name> --description <text> --node <node> --storage-pool <pool> --source iso|clone (the recipe content is read as JSON from stdin)\n  images publish <recipe-id> [--allow-insecure-tls]\n  images versions <recipe-id>\n  images secret set <name> (the secret value is read from stdin, minus one trailing newline; writes images/<name>, never echoed)\n  images secret list\n  images secret rm <name>\n  images addresses\n  images address-clear <ipv4>\n  images build <version-id> [--account <account-id>] [--wait] [--timeout <s>]\n  images version <version-id>\n  images promote <version-id>\n  lab templates\n  lab create <template-version-id> --purpose <text> [--project <id>] [--account <id>] [--idempotency-key <key>] [--wait] [--timeout <s>]\n  lab status <lease-id>\n  lab exec <lease-id> [--session service|interactive] [--timeout <s>] [--wait] [--script] -- <command> [args...] (with --script: exactly one word, the script text, sent untouched)\n  lab exec <lease-id> --detach [--session service|interactive] [--timeout <s>] [--idempotency-key <key>] [--script] -- <command> [args...] (with --script: exactly one word)\n  lab exec-status <handle> [--wait] [--timeout <s>]\n  lab hardware attach <lease-id> <mapping> [--output json|text] (attaches a USB device the lease reserved up front to its running guest; the write is read back before the answer, and an attach PVE would leave pending until the guest restarts is refused, never reported as attached; only the lease's holder or an administrator, only a ready lease)\n  lab hardware detach <lease-id> <mapping> [--release] [--output json|text] (detaches the device from the running guest; the lease keeps it reserved until the lease is released unless --release gives it up after the read-back; a removal PVE leaves pending answers detach_pending and exits 2, the device is still attached)\n  lab destroy <lease-id> [--keep] [--wait] [--timeout <s>]\n  lab cleanup-retry <lease-id> [--wait] [--timeout <s>]\n  lab pool list\n  lab pool show <pool-id>\n  lab pool create --template-version <version-id> --account <account-id> --baseline <snapshot> --size <n>\n  lab pool delete <pool-id>\n  lab pool fill <pool-id> --vmid <vmid>... [--wait] [--timeout <s>]\n  lab pool drain <pool-id> --vmid <vmid>...|--all\n  lab template-create --name <name> --description <text> --image-version <version-id> --cores <n> --memory <mib> --disk <gib> --probe guest_agent|ssh_exec|project_ready --readiness-deadline <s> --ttl <s> --cleanup destroy|revert|keep [--audio ich9-intel-hda|intel-hda|AC97] [--guest-os linux|windows] [--ssh-user <account>] [--interactive-user <local-account>]\n  lab publish <template-id>\n  lab provision <template-version-id>\n  lab provision-lease <lease-id> [--account <account-id>]\n  lab artifacts [--lease <lease-id>] [--project <id>] [--cursor <id>] [--limit <n>]\n  lab collect <lease-id> <absolute-guest-path>... [--wait] [--timeout <s>]\n  lab put <lease-id> <local-path> <absolute-guest-path> [--overwrite] [--wait] [--timeout <s>]\n  lab artifact-get <artifact-id> --out <file>\n  lab provisions\n  lab leases [--project <id>] [--purpose <text>] [--purpose-prefix <text>] [--state <state>[,<state>]]... [--owner <id>]\n  lab lease <template-version-id> --purpose <text> [--project <id>] [--idempotency-key <key>]\n  lab release <lease-id> [--keep]\n  lab extend <lease-id> --seconds <n>\n  lab sweep\n  credentials issue --owner <label> --ttl <seconds> [--template <id>]... [--version <id>]... [--label <text>] (the token is printed once; use it as FLEET_TOKEN)\n  credentials list\n  credentials revoke <credential-id>\n  images version <version-id>\n  images promote <version-id>\n  machines exec <machine-id> [--endpoint <endpoint-id>] [--auth agent|identity-file|secret [--identity <path>] [--credential <ref>]] [--os linux|windows] [--timeout <s>] [--idempotency-key <key>] [--no-wait] [--script] -- <command> [args...] (runs on the machine through the controller with the endpoint's stored credential; waits and exits with the command's exit code; with --script: exactly one word, the script text, sent untouched)\n  machines put <machine-id> <local-path> <absolute-guest-path> [--overwrite] [--endpoint <endpoint-id>] [--auth ...] [--os linux|windows] [--no-wait] [--timeout <s>]\n  machines collect <machine-id> <absolute-guest-path>... [--endpoint <endpoint-id>] [--auth ...] [--os linux|windows] [--no-wait] [--timeout <s>]\n  machines terminal <machine-id> [--endpoint <endpoint-id>] [--auth agent|identity-file|secret [--identity <path>] [--credential <ref>]] (an interactive shell on the machine in this terminal, through the controller with the endpoint's stored credential; needs machines.terminal; the shell's exit status is the exit code)\n  machines files <machine-id> [--limit <n>]\n  machines file-get <file-id> --out <file>\n  machines endpoint-auth get|clear <machine-id> <endpoint-id>\n  machines endpoint-auth set <machine-id> <endpoint-id> --auth agent|identity-file|secret [--identity <path>] [--credential <ref>]\n  machines endpoint-os clear <machine-id> <endpoint-id> (forgets the guest OS recorded on the SSH endpoint, so --os chooses again and the next inventory detects it; needs machine.update)\n  machines ssh-key store (the SSH private key is read from stdin; prints the reference to use as --credential)\n  machines product-key store (the Windows product key is read from stdin; prints the reference to use as --activate-key)\n  machines persistent list (the persistent guests Fleet keeps: created by Fleet or registered)\n  machines persistent register --account <account-id> --vmid <n> [--machine <machine-id>] [--yes] (shows the review and asks for confirmation unless --yes; keeps an existing VM as persistent: reviewed, audited, changes nothing on the guest; Lab never selects it; the VM must not be a template, an image artifact, a Lab clone or a pool member, and must carry no fixture or Lab tag)\n  machines persistent unregister --account <account-id> --vmid <n> [--yes] (drops the marker of a registered VM; the VM is left as it is)\n  machines usb attach <machine-id> --mapping <id> [--yes] [--review-only] [--output json|text] (reviews, then attaches a USB device to the persistent machine's guest and reserves it for the machine until it is detached; the guest must carry a ready persistent marker, not be a Lab clone, template or pool member; a stopped guest applies at once, a running guest by hotplug, and an attach PVE would leave pending until a restart is refused and never reported as attached; the device is held by one owner, so a device a lease or another machine holds fails with hardware_busy and nothing is queued; needs machines.usb.attach, which no Lab credential has)\n  machines usb detach <machine-id> --mapping <id> [--yes] [--review-only] [--output json|text] (reviews, then detaches the device from the guest and releases the machine's reservation after the read-back confirmed it is gone; deletes only the entry Fleet wrote; a removal PVE leaves pending answers detach_pending and exits 2, the device is still attached and still reserved; the machine, its marker and its guest cannot be deleted, unregistered, destroyed or reverted while it holds a device; needs machines.usb.detach, which no Lab credential has)\n  machines abandon --account <account-id> --vmid <n> (drops the persistent marker of a creation that never completed; a created machine is destroyed instead)\n  machines create --account <account-id> (--image-version <version-id> | --iso <storage:iso/file.iso> [--answer-iso <storage:iso/file.iso> | --generate-answer nocloud|autounattend [--drivers-iso <storage:iso/virtio-win.iso>] [--windows-edition <name>]] [--efi] [--tpm]) --name <name> [--vmid <n>] [--node <node>] [--storage <storage>] [--cores <n>] [--memory <mib>] [--disk <gib>] [--bridge <bridge>] [--audio <device>] [--tag <tag>]... [--description <text>] [--no-onboot] [--no-protection] [--os linux|windows] [--bootstrap-user <user>] [--bootstrap-port <n>] [--bootstrap-auth agent|identity-file|secret [--bootstrap-identity <path>] [--bootstrap-credential <ref>]] [--pin-fingerprint <SHA256:...>] [--credential generate|<ref> | --public-key <line>] [--login-user <user>] [--admin-password none|store|discard] [--activate-key <product-key-ref> | --activate-kms <host>] [--timeout <s>] [--review-only] [--no-wait] [--idempotency-key <key>] [--request --purpose <why> [--wait-approval[=<duration>]]] (a permanent, Fleet-managed VM from a promoted image (clones it) or from an ISO with an unattended install (needs --node, --storage and --disk; --generate-answer builds the answer media, uploads it and deletes it afterwards: nocloud for an Ubuntu Server autoinstall seed, autounattend for Windows 11 (UEFI, TPM, virtio drivers from --drivers-iso); an operator-supplied --answer-iso must power the guest off when it is done; creates it with the media attached, waits for the install, detaches the media), applies the reviewed settings, starts it, registers and links the machine, gives it its own SSH key and removes the image's key; waits and prints the result; with --request a caller that may ask but not provision files an action request instead, a person approves it (or operator-set bounds do), the same executor then creates the machine and records you as its owner and the purpose; with --wait-approval the answer is {{outcome, request, result}}, exit 0 executed, 2 still_pending, 1 otherwise)\n  node install [--name <name>] [--tag <tag>]... [--timeout <s>] [--output json|text] (run ON a Windows machine, as the account its coding agents use, without elevation: registers the machine, enrolls fleetd and starts it in the background now and at logon; run it again to update)\n  node status [--output json|text] (what runs on this machine and what the controller sees)\n  node uninstall [--output json|text] (stops the node, removes its logon entry and state, and revokes its identity)\n  machines join [--host <address>] [--port <n>] [--user <login>] [--name <name>] [--host-key-file <path>] [--agents <id,...>] [--no-skills] [--resume] [--admin-key-installed] [--timeout <s>] [--output json|text] (run ON the machine being added, as the account its coding agents use: installs the controller's public key in this account's authorized_keys, checks the SSH server, onboards the machine at its tailnet address (`tailscale ip -4` unless --host) after comparing the host key the controller sees with this machine's own key file, then deploys the built-in fleet skill to the installed agents; never runs anything elevated: a Windows administrator or missing elevated setup is refused with the commands to run; --resume continues with a machine already enrolled at this address)\n  machines remove <machine-id> [--uninstall --endpoint <endpoint-id> [--auth agent|identity-file|secret [--identity <path>] [--credential <ref>]]] [--yes] [--review-only] [--output json|text] (reviews, then removes the machine from Fleet: its record, endpoints, facts, node identity, recorded skill installs and the pinned host keys of hosts no other machine uses; the audit trail and finished operations stay; refused while a Lab lease, a persistent marker, a USB reservation or an unfinished operation holds the machine, and the review says what to do; without --uninstall nothing on the machine is touched, with it the controller runs the fleetd uninstall over the endpoint first and a failed uninstall leaves the machine; needs machine.delete, which no Lab credential has)\n  nodes revoke <machine-id> [--yes] [--output json|text] (revokes the machine's node identity with every credential and session; the machine stays, and fleetd cannot connect until it is enrolled again; needs node.revoke)\n  machines install-node <machine-id> --endpoint <endpoint-id> --auth agent|identity-file [--identity <path>] [--artifact-url <url> --artifact-sha256 <digest>] [--controller-url <url>] [--install-timeout <s>] [--connect-timeout <s>] [--wait] [--timeout <s>]\n\nSet FLEET_TOKEN to a delegated credential token to act as that credential; the token is never printed.\n\nThe controller URL is the first of: `--url`, the FLEET_URL environment variable, `url` in the config file ($XDG_CONFIG_HOME/fleet/config.toml or ~/.config/fleet/config.toml; %APPDATA%\\fleet\\config.toml on Windows), and the default {DEFAULT_URL}. `system` reports which one was used as client.urlSource.\n\n`status` prefers the node's local socket (default {DEFAULT_SOCKET}); only an explicit `--url` sends it to the controller instead (FLEET_URL and the config file do not). `events` uses the selected listener's configured caller resolver; in identity mode, point the controller URL at the authenticated Tailscale Serve endpoint.",
        registry_usage = registry::usage_block()
    )
}

/// Parses one `machines onboard` subcommand.
fn parse_onboard_command(verb: &str, rest: &[&str]) -> Result<Command, CliError> {
    match verb {
        "create" => parse_onboard_create(rest),
        "list" => {
            let mut limit = None;
            let mut flags = rest.iter().copied();
            while let Some(flag) = flags.next() {
                match flag {
                    "--limit" => {
                        let value = flags.next().ok_or_else(|| CliError {
                            message: "--limit requires a value".to_owned(),
                        })?;
                        limit = Some(value.parse().map_err(|_| CliError {
                            message: format!("--limit must be a number, not {value:?}"),
                        })?);
                    }
                    other => {
                        return Err(CliError {
                            message: format!(
                                "unknown flag {other:?}; see the usage below\n\n{}",
                                usage()
                            ),
                        });
                    }
                }
            }
            Ok(Command::MachinesOnboardList { limit })
        }
        "get" => match rest {
            [id] => Ok(Command::MachinesOnboardGet {
                id: (*id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "test" => match rest {
            [id, flags @ ..] => parse_onboard_stage(id, flags, false),
            _ => Err(CliError { message: usage() }),
        },
        "discover" => match rest {
            [id, flags @ ..] => parse_onboard_stage(id, flags, true),
            _ => Err(CliError { message: usage() }),
        },
        "confirm" => match rest {
            [id, "--fingerprint", fingerprint] => Ok(Command::MachinesOnboardConfirm {
                id: (*id).to_owned(),
                fingerprint: (*fingerprint).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "add" => match rest {
            [id] => Ok(Command::MachinesOnboardAdd {
                id: (*id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        "cancel" => match rest {
            [id] => Ok(Command::MachinesOnboardCancel {
                id: (*id).to_owned(),
            }),
            _ => Err(CliError { message: usage() }),
        },
        _ => Err(CliError { message: usage() }),
    }
}

/// Parses `machines install-node <machineId>` and its flags. The artifact
/// flags are optional: omitted together, the controller selects the package
/// for the machine's own platform (the orchestrated install). The
/// controller URL defaults to the CLI's own `--url`, because the node must
/// reach the same controller this command talks to.
fn parse_install_node(machine_id: &str, rest: &[&str], url: &str) -> Result<Command, CliError> {
    let mut endpoint: Option<String> = None;
    let mut auth: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut artifact_url: Option<String> = None;
    let mut artifact_sha256: Option<String> = None;
    let mut controller_url: Option<String> = None;
    let mut install_timeout: u64 = 300;
    let mut connect_wait: Option<u64> = None;
    let mut wait = false;
    let mut poll_timeout: u64 = 300;
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--endpoint" => endpoint = Some(value("endpoint")?.to_owned()),
            "--auth" => auth = Some(value("auth")?.to_owned()),
            "--identity" => identity = Some(value("identity")?.to_owned()),
            "--artifact-url" => artifact_url = Some(value("artifact-url")?.to_owned()),
            "--artifact-sha256" => artifact_sha256 = Some(value("artifact-sha256")?.to_owned()),
            "--controller-url" => controller_url = Some(value("controller-url")?.to_owned()),
            "--install-timeout" => {
                let parsed = value("install-timeout")?;
                install_timeout = parsed.parse().map_err(|_| CliError {
                    message: format!("--install-timeout must be a number, not {parsed:?}"),
                })?;
            }
            "--connect-timeout" => {
                let parsed = value("connect-timeout")?;
                connect_wait = Some(parsed.parse().map_err(|_| CliError {
                    message: format!("--connect-timeout must be a number, not {parsed:?}"),
                })?);
            }
            "--wait" => wait = true,
            "--timeout" => {
                let parsed = value("timeout")?;
                poll_timeout = parsed.parse().map_err(|_| CliError {
                    message: format!("--timeout must be a number, not {parsed:?}"),
                })?;
            }
            other => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
        }
    }
    let auth = match (auth.as_deref(), identity) {
        (Some("agent"), None) => OnboardAuthArg::Agent,
        (Some("identity-file"), Some(path)) => OnboardAuthArg::IdentityFile(path),
        (Some("identity-file"), None) => {
            return Err(CliError {
                message: "--auth identity-file requires --identity <path>".to_owned(),
            });
        }
        (Some(other), _) => {
            return Err(CliError {
                message: format!("--auth must be agent or identity-file, not {other:?}"),
            });
        }
        (None, _) => {
            return Err(CliError {
                message: "--auth is required: agent or identity-file".to_owned(),
            });
        }
    };
    if artifact_url.is_some() != artifact_sha256.is_some() {
        return Err(CliError {
            message: "--artifact-url and --artifact-sha256 must be supplied together                      (or both omitted for the orchestrated install)"
                .to_owned(),
        });
    }
    Ok(Command::MachinesInstallNode {
        machine_id: machine_id.to_owned(),
        endpoint: endpoint.ok_or_else(|| CliError {
            message: "--endpoint <endpoint-id> is required".to_owned(),
        })?,
        auth,
        artifact_url,
        artifact_sha256,
        controller_url: controller_url.or_else(|| Some(url.to_owned())),
        install_timeout,
        connect_wait,
        wait,
        poll_timeout,
    })
}

/// Parses the flags of `machines onboard create`; tags and groups repeat.
fn parse_onboard_create(rest: &[&str]) -> Result<Command, CliError> {
    let mut user: Option<String> = None;
    let mut host: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut tags = Vec::new();
    let mut groups = Vec::new();
    let mut auth: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--user" => user = Some(value("user")?.to_owned()),
            "--host" => host = Some(value("host")?.to_owned()),
            "--port" => {
                let parsed = value("port")?;
                port = Some(parsed.parse().map_err(|_| CliError {
                    message: format!("--port must be a number, not {parsed:?}"),
                })?);
            }
            "--name" => name = Some(value("name")?.to_owned()),
            "--description" => description = Some(value("description")?.to_owned()),
            "--tag" => tags.push(value("tag")?.to_owned()),
            "--group" => groups.push(value("group")?.to_owned()),
            "--auth" => auth = Some(value("auth")?.to_owned()),
            "--identity" => identity = Some(value("identity")?.to_owned()),
            other => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
        }
    }
    let auth = match (auth.as_deref(), identity) {
        (Some("agent"), None) => OnboardAuthArg::Agent,
        (Some("identity-file"), Some(path)) => OnboardAuthArg::IdentityFile(path),
        (Some("identity-file"), None) => {
            return Err(CliError {
                message: "--auth identity-file requires --identity <path>".to_owned(),
            });
        }
        (Some(other), _) => {
            return Err(CliError {
                message: format!("--auth must be agent or identity-file, not {other:?}"),
            });
        }
        (None, _) => {
            return Err(CliError {
                message: "--auth is required: agent or identity-file".to_owned(),
            });
        }
    };
    let user = user.ok_or_else(|| CliError {
        message: "--user is required".to_owned(),
    })?;
    let host = host.ok_or_else(|| CliError {
        message: "--host is required".to_owned(),
    })?;
    Ok(Command::MachinesOnboardCreate {
        user,
        host,
        port,
        name,
        description,
        tags,
        groups,
        auth,
    })
}

/// Parses the flags of the `test` and `discover` stages.
fn parse_onboard_stage(id: &str, rest: &[&str], discover: bool) -> Result<Command, CliError> {
    let mut wait = false;
    let mut timeout: u64 = if discover { 300 } else { 60 };
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        match flag {
            "--wait" => wait = true,
            "--timeout" => {
                let value = flags.next().ok_or_else(|| CliError {
                    message: "--timeout requires a value".to_owned(),
                })?;
                timeout = value.parse().map_err(|_| CliError {
                    message: format!("--timeout must be a number, not {value:?}"),
                })?;
            }
            other => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
        }
    }
    let id = id.to_owned();
    if discover {
        Ok(Command::MachinesOnboardDiscover { id, wait, timeout })
    } else {
        Ok(Command::MachinesOnboardTest { id, wait, timeout })
    }
}

/// Runs one invocation, returning the text for stdout.
///
/// # Errors
///
/// Fails with a message for stderr on any refused or failed request; the
/// error's envelope code, when the controller produced one, is included so
/// scripts can branch on it.
pub fn run(invocation: &Invocation) -> Result<String, CliError> {
    run_with_exit(invocation).map(|(text, _)| text)
}

/// [`run`], with the process exit code the result implies: `lab exec
/// --wait` mirrors the remote command's exit code (a guest-side refusal, such
/// as an interactive session that is not logged on, has no command exit code
/// and exits 1; its `refusalCode` is in the JSON, #490), and `lab create --wait`
/// and `lab destroy --wait` fail when the lease did not reach the state
/// they waited for, as does `lab cleanup-retry --wait` when its attempt did
/// not release the lease, and `lab collect --wait` fails unless every path
/// was stored. Everything else is 0.
///
/// # Errors
///
/// As [`run`].
#[allow(clippy::too_many_lines)]
pub fn run_with_exit(invocation: &Invocation) -> Result<(String, u8), CliError> {
    // Help never builds a client: no request can leave the process.
    if let Command::Help { text } = &invocation.command {
        return Ok((text.clone(), 0));
    }
    // Registry edits, validation, and publishing run on the local checkout,
    // with no controller call (publish reads one setting).
    if let Command::Registry(action) = &invocation.command
        && action.is_local()
    {
        return registry::run_local(action, invocation);
    }
    // A malformed FLEET_TOKEN fails before any request, naming the variable
    // and never its value.
    bearer_token()?;
    if invocation.command == Command::Events {
        stream_events(invocation)?;
        return Ok((String::new(), 0));
    }
    if invocation.command == Command::Status && !invocation.url_explicit {
        // The local route: the daemon's constrained status surface, reached
        // without controller credentials. The override is explicit --url.
        #[cfg(unix)]
        let body = local_status(&invocation.socket)?;
        #[cfg(not(unix))]
        let body: Value = {
            let _ = &invocation.socket;
            return Err(CliError {
                message: "the node's local surface is only available on Unix platforms".to_owned(),
            });
        };
        return render_routed(invocation, &body, "local").map(|text| (text, 0));
    }
    if invocation.command == Command::Status {
        // The explicit direct-controller override.
        let client = http_client()?;
        let response = with_credential(
            client
                .get(format!("{}{SYSTEM_PATH}", invocation.url))
                .header("x-correlation-id", uuid::Uuid::now_v7().to_string()),
        )?
        .send()
        .map_err(|error| CliError {
            message: format!("the controller did not answer: {error}"),
        })?;
        let status = reqwest::StatusCode::as_u16(&response.status());
        let body: Value = response.json().map_err(|error| CliError {
            message: format!("the controller's answer was not JSON: {error}"),
        })?;
        if !(200..300).contains(&status) {
            let code = body["code"].as_str().unwrap_or("unknown");
            let message = body["message"].as_str().unwrap_or("no detail");
            return Err(CliError {
                message: format!("the controller refused ({status}, {code}): {message}"),
            });
        }
        return render_routed(invocation, &body, "controller").map(|text| (text, 0));
    }

    if let Command::LabArtifactGet { artifact_id, out } = &invocation.command {
        let body = download_artifact(invocation, artifact_id, out)?;
        return Ok((render(invocation, &body), 0));
    }

    // Agent SSH access to machines (#493): the commands follow their own
    // operations and stream their own files.
    if let Command::MachineAccess(action) = &invocation.command {
        return machine_access::run(invocation, action);
    }
    // A persistent machine's USB device (FM-1125): review, confirm, run.
    if let Command::MachineUsb(action) = &invocation.command {
        return machine_usb::run(invocation, action);
    }
    // Adding the machine this runs on: many calls, one summary.
    if let Command::MachinesJoin(args) = &invocation.command {
        return machine_join::run(invocation, args);
    }
    if let Command::Node(action) = &invocation.command {
        return node_install::run(invocation, action);
    }
    if invocation.command == Command::SystemSshPublicKey {
        return machine_join::run_public_key(invocation);
    }
    // Removing a machine (#616): review, confirm, remove.
    if let Command::MachineRemove(args) = &invocation.command {
        return machine_remove::run(invocation, args);
    }
    if let Command::NodesRevoke { machine_id, yes } = &invocation.command {
        return machine_remove::run_revoke(invocation, machine_id, *yes);
    }

    let correlation_id = uuid::Uuid::now_v7().to_string();
    let client = http_client()?;

    if matches!(invocation.command, Command::LabPut { .. }) {
        return run_lab_put(invocation, &client, correlation_id);
    }

    // `lab create` without --account resolves the account before the
    // lease exists, so a refusal leaves no orphaned requested lease.
    // A delegated credential cannot list Proxmox accounts, so with one the
    // controller's placement selects the account.
    let lab_account = match &invocation.command {
        Command::LabNew { account: None, .. } if bearer_token()?.is_some() => None,
        Command::LabNew { account: None, .. } => Some(only_trusted_account(&client, invocation)?),
        Command::LabNew {
            account: Some(account),
            ..
        } => Some(account.clone()),
        _ => None,
    };
    let (method, path, query, request_body) = request_for(&invocation.command)?;

    let body = send_with_key(
        &client,
        invocation,
        method,
        &path,
        &query,
        request_body.as_ref(),
        correlation_id,
        lease_idempotency_key(&invocation.command),
    )?;
    let keyed = lease_idempotency_key(&invocation.command).is_some();
    let body = follow_skills_matrix_pages(&client, invocation, body)?;
    let body = follow_wait_stage(&client, invocation, body)?;
    let body = follow_review(&client, invocation, body)?;
    let body = follow_install_wait(&client, invocation, body)?;
    let body = follow_checkout_wait(&client, invocation, body)?;
    let body = if matches!(invocation.command, Command::ProxmoxConsole { .. }) {
        proxmox_console::decorate(&invocation.url, body)
    } else {
        body
    };
    let body = follow_lab(&client, invocation, body, lab_account.as_deref(), keyed)?;
    if let Command::Services(action) = &invocation.command
        && let Some(wait) = action.filing_wait()
    {
        // A deploy may also queue a DNS request for its domain (FM-1035),
        // before any wait, so both requests wait for approval together.
        let dns = match action {
            services::ServicesAction::Deploy(args) => {
                services::deploy::file_dns(&client, invocation, args)
            }
            _ => None,
        };
        let (mut answer, exit) = requests::finish_filed_request(&client, invocation, &body, wait)?;
        if matches!(action, services::ServicesAction::Deploy(_)) {
            services::deploy::annotate(&mut answer, dns);
        }
        return Ok((render(invocation, &answer), exit));
    }
    if let Command::Dns(dns::DnsAction::Change { wait, .. }) = &invocation.command {
        let (answer, exit) = requests::finish_filed_request(&client, invocation, &body, *wait)?;
        return Ok((render(invocation, &answer), exit));
    }
    if let Command::Requests(requests::RequestsAction::Get {
        id,
        wait: Some(bound),
    }) = &invocation.command
    {
        let (outcome, request) = requests::wait_for_outcome(&client, invocation, id, *bound)?;
        let answer = requests::outcome_body(outcome, &request);
        return Ok((render(invocation, &answer), outcome.exit_code()));
    }
    let payload = if body.get("items").is_some() {
        body
    } else {
        body.get("data").cloned().unwrap_or(body)
    };
    let payload = if invocation.command == Command::System {
        with_client_context(invocation, payload)
    } else {
        payload
    };
    let exit = lab_exit_code(&invocation.command, &payload);
    Ok((render(invocation, &payload), exit))
}

/// Adds `client: {url, urlSource}` to the system view: where this
/// `fleetctl` sent the request and which source named it (#614). Both are
/// client-side facts; the URL carries no credential because a user name or
/// password is refused when it is resolved.
fn with_client_context(invocation: &Invocation, mut payload: Value) -> Value {
    if let Some(object) = payload.as_object_mut() {
        object.insert(
            "client".to_owned(),
            serde_json::json!({
                "url": invocation.url,
                "urlSource": invocation.url_source.id(),
            }),
        );
    }
    payload
}

/// `lab put`: uploads the file, then follows the operation when asked to.
fn run_lab_put(
    invocation: &Invocation,
    client: &reqwest::blocking::Client,
    correlation_id: String,
) -> Result<(String, u8), CliError> {
    let Command::LabPut {
        lease_id,
        local_path,
        guest_path,
        overwrite,
        ..
    } = &invocation.command
    else {
        unreachable!("only `lab put` is routed here");
    };
    let body = upload_lab_file(
        invocation,
        lease_id,
        local_path,
        guest_path,
        *overwrite,
        correlation_id,
    )?;
    let body = follow_lab(client, invocation, body, None, false)?;
    let payload = body.get("data").cloned().unwrap_or(body);
    let exit = lab_exit_code(&invocation.command, &payload);
    Ok((render(invocation, &payload), exit))
}

/// The exit code a Lab command's result implies (see [`run_with_exit`]).
fn lab_exit_code(command: &Command, payload: &Value) -> u8 {
    match command {
        Command::LabExec { wait: true, .. } => payload["exitCode"]
            .as_i64()
            .map_or(1, |code| u8::try_from(code.clamp(0, 255)).unwrap_or(1)),
        Command::LabExecStatus { wait: true, .. } => {
            if payload["state"] == "exited" {
                payload["exitCode"]
                    .as_i64()
                    .map_or(1, |code| u8::try_from(code.clamp(0, 255)).unwrap_or(1))
            } else {
                // Lost, failed to start, or the lease ended: the command
                // did not finish.
                1
            }
        }
        Command::LabNew { wait: true, .. } => u8::from(payload["state"] != "ready"),
        // A pending detach left the device on the guest.
        Command::LabHardware(_) => lab_hardware::exit_code(payload),
        Command::MachineUsb(_) => machine_usb::exit_code(payload),
        Command::LabDestroy { wait: true, .. } | Command::LabCleanupRetry { wait: true, .. } => {
            u8::from(payload["state"] != "released")
        }
        Command::LabCollect { wait: true, .. } | Command::LabPut { wait: true, .. } => {
            u8::from(payload["state"] != "succeeded")
        }
        // A fill that quarantined a member is reported, not hidden.
        Command::LabPoolFill { wait: true, .. } => u8::from(
            payload["state"] != "succeeded"
                || payload["quarantined"]
                    .as_array()
                    .is_some_and(|quarantined| !quarantined.is_empty()),
        ),
        _ => 0,
    }
}

fn get_lease(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    lease_id: &str,
) -> Result<Value, CliError> {
    send(
        client,
        invocation,
        reqwest::Method::GET,
        &format!("/api/v1/lab/leases/{lease_id}"),
        &[],
        None,
        uuid::Uuid::now_v7().to_string(),
    )
}

/// Polls one lease until its state is one of `done` or the timeout passes;
/// answers the lease detail body.
fn wait_for_lease(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    lease_id: &str,
    done: &[&str],
    timeout_secs: u64,
) -> Result<Value, CliError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        let body = get_lease(client, invocation, lease_id)?;
        let state = body["data"]["state"].as_str().unwrap_or_default();
        if done.contains(&state) {
            return Ok(body);
        }
        if std::time::Instant::now() >= deadline {
            return Err(CliError {
                message: format!(
                    "the lease {lease_id} is still {state} after {timeout_secs}s; check `fleetctl lab status {lease_id}`"
                ),
            });
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

/// The follow-up steps of the one-command Lab flow (FM-720).
#[allow(clippy::too_many_lines)]
fn follow_lab(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    body: Value,
    account: Option<&str>,
    keyed: bool,
) -> Result<Value, CliError> {
    match &invocation.command {
        Command::LabNew { wait, timeout, .. } => {
            let lease_id = body["data"]["id"].as_str().unwrap_or_default().to_owned();
            let provision_body = account.map_or_else(
                || serde_json::json!({}),
                |account| serde_json::json!({ "accountId": account }),
            );
            // A keyed retry may find a lease an earlier attempt already
            // provisioned: only a still-`requested` lease is provisioned.
            if !keyed || body["data"]["state"] == "requested" {
                send(
                    client,
                    invocation,
                    reqwest::Method::POST,
                    &format!("/api/v1/lab/leases/{lease_id}/provision"),
                    &[],
                    Some(&provision_body),
                    uuid::Uuid::now_v7().to_string(),
                )?;
            }
            if *wait {
                wait_for_lease(
                    client,
                    invocation,
                    &lease_id,
                    &["ready", "failed", "releasing", "released", "cleanup_failed"],
                    timeout.unwrap_or(900),
                )
            } else {
                get_lease(client, invocation, &lease_id)
            }
        }
        Command::LabExec {
            wait: true,
            timeout,
            session,
            ..
        } => {
            let operation_id = body["data"]["id"].as_str().unwrap_or_default().to_owned();
            let (data, output) = wait_for_operation_output(
                client,
                invocation,
                &operation_id,
                // An interactive run's SSH session outlasts its bound by 90 s.
                timeout.unwrap_or(60).saturating_add(
                    if session.as_deref() == Some("interactive") {
                        120
                    } else {
                        60
                    },
                ),
            )?;
            Ok(serde_json::json!({ "data": {
                "operationId": operation_id,
                "state": data["state"],
                "exitCode": output["exitCode"],
                "stdout": output["stdout"],
                "stderr": output["stderr"],
                "truncatedStdout": output["truncatedStdout"],
                "truncatedStderr": output["truncatedStderr"],
                "reason": output["reason"],
                "detail": output["detail"],
            }}))
        }
        Command::LabExecStatus {
            handle,
            wait: true,
            timeout,
        } => {
            let timeout_secs = timeout.unwrap_or(3_600);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
            let mut body = body;
            loop {
                if body["data"]["terminal"] == true {
                    return Ok(body);
                }
                if std::time::Instant::now() >= deadline {
                    return Err(CliError {
                        message: format!(
                            "the detached command {handle} is still {} after {timeout_secs}s; poll again with `fleetctl lab exec-status {handle}`",
                            body["data"]["state"].as_str().unwrap_or("unknown")
                        ),
                    });
                }
                std::thread::sleep(std::time::Duration::from_secs(2));
                body = send(
                    client,
                    invocation,
                    reqwest::Method::GET,
                    &format!("/api/v1/lab/detached-execs/{handle}"),
                    &[],
                    None,
                    uuid::Uuid::now_v7().to_string(),
                )?;
            }
        }
        Command::LabPoolFill {
            wait: true,
            timeout,
            ..
        } => {
            let operation_id = body["data"]["id"].as_str().unwrap_or_default().to_owned();
            let (data, output) = wait_for_operation_output(
                client,
                invocation,
                &operation_id,
                timeout.unwrap_or(900),
            )?;
            Ok(serde_json::json!({ "data": {
                "operationId": operation_id,
                "state": data["state"],
                "available": output["available"],
                "quarantined": output["quarantined"],
                "pending": output["pending"],
                "reason": output["reason"],
                "detail": output["detail"],
            }}))
        }
        Command::LabCollect {
            wait: true,
            timeout,
            ..
        } => {
            let operation_id = body["data"]["id"].as_str().unwrap_or_default().to_owned();
            let (data, output) = wait_for_operation_output(
                client,
                invocation,
                &operation_id,
                timeout.unwrap_or(660),
            )?;
            Ok(serde_json::json!({ "data": {
                "operationId": operation_id,
                "state": data["state"],
                "artifacts": output["artifacts"],
                "failures": output["failures"],
                "reason": output["reason"],
                "detail": output["detail"],
            }}))
        }
        Command::LabPut {
            wait: true,
            timeout,
            ..
        } => {
            let operation_id = body["data"]["id"].as_str().unwrap_or_default().to_owned();
            let (data, output) = wait_for_operation_output(
                client,
                invocation,
                &operation_id,
                timeout.unwrap_or(900),
            )?;
            Ok(serde_json::json!({ "data": {
                "operationId": operation_id,
                "state": data["state"],
                "guestPath": output["guestPath"],
                "sizeBytes": output["sizeBytes"],
                "sha256": output["sha256"],
                "reason": output["reason"],
                "detail": output["detail"],
            }}))
        }
        Command::LabDestroy {
            lease_id,
            wait: true,
            timeout,
            ..
        } => wait_for_lease(
            client,
            invocation,
            lease_id,
            &["released", "cleanup_failed"],
            timeout.unwrap_or(900),
        ),
        Command::LabCleanupRetry {
            lease_id,
            wait: true,
            timeout,
        } => {
            // Wait for this attempt only: a failed one backs off for
            // minutes, so waiting for `released` could outlast any bound.
            let operation_id = body["data"]["id"].as_str().unwrap_or_default().to_owned();
            wait_for_operation(client, invocation, &operation_id, timeout.unwrap_or(900))?;
            get_lease(client, invocation, lease_id)
        }
        _ => Ok(body),
    }
}

/// The single trusted Proxmox account, when exactly one exists; otherwise
/// the caller must pass `--account`.
fn only_trusted_account(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
) -> Result<String, CliError> {
    // Every page: a trusted account on a later page must count.
    let mut trusted: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let query: Vec<(&str, String)> = cursor
            .iter()
            .map(|cursor| ("cursor", cursor.clone()))
            .collect();
        let body = send(
            client,
            invocation,
            reqwest::Method::GET,
            "/api/v1/proxmox/accounts",
            &query,
            None,
            uuid::Uuid::now_v7().to_string(),
        )?;
        trusted.extend(
            body["items"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|account| account["fingerprint"].is_string())
                .filter_map(|account| account["id"].as_str().map(str::to_owned)),
        );
        match body["page"]["nextCursor"].as_str() {
            Some(next) if Some(next) != cursor.as_deref() => cursor = Some(next.to_owned()),
            _ => break,
        }
    }
    match trusted.as_slice() {
        [only] => Ok(only.clone()),
        [] => Err(CliError {
            message: "no trusted Proxmox account exists; add and confirm one first".to_owned(),
        }),
        _ => Err(CliError {
            message: format!(
                "{} trusted Proxmox accounts exist; pass --account <id>",
                trusted.len()
            ),
        }),
    }
}

fn follow_skills_matrix_pages(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    first_page: Value,
) -> Result<Value, CliError> {
    if invocation.command != Command::SkillsMatrix || invocation.output != Output::Text {
        return Ok(first_page);
    }
    merge_skills_matrix_pages(first_page, |cursor, limit| {
        send(
            client,
            invocation,
            reqwest::Method::GET,
            "/api/v1/skills/matrix",
            &[("cursor", cursor.to_owned()), ("limit", limit.to_string())],
            None,
            uuid::Uuid::now_v7().to_string(),
        )
    })
}

fn merge_skills_matrix_pages(
    mut page: Value,
    mut fetch_page: impl FnMut(&str, u32) -> Result<Value, CliError>,
) -> Result<Value, CliError> {
    let Some(mut items) = page.get("items").and_then(Value::as_array).cloned() else {
        return Ok(page);
    };
    let limit = page["page"]["limit"]
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| *value > 0)
        .unwrap_or(50);
    let mut cursor = page["page"]["nextCursor"].as_str().map(str::to_owned);
    let mut seen_cursors = std::collections::HashSet::new();
    while let Some(current) = cursor {
        if !seen_cursors.insert(current.clone()) {
            return Err(CliError {
                message: "the controller repeated a skills matrix cursor".to_owned(),
            });
        }
        page = fetch_page(&current, limit)?;
        if let Some(next_items) = page.get("items").and_then(Value::as_array) {
            items.extend(next_items.iter().cloned());
        }
        cursor = page["page"]["nextCursor"].as_str().map(str::to_owned);
    }
    page["items"] = Value::Array(items);
    page["page"]["nextCursor"] = Value::Null;
    Ok(page)
}

/// Follows the controller's bounded SSE stream, reconnecting from the last
/// cursor after transport failures. Event records contain only cursor and type.
fn stream_events(invocation: &Invocation) -> Result<(), CliError> {
    use std::io::{BufReader, Write as _};

    let client = reqwest::blocking::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        // The controller emits a keep-alive every 15 seconds. A bounded
        // request lifetime lets a silent half-open connection reconnect.
        .timeout(Some(std::time::Duration::from_secs(45)))
        .build()
        .map_err(|error| CliError {
            message: format!("cannot build an HTTP client: {error}"),
        })?;
    let mut last_event_id: Option<String> = None;
    let mut retry = std::time::Duration::from_secs(1);
    loop {
        let response =
            match event_stream_request(&client, &invocation.url, last_event_id.as_deref()) {
                Ok(response) if response.status().is_success() => response,
                Ok(response) if retryable_event_stream_status(response.status()) => {
                    eprintln!(
                        "fleetctl: event stream returned {}; reconnecting",
                        response.status()
                    );
                    std::thread::sleep(retry);
                    retry = (retry * 2).min(std::time::Duration::from_secs(10));
                    continue;
                }
                Ok(response) => return Err(event_stream_http_error(response)),
                Err(error) => {
                    eprintln!("fleetctl: event stream disconnected: {error}; reconnecting");
                    std::thread::sleep(retry);
                    retry = (retry * 2).min(std::time::Duration::from_secs(10));
                    continue;
                }
            };
        let mut reader = BufReader::new(response);
        read_sse_events(&mut reader, |event_type, event_id| {
            if let Some(id) = event_id {
                last_event_id = Some(id.to_owned());
            }
            if event_type == "gap" {
                print_stream_event(invocation.output, event_type, last_event_id.as_deref())?;
                std::io::stdout().flush().map_err(|error| CliError {
                    message: format!("cannot write event output: {error}"),
                })?;
                return Err(CliError {
                    message: format!(
                        "the event stream replay window was exceeded at {}",
                        last_event_id.as_deref().unwrap_or("unknown cursor")
                    ),
                });
            }
            retry = std::time::Duration::from_secs(1);
            print_stream_event(invocation.output, event_type, last_event_id.as_deref())?;
            std::io::stdout().flush().map_err(|error| CliError {
                message: format!("cannot write event output: {error}"),
            })
        })?;
        eprintln!("fleetctl: event stream closed; reconnecting");
        std::thread::sleep(retry);
        retry = (retry * 2).min(std::time::Duration::from_secs(10));
    }
}

fn event_stream_request(
    client: &reqwest::blocking::Client,
    base_url: &str,
    last_event_id: Option<&str>,
) -> Result<reqwest::blocking::Response, reqwest::Error> {
    let mut request = client
        .get(format!("{base_url}{EVENTS_PATH}"))
        .header("accept", "text/event-stream")
        .header("x-correlation-id", uuid::Uuid::now_v7().to_string());
    if let Some(cursor) = last_event_id {
        request = request.header("last-event-id", cursor);
    }
    // The token was validated before any request; an unusable one adds no
    // header rather than failing mid-stream.
    if let Ok(Some(token)) = bearer_token() {
        request = request.header(reqwest::header::AUTHORIZATION, token);
    }
    request.send()
}

fn event_stream_http_error(response: reqwest::blocking::Response) -> CliError {
    let status = response.status();
    let body = response.text().unwrap_or_default();
    let body: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let detail = format!(
        "the controller refused the event stream ({}, {}): {}",
        status.as_u16(),
        body["code"].as_str().unwrap_or("unknown"),
        body["message"].as_str().unwrap_or("no detail")
    );
    CliError {
        message: if status == reqwest::StatusCode::UNAUTHORIZED {
            format!(
                "{detail}; use --url to select the controller listener that authenticates this caller"
            )
        } else {
            detail
        },
    }
}

fn retryable_event_stream_status(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

fn read_sse_events(
    reader: &mut impl std::io::BufRead,
    mut dispatch: impl FnMut(&str, Option<&str>) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let mut line = String::new();
    let mut event_type = String::from("message");
    let mut event_id = None;
    let mut has_data = false;
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(_) => {}
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            if has_data || event_id.is_some() {
                dispatch(&event_type, event_id.as_deref())?;
            }
            event_type.clear();
            event_type.push_str("message");
            event_id = None;
            has_data = false;
        } else if let Some(value) = line.strip_prefix("event:") {
            value.trim_start().clone_into(&mut event_type);
        } else if let Some(value) = line.strip_prefix("id:") {
            let id = value.trim_start();
            if !id.contains('\0') && !id.is_empty() {
                event_id = Some(id.to_owned());
            }
        } else if line.starts_with("data:") {
            has_data = true;
        }
    }
}

fn print_stream_event(
    output: Output,
    event_type: &str,
    event_id: Option<&str>,
) -> Result<(), CliError> {
    use std::io::Write as _;
    writeln!(
        std::io::stdout().lock(),
        "{}",
        render_stream_event(output, event_type, event_id)?
    )
    .map_err(|error| CliError {
        message: format!("cannot write event output: {error}"),
    })
}

fn render_stream_event(
    output: Output,
    event_type: &str,
    event_id: Option<&str>,
) -> Result<String, CliError> {
    match output {
        Output::Json => serde_json::to_string(&serde_json::json!({
            "id": event_id,
            "type": event_type,
        }))
        .map_err(|error| CliError {
            message: format!("cannot encode event output: {error}"),
        }),
        Output::Text => Ok(format!("{} {}", event_type, event_id.unwrap_or(""))),
    }
}

#[cfg(test)]
mod skill_doc_tests;

#[cfg(test)]
mod event_output_tests {
    use super::{
        Command, Output, event_stream_http_error, event_stream_request, lab_exit_code,
        merge_skills_matrix_pages, parse, parse_skills_command, read_sse_events, render_catalog,
        render_skills, render_stream_event, request_for, retryable_event_stream_status,
    };
    use std::io::{BufRead as _, Write as _};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn catalog_text_output_shows_catalog_metadata() {
        let output = render_catalog(&serde_json::json!({
            "items": [{
                "id": "catalog-1",
                "content": {"name": "release-notes", "description": "Prepare release notes", "source": {"kind": "authored"}},
                "publishedFrom": "catalog-1@digest"
            }]
        }));
        assert!(output.contains("release-notes"));
        assert!(output.contains("catalog-1@digest"));
        assert!(output.contains("Prepare release notes"));
        assert!(!output.contains("KIND\tSTATE"));
    }

    #[test]
    fn skills_install_rejects_batch_reference_flag() {
        let error = parse_skills_command(
            "install",
            "machine-1",
            &[
                "--reference-batch",
                "org/repo/skill",
                "--endpoint",
                "endpoint-1",
                "--auth",
                "agent",
            ],
        )
        .unwrap_err();
        assert!(
            error
                .message
                .contains("--reference-batch applies to remove only")
        );
    }

    #[test]
    fn proxmox_nodes_reads_the_trusted_account_discovery_route() {
        let args = ["proxmox", "nodes", "account-1"]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let invocation = parse(&args).unwrap();
        let (method, path, query, body) = request_for(&invocation.command).unwrap();

        assert_eq!(method, reqwest::Method::GET);
        assert_eq!(path, "/api/v1/proxmox/accounts/account-1/discovery");
        assert!(query.is_empty());
        assert!(body.is_none());
    }

    /// Every `lab` subcommand answers `--help`/`-h` with its usage, exit 0,
    /// and never contacts the controller.
    #[test]
    fn lab_subcommand_help_makes_no_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let subcommands = [
            "templates",
            "create",
            "template-create",
            "status",
            "exec",
            "destroy",
            "cleanup-retry",
            "pool",
            "publish",
            "provision",
            "provision-lease",
            "provisions",
            "leases",
            "lease",
            "release",
            "extend",
            "sweep",
            "artifacts",
            "collect",
            "put",
            "artifact-get",
        ];
        for sub in subcommands {
            for flag in ["--help", "-h"] {
                for args in [vec!["lab", sub, flag], vec!["lab", sub, "lease-1", flag]] {
                    let mut argv = vec!["--url".to_owned(), url.clone()];
                    argv.extend(args.iter().map(ToString::to_string));
                    let invocation = parse(&argv).unwrap();
                    assert!(
                        matches!(invocation.command, Command::Help { .. }),
                        "{args:?}"
                    );
                    let (text, code) = super::run_with_exit(&invocation).unwrap();
                    assert_eq!(code, 0, "{args:?}");
                    assert!(text.starts_with("Usage:\n  lab "), "{args:?}: {text}");
                    assert!(
                        text.lines().skip(1).all(|line| line.starts_with("  lab ")),
                        "{args:?}: {text}"
                    );
                    assert!(text.lines().count() <= 7, "{args:?}: not narrowed: {text}");
                    let exact = text.lines().skip(1).any(|line| {
                        line.split_whitespace()
                            .nth(1)
                            .is_some_and(|word| word.split('|').any(|name| name == sub))
                    });
                    assert!(exact, "{args:?}: {text}");
                }
            }
        }
        for sub in ["list", "show", "create", "delete", "fill", "drain"] {
            let argv: Vec<String> = ["lab", "pool", sub, "--help"].map(str::to_owned).into();
            let invocation = parse(&argv).unwrap();
            assert!(
                matches!(invocation.command, Command::Help { ref text } if text.contains("lab pool"))
            );
        }
        // After `--` the words belong to the remote command.
        let exec = parse(&["lab", "exec", "lease-1", "--", "ls", "-h"].map(str::to_owned)).unwrap();
        assert!(matches!(exec.command, Command::LabExec { .. }));
        // No connection was ever attempted.
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn a_flag_is_never_taken_as_an_id() {
        for args in [
            vec!["lab", "destroy", "--bogus"],
            vec!["lab", "status", "-x"],
            vec!["lab", "cleanup-retry", "--bogus"],
            vec!["lab", "release", "--bogus"],
            vec!["lab", "pool", "show", "--bogus"],
            vec!["lab", "destroy", "lease-1", "--bogus"],
            vec!["machines", "get", "--bogus"],
            vec!["operations", "cancel", "--bogus"],
        ] {
            let argv: Vec<String> = args.iter().map(ToString::to_string).collect();
            let error = parse(&argv).unwrap_err();
            assert!(
                error.message.contains("unknown flag"),
                "{args:?}: {}",
                error.message
            );
        }
    }

    #[test]
    fn help_is_narrowed_to_the_verb_and_unknown_groups_still_fail() {
        let help = |args: &[&str]| {
            let argv: Vec<String> = args.iter().map(ToString::to_string).collect();
            match parse(&argv).unwrap().command {
                Command::Help { text } => text,
                other => panic!("{args:?}: {other:?}"),
            }
        };
        let destroy = help(&["lab", "destroy", "--help"]);
        assert_eq!(
            destroy,
            "Usage:\n  lab destroy <lease-id> [--keep] [--wait] [--timeout <s>]"
        );
        assert_eq!(help(&["lab", "leases", "-h"]).lines().count(), 2);
        assert_eq!(help(&["lab", "pool", "create", "-h"]).lines().count(), 2);
        assert!(help(&["lab", "-h"]).lines().count() > 10);
        assert_eq!(help(&["images", "version", "-h"]).lines().count(), 2);
        assert!(help(&["proxmox", "tasks", "-h"]).contains("proxmox tasks"));
        // A typo plus `-h` is the ordinary unknown-command error.
        let argv: Vec<String> = ["bogus", "-h"].map(str::to_owned).into();
        assert!(parse(&argv).is_err());
        // After `--` the words belong to the remote command.
        let exec = parse(
            &[
                "frogenv",
                "run",
                "m",
                "--root",
                "/r",
                "--endpoint",
                "e",
                "--auth",
                "agent",
                "--",
                "ls",
                "-h",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        assert!(!matches!(exec.command, Command::Help { .. }));
    }

    #[test]
    fn help_for_other_command_groups_is_answered_locally() {
        for args in [
            vec!["machines", "get", "--help"],
            vec!["projects", "delete", "-h"],
            vec!["operations", "cancel", "--help"],
        ] {
            let argv: Vec<String> = args.iter().map(ToString::to_string).collect();
            assert!(
                matches!(parse(&argv).unwrap().command, Command::Help { .. }),
                "{args:?}"
            );
        }
    }

    #[test]
    fn lab_leases_filters_become_query_parameters() {
        let args = [
            "lab",
            "leases",
            "--purpose",
            "run-1",
            "--purpose-prefix",
            "release-qa:",
            "--state",
            "ready,provisioning",
            "--state",
            "requested",
            "--owner",
            "ci",
        ]
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
        let (method, path, query, body) = request_for(&parse(&args).unwrap().command).unwrap();
        assert_eq!(method, reqwest::Method::GET);
        assert_eq!(path, "/api/v1/lab/leases");
        assert_eq!(
            query,
            vec![
                ("purpose", "run-1".to_owned()),
                ("purposePrefix", "release-qa:".to_owned()),
                ("owner", "ci".to_owned()),
                ("state", "ready".to_owned()),
                ("state", "provisioning".to_owned()),
                ("state", "requested".to_owned()),
            ]
        );
        assert!(body.is_none());
        let bare = ["lab", "leases", "--state"]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert!(
            parse(&bare)
                .unwrap_err()
                .message
                .contains("--state requires a value")
        );
    }

    #[test]
    fn a_lease_idempotency_key_rides_a_header_not_the_body() {
        for verb in ["lease", "create"] {
            let args = [
                "lab",
                verb,
                "tv-1",
                "--purpose",
                "p",
                "--idempotency-key",
                "run-7",
            ]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
            let command = parse(&args).unwrap().command;
            assert_eq!(super::lease_idempotency_key(&command), Some("run-7"));
            let (_, _, _, body) = request_for(&command).unwrap();
            assert!(!body.unwrap().to_string().contains("run-7"));
        }
        let none = ["lab", "create", "tv-1", "--purpose", "p"]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert_eq!(
            super::lease_idempotency_key(&parse(&none).unwrap().command),
            None
        );
    }

    #[test]
    fn detached_exec_parses_requests_and_keys_like_the_other_lab_commands() {
        let parsed = |args: &[&str]| {
            let argv: Vec<String> = args.iter().map(ToString::to_string).collect();
            parse(&argv)
        };
        let command = parsed(&[
            "lab",
            "exec",
            "lease-1",
            "--detach",
            "--timeout",
            "5400",
            "--idempotency-key",
            "run-7",
            "--",
            "sh",
            "-c",
            "make test",
        ])
        .unwrap()
        .command;
        assert_eq!(super::lease_idempotency_key(&command), Some("run-7"));
        let (method, path, _, body) = request_for(&command).unwrap();
        assert_eq!(method, reqwest::Method::POST);
        assert_eq!(path, "/api/v1/lab/leases/lease-1/exec-detached");
        let body = body.unwrap();
        assert_eq!(body["script"], "sh -c 'make test'");
        assert_eq!(body["timeoutSeconds"], 5400);
        assert!(!body.to_string().contains("run-7"));
        // The bound is the controller's default when not given.
        let command = parsed(&["lab", "exec", "lease-1", "--detach", "--", "true"])
            .unwrap()
            .command;
        assert!(
            request_for(&command)
                .unwrap()
                .3
                .unwrap()
                .get("timeoutSeconds")
                .is_none()
        );

        let status = parsed(&[
            "lab",
            "exec-status",
            "handle-1",
            "--wait",
            "--timeout",
            "90",
        ])
        .unwrap()
        .command;
        assert!(matches!(
            &status,
            Command::LabExecStatus { handle, wait: true, timeout: Some(90) } if handle == "handle-1"
        ));
        let (method, path, _, body) = request_for(&status).unwrap();
        assert_eq!(method, reqwest::Method::GET);
        assert_eq!(path, "/api/v1/lab/detached-execs/handle-1");
        assert!(body.is_none());
        // Only an exited command's code is the exit code; any other terminal
        // state is a failure.
        let exit = |state: &str, code: i64| {
            super::lab_exit_code(
                &status,
                &serde_json::json!({"state": state, "exitCode": code}),
            )
        };
        assert_eq!(exit("exited", 0), 0);
        assert_eq!(exit("exited", 9), 9);
        for state in ["lost", "failed_to_start", "lease_ended"] {
            assert_eq!(exit(state, 0), 1, "{state}");
        }

        for args in [
            vec!["lab", "exec", "lease-1", "--detach", "--wait", "--", "true"],
            vec![
                "lab",
                "exec",
                "lease-1",
                "--idempotency-key",
                "k",
                "--",
                "true",
            ],
            vec!["lab", "exec", "lease-1", "--detach"],
            vec!["lab", "exec", "lease-1", "--detach", "--idempotency-key"],
            vec!["lab", "exec-status"],
            vec!["lab", "exec-status", "h", "--bogus"],
        ] {
            assert!(parsed(&args).is_err(), "{args:?}");
        }
    }

    /// A guest refusal (#490) is a failed operation with no command exit
    /// code, so `lab exec --wait` exits 1 for it, not with the refusal code
    /// (before #490 a refusal of 77 exited 77, like a command that exits 77).
    #[test]
    fn a_guest_refusal_is_exit_one_for_lab_exec_wait_not_its_code() {
        let args: Vec<String> = ["lab", "exec", "lease-1", "--wait", "--", "x"]
            .map(str::to_owned)
            .into();
        let exec = parse(&args).unwrap();
        let refused = serde_json::json!({
            "reason": "guest_refused", "refusalCode": 77, "detail": "no session"
        });
        assert_eq!(lab_exit_code(&exec.command, &refused), 1);
        assert_eq!(
            lab_exit_code(&exec.command, &serde_json::json!({"exitCode": 77})),
            77
        );
    }

    #[test]
    fn lab_cleanup_retry_posts_the_rearm_route() {
        let args = ["lab", "cleanup-retry", "lease-1"]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let invocation = parse(&args).unwrap();
        let (method, path, query, body) = request_for(&invocation.command).unwrap();

        assert_eq!(method, reqwest::Method::POST);
        assert_eq!(path, "/api/v1/lab/leases/lease-1/cleanup/retry");
        assert!(query.is_empty());
        assert!(body.is_none());
        // Only an attempt that released the lease is a success.
        let waited = Command::LabCleanupRetry {
            lease_id: "lease-1".to_owned(),
            wait: true,
            timeout: None,
        };
        assert_eq!(
            lab_exit_code(&waited, &serde_json::json!({ "state": "released" })),
            0
        );
        assert_eq!(
            lab_exit_code(&waited, &serde_json::json!({ "state": "releasing" })),
            1
        );
    }

    #[test]
    fn lab_pool_commands_map_to_the_pool_routes() {
        let request = |words: &[&str]| {
            let args = words.iter().map(ToString::to_string).collect::<Vec<_>>();
            request_for(&parse(&args).unwrap().command).unwrap()
        };
        let (method, path, _, body) = request(&["lab", "pool", "list"]);
        assert_eq!(
            (method, path.as_str()),
            (reqwest::Method::GET, "/api/v1/lab/pools")
        );
        assert!(body.is_none());
        let (method, path, _, _) = request(&["lab", "pool", "show", "pool-1"]);
        assert_eq!(
            (method, path.as_str()),
            (reqwest::Method::GET, "/api/v1/lab/pools/pool-1")
        );
        let (method, path, _, body) = request(&[
            "lab",
            "pool",
            "create",
            "--template-version",
            "version-1",
            "--account",
            "account-1",
            "--baseline",
            "baseline",
            "--size",
            "3",
        ]);
        assert_eq!(
            (method, path.as_str()),
            (reqwest::Method::POST, "/api/v1/lab/pools")
        );
        assert_eq!(
            body.unwrap(),
            serde_json::json!({
                "templateVersionId": "version-1",
                "accountId": "account-1",
                "baselineSnapshot": "baseline",
                "size": 3,
            })
        );
        let (method, path, _, _) = request(&["lab", "pool", "delete", "pool-1"]);
        assert_eq!(
            (method, path.as_str()),
            (reqwest::Method::DELETE, "/api/v1/lab/pools/pool-1")
        );
        let (method, path, _, body) = request(&[
            "lab", "pool", "fill", "pool-1", "--vmid", "200", "--vmid", "201", "--wait",
        ]);
        assert_eq!(
            (method, path.as_str()),
            (reqwest::Method::POST, "/api/v1/lab/pools/pool-1/fill")
        );
        assert_eq!(body.unwrap(), serde_json::json!({ "vmids": [200, 201] }));
        let (_, path, _, body) = request(&["lab", "pool", "drain", "pool-1", "--all"]);
        assert_eq!(path, "/api/v1/lab/pools/pool-1/drain");
        assert_eq!(body.unwrap(), serde_json::json!({ "all": true }));
        let (_, _, _, body) = request(&["lab", "pool", "drain", "pool-1", "--vmid", "200"]);
        assert_eq!(body.unwrap(), serde_json::json!({ "vmids": [200] }));
        // Missing flags and unknown subcommands are usage errors.
        for words in [
            &["lab", "pool", "create", "--size", "3"][..],
            &["lab", "pool", "fill", "pool-1", "--vmid"][..],
            &["lab", "pool", "resize", "pool-1"][..],
            // A whole-pool drain is never implied.
            &["lab", "pool", "drain", "pool-1"][..],
            &["lab", "pool", "drain", "pool-1", "--all", "--vmid", "200"][..],
        ] {
            let args = words.iter().map(ToString::to_string).collect::<Vec<_>>();
            assert!(parse(&args).is_err(), "{words:?}");
        }
        // A fill that quarantined a member exits non-zero.
        let waited = Command::LabPoolFill {
            pool_id: "pool-1".to_owned(),
            vmids: vec![200],
            wait: true,
            timeout: None,
        };
        let outcome = |quarantined: serde_json::Value| {
            lab_exit_code(
                &waited,
                &serde_json::json!({ "state": "succeeded", "quarantined": quarantined }),
            )
        };
        assert_eq!(outcome(serde_json::json!([])), 0);
        assert_eq!(outcome(serde_json::json!([200])), 1);
    }

    fn fake_controller(status: u16, body: &'static str) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                request.push_str(&line);
            }
            write!(
                stream,
                "HTTP/1.1 {status} Test\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            stream.flush().unwrap();
            request
        });
        (format!("http://{address}"), handle)
    }

    #[test]
    fn fleet_events_json_output_snapshot_contains_only_type_and_cursor() {
        assert_eq!(
            render_stream_event(Output::Json, "machine.changed", Some("epoch:17")).unwrap(),
            r#"{"id":"epoch:17","type":"machine.changed"}"#
        );
    }

    #[test]
    fn events_accepts_text_and_reports_invalid_output_directly() {
        let parsed = parse(&[
            "events".to_owned(),
            "--output".to_owned(),
            "text".to_owned(),
        ])
        .unwrap();
        assert_eq!(parsed.output, Output::Text);
        assert!(
            parse(&["events".to_owned(), "--output".to_owned(), "xml".to_owned()])
                .unwrap_err()
                .message
                .contains("events --output must be json or text")
        );
    }

    #[test]
    fn skills_read_commands_target_the_read_model() {
        let list = parse(&["skills".into(), "list".into(), "box".into()]).unwrap();
        assert!(matches!(list.command, Command::SkillsList { ref machine } if machine == "box"));
        assert_eq!(
            request_for(&list.command).unwrap().1,
            "/api/v1/machines/box/skills"
        );
        let matrix = parse(&["skills".into(), "matrix".into()]).unwrap();
        assert!(matches!(matrix.command, Command::SkillsMatrix));
        assert_eq!(
            request_for(&matrix.command).unwrap().1,
            "/api/v1/skills/matrix"
        );
    }

    #[test]
    fn desired_commands_read_the_active_revision_and_its_resources() {
        let strings = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        let status = parse(&strings(&["desired", "status"])).unwrap();
        assert_eq!(
            request_for(&status.command).unwrap().1,
            "/api/v1/desired/revision"
        );
        let resources = parse(&strings(&[
            "desired",
            "resources",
            "--kind",
            "Machine",
            "--cursor",
            "m-1",
            "--limit",
            "5",
        ]))
        .unwrap();
        let (method, path, query, body) = request_for(&resources.command).unwrap();
        assert_eq!(method, reqwest::Method::GET);
        assert_eq!(path, "/api/v1/desired/resources");
        assert_eq!(
            query,
            vec![
                ("kind", "Machine".to_owned()),
                ("cursor", "m-1".to_owned()),
                ("limit", "5".to_owned())
            ]
        );
        assert!(body.is_none());
        assert!(parse(&strings(&["desired", "resources", "--bogus"])).is_err());
    }

    #[test]
    fn desired_settings_commands_read_and_patch_the_registry_settings() {
        let strings = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        let read = parse(&strings(&["desired", "settings"])).unwrap();
        let (method, path, _, body) = request_for(&read.command).unwrap();
        assert_eq!(method, reqwest::Method::GET);
        assert_eq!(path, "/api/v1/desired/settings");
        assert!(body.is_none());
        let set = parse(&strings(&[
            "desired",
            "settings",
            "set",
            "--auto-activate",
            "false",
            "--change-mode",
            "direct",
        ]))
        .unwrap();
        let (method, path, _, body) = request_for(&set.command).unwrap();
        assert_eq!(method, reqwest::Method::PUT);
        assert_eq!(path, "/api/v1/desired/settings");
        assert_eq!(
            body.unwrap(),
            serde_json::json!({"autoActivate": false, "changeMode": "direct"})
        );
        assert!(parse(&strings(&["desired", "settings", "set"])).is_err());
        assert!(
            parse(&strings(&[
                "desired",
                "settings",
                "set",
                "--change-mode",
                "push"
            ]))
            .is_err()
        );
    }

    #[test]
    fn desired_source_commands_target_the_management_endpoints() {
        let strings = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        let set = parse(&strings(&["desired", "source", "set", "ssh://git@h/r.git"])).unwrap();
        let (method, path, _, body) = request_for(&set.command).unwrap();
        assert_eq!(method, reqwest::Method::PUT);
        assert_eq!(path, "/api/v1/desired/source");
        assert_eq!(
            body.unwrap(),
            serde_json::json!({"remote": "ssh://git@h/r.git"})
        );
        let with_credential = parse(&strings(&[
            "desired",
            "source",
            "set",
            "https://h/r.git",
            "--credential",
            "0190-abc",
        ]))
        .unwrap();
        let (method, path, _, body) = request_for(&with_credential.command).unwrap();
        assert_eq!(method, reqwest::Method::PUT);
        assert_eq!(path, "/api/v1/desired/source");
        assert_eq!(
            body.unwrap(),
            serde_json::json!({"remote": "https://h/r.git", "credentialRef": "0190-abc"})
        );
        // The secret is never a process argument: `credential` takes none.
        assert!(matches!(
            parse(&strings(&["desired", "source", "credential"]))
                .unwrap()
                .command,
            Command::DesiredSourceCredential
        ));
        assert!(parse(&strings(&["desired", "source", "credential", "ghp_secret"])).is_err());
        assert!(
            parse(&strings(&[
                "desired",
                "source",
                "set",
                "https://h/r.git",
                "--credential"
            ]))
            .is_err()
        );
        let sha = "a".repeat(40);
        let digest = "b".repeat(64);
        let fetch = parse(&strings(&[
            "desired",
            "fetch",
            &sha,
            "--wait",
            "--timeout",
            "30",
        ]))
        .unwrap();
        assert!(matches!(
            fetch.command,
            Command::DesiredMutate {
                wait: true,
                timeout: Some(30),
                ..
            }
        ));
        let (method, path, _, body) = request_for(&fetch.command).unwrap();
        assert_eq!(
            (method, path.as_str()),
            (reqwest::Method::POST, "/api/v1/desired/fetch")
        );
        assert_eq!(body.unwrap(), serde_json::json!({"commitSha": sha}));
        let rollback = parse(&strings(&["desired", "rollback", &sha, &digest])).unwrap();
        let (_, path, _, body) = request_for(&rollback.command).unwrap();
        assert_eq!(path, "/api/v1/desired/rollback");
        assert_eq!(
            body.unwrap(),
            serde_json::json!({"commitSha": sha, "contentDigest": digest})
        );
        assert!(
            parse(&strings(&["desired", "activate", &sha])).is_err(),
            "activate needs the digest"
        );
        assert!(parse(&strings(&["desired", "fetch", &sha, &digest])).is_err());
        let history = parse(&strings(&["desired", "history"])).unwrap();
        assert_eq!(
            request_for(&history.command).unwrap().1,
            "/api/v1/desired/history"
        );
    }

    #[test]
    fn plan_commands_target_the_controller_computed_plan() {
        let strings = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        let plan = parse(&strings(&["plan", "m-1"])).unwrap();
        let (method, path, _, body) = request_for(&plan.command).unwrap();
        assert_eq!(
            (method, path.as_str()),
            (reqwest::Method::POST, "/api/v1/machines/m-1/plans")
        );
        assert!(body.is_none());
        let apply = parse(&strings(&[
            "apply-plan",
            "m-1",
            "--plan-id",
            "abc",
            "--endpoint",
            "e-1",
            "--auth",
            "agent",
            "--approve",
            "1:skills.deploy",
            "--wait",
        ]))
        .unwrap();
        assert!(matches!(
            apply.command,
            Command::ApplyPlan { wait: true, .. }
        ));
        let (_, path, _, body) = request_for(&apply.command).unwrap();
        assert_eq!(path, "/api/v1/machines/m-1/plans/abc/apply");
        let body = body.unwrap();
        assert_eq!(
            body["approvals"][0],
            serde_json::json!({"actionOrder": 1, "kind": "skills.deploy"})
        );
        assert!(
            body.get("actions").is_none(),
            "the controller supplies the actions"
        );
        assert!(
            parse(&strings(&[
                "apply-plan",
                "m-1",
                "--endpoint",
                "e",
                "--auth",
                "agent"
            ]))
            .is_err()
        );
        assert!(
            parse(&strings(&[
                "apply-plan",
                "m-1",
                "--plan-id",
                "a",
                "--endpoint",
                "e",
                "--auth",
                "agent",
                "--approve",
                "x"
            ]))
            .is_err()
        );
    }

    #[test]
    fn plan_text_output_lists_actions_and_what_it_will_not_do() {
        let text = super::render_plan(&serde_json::json!({
            "planId": "abc", "revision": {"commitSha": "def"},
            "actions": [{"order": 1, "kind": "skills.deploy", "requiresApproval": true,
                "difference": {"identity": "skill:db/codex"}}],
            "unactionable": [{"identity": "skill:x/codex", "state": "unsupported", "reason": "not managed"}],
        }));
        assert!(
            text.contains("1. skills.deploy skill:db/codex (needs approval)"),
            "{text}"
        );
        assert!(
            text.contains("not acting on skill:x/codex [unsupported]: not managed"),
            "{text}"
        );
        assert!(
            super::render_plan(&serde_json::json!({"planId": "a", "revision": {}, "actions": []}))
                .contains("Nothing to do.")
        );
    }

    #[test]
    fn desired_source_and_history_text_output() {
        assert_eq!(
            super::render_desired_source(&serde_json::json!({"remote": null})),
            "No desired-source remote is configured.\n"
        );
        assert_eq!(
            super::render_desired_source(&serde_json::json!({"remote": "ssh://h/r.git"})),
            "Remote: ssh://h/r.git\n"
        );
        let history = super::render_desired_history(&serde_json::json!({"items": [
            {"commitSha": "aaa", "contentDigest": "d1", "active": true},
            {"commitSha": "bbb", "contentDigest": "d2", "active": false},
        ]}));
        assert_eq!(history, "* aaa d1\n  bbb d2\n");
    }

    #[test]
    fn desired_text_output_says_when_nothing_is_active_or_held() {
        assert_eq!(
            super::render_desired_status(&serde_json::json!({"active": null})),
            "No desired revision is active.\n"
        );
        let unheld = super::render_desired_status(&serde_json::json!({"active": {
            "commitSha": "abc", "contentDigest": "d", "resourcesAvailable": false,
            "resourceCounts": {}
        }}));
        assert!(unheld.contains("not held"), "{unheld}");
        let held = super::render_desired_status(&serde_json::json!({"active": {
            "commitSha": "abc", "contentDigest": "d", "resourcesAvailable": true,
            "resourceCounts": {"Machine": 2}
        }}));
        assert!(held.contains("Machine: 2"), "{held}");
        assert_eq!(
            super::render_desired_resources(&serde_json::json!({"items": [], "page": {}})),
            "No desired resources.\n"
        );
    }

    #[test]
    fn skills_catalog_commands_target_catalog_api_and_wrap_content() {
        let create = parse(&[
            "skills".into(),
            "catalog".into(),
            "create".into(),
            "--content-json".into(),
            r#"{"name":"demo"}"#.into(),
        ])
        .unwrap();
        let (method, path, _, body) = request_for(&create.command).unwrap();
        assert_eq!(method, reqwest::Method::POST);
        assert_eq!(path, "/api/v1/skills/catalog");
        assert_eq!(body.unwrap()["content"]["name"], "demo");
        let publish = parse(&[
            "skills".into(),
            "catalog".into(),
            "publish".into(),
            "entry".into(),
        ])
        .unwrap();
        let (method, path, _, _) = request_for(&publish.command).unwrap();
        assert_eq!(method, reqwest::Method::POST);
        assert_eq!(path, "/api/v1/skills/catalog/entry/publish");
        let rollout = parse(&[
            "skills".into(),
            "catalog".into(),
            "rollout".into(),
            "--request-json".into(),
            r#"{"versionId":"entry@digest"}"#.into(),
        ])
        .unwrap();
        let (method, path, _, body) = request_for(&rollout.command).unwrap();
        assert_eq!(method, reqwest::Method::POST);
        assert_eq!(path, "/api/v1/skills/catalog/rollouts");
        assert_eq!(body.unwrap()["versionId"], "entry@digest");
    }

    #[test]
    fn skill_removal_cli_requires_yes_and_sends_explicit_confirmation() {
        let args = [
            "skills",
            "remove",
            "box",
            "--endpoint",
            "ssh",
            "--auth",
            "agent",
            "--reference",
            "db",
        ];
        assert!(
            parse(&args.map(str::to_owned))
                .unwrap_err()
                .message
                .contains("explicit --yes")
        );
        let invocation = parse(
            &[
                "skills",
                "remove",
                "box",
                "--endpoint",
                "ssh",
                "--auth",
                "agent",
                "--reference",
                "db",
                "--yes",
                "--dry-run",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        let body = request_for(&invocation.command).unwrap().3.unwrap();
        assert_eq!(body["operation"], "remove");
        assert_eq!(body["confirm"], true);
        assert_eq!(body["dryRun"], true);
    }

    #[test]
    fn skill_library_cli_builds_typed_operation_requests() {
        let install = parse(
            &[
                "skills",
                "install",
                "box",
                "--endpoint",
                "ssh",
                "--auth",
                "agent",
                "--reference",
                "org/repo/skill",
                "--git",
                "--name",
                "Friendly",
                "--sync-preset",
                "default",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        let body = request_for(&install.command).unwrap().3.unwrap();
        assert_eq!(body["operation"], "install");
        assert_eq!(body["git"], true);
        assert_eq!(body["name"], "Friendly");
        assert_eq!(body["syncPreset"], "default");

        let adopt = parse(
            &[
                "skills",
                "adopt",
                "box",
                "--endpoint",
                "ssh",
                "--auth",
                "agent",
                "--path",
                "/tmp/one",
                "--path-batch",
                "/tmp/two",
                "--source-url",
                "https://example.invalid/repo",
                "--git-subpath",
                "skills/sub",
                "--dry-run",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        let body = request_for(&adopt.command).unwrap().3.unwrap();
        assert_eq!(body["operation"], "adopt");
        assert_eq!(body["path"], "/tmp/one");
        assert_eq!(body["paths"][0], "/tmp/two");
        assert_eq!(body["gitSubpath"], "skills/sub");
        assert_eq!(body["dryRun"], true);

        let invocation = parse(
            &[
                "skills",
                "set-source",
                "box",
                "--endpoint",
                "ssh",
                "--auth",
                "agent",
                "--reference",
                "db",
                "--source-url",
                "https://example.invalid/org/repo",
                "--path",
                "skills/db",
                "--branch",
                "main",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        let body = request_for(&invocation.command).unwrap().3.unwrap();
        assert_eq!(body["operation"], "set-source");
        assert_eq!(body["reference"], "db");
        assert_eq!(body["sourceUrl"], "https://example.invalid/org/repo");
        assert_eq!(body["path"], "skills/db");
        assert_eq!(body["branch"], "main");

        let invocation = parse(
            &[
                "skills",
                "preset-delete",
                "box",
                "--endpoint",
                "ssh",
                "--auth",
                "agent",
                "--reference",
                "preset",
                "--yes",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        let body = request_for(&invocation.command).unwrap().3.unwrap();
        assert_eq!(body["operation"], "presets.delete");
        assert_eq!(body["confirm"], true);
    }

    #[test]
    fn skills_text_renderer_reads_the_snapshot_and_paginated_matrix() {
        let snapshot = serde_json::json!({
            "machineId": "box",
            "availability": "available",
            "data": {"skills": [{"id": "hello", "name": "Hello", "deployedTo": ["claude_code"]}]}
        });
        assert!(render_skills(&snapshot).contains("Hello (hello) → claude_code"));
        let page = serde_json::json!({"items": [snapshot]});
        assert!(render_skills(&page).contains("box: available"));
    }

    #[test]
    fn skills_matrix_text_mode_collects_every_page() {
        let first = serde_json::json!({
            "items": [{"machineId": "m-1", "availability": "available", "data": {"skills": []}}],
            "page": {"limit": 1, "nextCursor": "m-1"}
        });
        let merged = merge_skills_matrix_pages(first, |cursor, limit| {
            assert_eq!(cursor, "m-1");
            assert_eq!(limit, 1);
            Ok(serde_json::json!({
                "items": [{"machineId": "m-2", "availability": "absent", "data": {"skills": []}}],
                "page": {"limit": 1, "nextCursor": null}
            }))
        })
        .unwrap();
        let rendered = render_skills(&merged);
        assert!(rendered.contains("m-1: available"));
        assert!(rendered.contains("m-2: absent"));
        assert_eq!(merged["items"].as_array().unwrap().len(), 2);
        assert!(merged["page"]["nextCursor"].is_null());
    }

    #[test]
    fn transient_event_stream_http_statuses_retry_and_auth_errors_stop() {
        assert!(retryable_event_stream_status(
            reqwest::StatusCode::TOO_MANY_REQUESTS
        ));
        assert!(retryable_event_stream_status(
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        ));
        assert!(!retryable_event_stream_status(
            reqwest::StatusCode::FORBIDDEN
        ));
        assert!(!retryable_event_stream_status(
            reqwest::StatusCode::NOT_FOUND
        ));
    }

    #[test]
    fn fake_controller_stream_dispatches_events_and_resumes_from_last_id() {
        let client = reqwest::blocking::Client::builder().build().unwrap();
        let (url, server) =
            fake_controller(200, "event: machine.changed\nid: epoch:1\ndata:  \n\n");
        let response = event_stream_request(&client, &url, None).unwrap();
        assert!(response.status().is_success());
        let request = server.join().unwrap();
        assert!(request.contains("GET /api/v1/events HTTP/1.1"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("accept: text/event-stream")
        );
        let mut frames = Vec::new();
        read_sse_events(&mut std::io::BufReader::new(response), |kind, id| {
            frames.push((kind.to_owned(), id.map(str::to_owned)));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            frames,
            [("machine.changed".to_owned(), Some("epoch:1".to_owned()))]
        );

        let (url, server) = fake_controller(200, "event: gap\nid: epoch:2\ndata:  \n\n");
        let response = event_stream_request(&client, &url, Some("epoch:1")).unwrap();
        assert!(response.status().is_success());
        assert!(
            server
                .join()
                .unwrap()
                .to_ascii_lowercase()
                .contains("last-event-id: epoch:1")
        );
        let mut frames = Vec::new();
        read_sse_events(&mut std::io::BufReader::new(response), |kind, id| {
            if kind == "gap" {
                frames.push((kind.to_owned(), id.map(str::to_owned)));
                return Err(super::CliError {
                    message: format!("replay gap at {}", id.unwrap_or("unknown")),
                });
            }
            frames.push((kind.to_owned(), id.map(str::to_owned)));
            Ok(())
        })
        .unwrap_err();
        assert_eq!(frames, [("gap".to_owned(), Some("epoch:2".to_owned()))]);

        let (url, server) =
            fake_controller(403, r#"{"code":"denied","message":"events.read required"}"#);
        let response = event_stream_request(&client, &url, None).unwrap();
        assert!(
            server
                .join()
                .unwrap()
                .contains("GET /api/v1/events HTTP/1.1")
        );
        let error = event_stream_http_error(response);
        assert!(error.message.contains("403, denied"));
        assert!(error.message.contains("events.read required"));
    }
}

/// The install command's `--wait`: chase the install operation to a terminal
/// state and answer with its outcome — connected, or the bounded failure
/// reason.
fn follow_install_wait(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    body: Value,
) -> Result<Value, CliError> {
    let Command::MachinesInstallNode {
        wait: true,
        poll_timeout,
        ..
    } = &invocation.command
    else {
        return Ok(body);
    };
    let operation_id = body["data"]["id"].as_str().unwrap_or_default().to_owned();
    if operation_id.is_empty() {
        return Err(CliError {
            message: "the controller did not answer with an operation id".to_owned(),
        });
    }
    wait_for_operation(client, invocation, &operation_id, *poll_timeout)
}

/// The destructive command's two-step flow: the review's answer carries
/// the token; the run request presents it with the identical payload, so
/// what runs is what was reviewed.
fn follow_review(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    body: Value,
) -> Result<Value, CliError> {
    let Command::ProxmoxDestructive {
        action,
        account_id,
        node,
        vmid,
        ..
    } = &invocation.command
    else {
        return Ok(body);
    };
    let Some(token) = body["data"]["reviewToken"].as_str() else {
        return Err(CliError {
            message: "the review did not answer with a token".to_owned(),
        });
    };
    // The reviewed params are the ones the controller echoed back: reusing
    // them guarantees the run's bytes match the reviewed bytes.
    let params_value = body["data"]["params"].clone();
    let run_body = serde_json::json!({
        "node": node,
        "reviewToken": token,
        "params": params_value,
        "timeoutSeconds": 300,
    });
    let correlation_id = uuid::Uuid::now_v7().to_string();
    send(
        client,
        invocation,
        reqwest::Method::POST,
        &format!("/api/v1/proxmox/accounts/{account_id}/guests/{vmid}/{action}/run"),
        &[],
        Some(&run_body),
        correlation_id,
    )
}

/// The `--wait` stages chase their own operation to a terminal state and
/// then answer with the refreshed draft: the review surface, not the
/// operation.
fn follow_wait_stage(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    body: Value,
) -> Result<Value, CliError> {
    let (Command::MachinesOnboardTest {
        id,
        wait: true,
        timeout,
    }
    | Command::MachinesOnboardDiscover {
        id,
        wait: true,
        timeout,
    }) = &invocation.command
    else {
        return Ok(body);
    };
    let operation_id = body["data"]["id"].as_str().unwrap_or_default().to_owned();
    wait_for_operation(client, invocation, &operation_id, *timeout)?;
    send(
        client,
        invocation,
        reqwest::Method::GET,
        &format!("/api/v1/machines/onboarding/drafts/{id}"),
        &[],
        None,
        uuid::Uuid::now_v7().to_string(),
    )
}

/// Polls a checkout operation to a terminal state when `--wait` was
/// supplied, then answers the operation's own body.
fn follow_checkout_wait(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    body: Value,
) -> Result<Value, CliError> {
    let wait = match &invocation.command {
        Command::ProjectsDiscover { wait, timeout, .. }
        | Command::ProjectsClone { wait, timeout, .. }
        | Command::ProjectsPull { wait, timeout, .. }
        | Command::ProjectsStatus { wait, timeout, .. }
        | Command::ProjectsWriteConfig { wait, timeout, .. }
        | Command::SkillsProbe { wait, timeout, .. }
        | Command::SkillsDeploy { wait, timeout, .. }
        | Command::SkillsUndeploy { wait, timeout, .. }
        | Command::SkillsLibraryOperation { wait, timeout, .. }
        | Command::FrogenvOperation { wait, timeout, .. }
        | Command::MiseOperation { wait, timeout, .. }
        | Command::ProjectsReady { wait, timeout, .. }
        | Command::ApplyWorkflow { wait, timeout, .. }
        | Command::ApplyPlan { wait, timeout, .. }
        | Command::ProxmoxLifecycle { wait, timeout, .. }
        | Command::ProxmoxDestructive { wait, timeout, .. }
        | Command::ImagesBuild { wait, timeout, .. }
        | Command::DesiredMutate { wait, timeout, .. } => (*wait, *timeout),
        _ => return Ok(body),
    };
    if !wait.0 {
        return Ok(body);
    }
    let operation_id = body["data"]["id"].as_str().unwrap_or_default().to_owned();
    if operation_id.is_empty() {
        return Ok(body);
    }
    wait_for_operation(client, invocation, &operation_id, wait.1.unwrap_or(300))
}

/// Renders one decoded payload for the invocation's output mode.
fn render(invocation: &Invocation, payload: &Value) -> String {
    match invocation.output {
        Output::Json => serde_json::to_string_pretty(payload)
            .unwrap_or_else(|error| format!("{{\"code\":\"internal\",\"message\":\"{error}\"}}")),
        Output::Text => match invocation.command {
            // The machine surface has its own renderer: an empty page must
            // say "no machines", not borrow the operations table.
            Command::MachinesList { .. }
            | Command::MachinesGet { .. }
            | Command::MachinesLinkGuest { .. }
            | Command::MachinesUnlinkGuest { .. } => render_machines(Some(payload)),
            Command::AuditList { .. } => render_audit(Some(payload)),
            Command::SkillsList { .. } | Command::SkillsMatrix => render_skills(payload),
            Command::SkillsCatalog { .. } => render_catalog(payload),
            Command::Plan { .. } => render_plan(payload),
            Command::DesiredStatus => render_desired_status(payload),
            Command::DesiredSourceGet
            | Command::DesiredSourceSet { .. }
            | Command::DesiredSourceCredential => render_desired_source(payload),
            Command::DesiredHistory => render_desired_history(payload),
            Command::DesiredSettings | Command::DesiredSettingsSet { .. } => {
                render_desired_settings(payload)
            }
            Command::DesiredResources { .. } => render_desired_resources(payload),
            Command::MachinesOnboardList { .. }
            | Command::MachinesOnboardGet { .. }
            | Command::MachinesOnboardCreate { .. }
            | Command::MachinesOnboardConfirm { .. }
            | Command::MachinesOnboardTest { .. }
            | Command::MachinesOnboardDiscover { .. }
            | Command::MachinesOnboardAdd { .. }
            | Command::MachinesOnboardCancel { .. }
            | Command::TailnetImport { .. } => render_onboarding(Some(payload)),
            Command::ProjectsCreate { .. } | Command::ProjectsUpdate { .. } => {
                render_project_mutation(payload)
            }
            Command::ProjectsDelete { .. } => render_project_deleted(),
            Command::ProjectsList { .. }
            | Command::ProjectsGet { .. }
            | Command::ProjectsDiscover { .. }
            | Command::ProjectsRecord { .. } => render_projects(Some(payload)),
            Command::ImagesBuilds { .. } => render_image_builds(Some(payload)),
            Command::ImagesRecipes
            | Command::ImagesBuildShow { .. }
            | Command::ImagesCreate { .. }
            | Command::ImagesPublish { .. }
            | Command::ImagesVersions { .. }
            | Command::ImagesVersion { .. }
            | Command::ImagesPromote { .. }
            | Command::ImagesAddressClear { .. }
            | Command::ImagesBuild { .. } => render_images(Some(payload)),
            Command::ImagesAddresses => render_build_addresses(payload),
            Command::ImagesSecretList => render_image_secrets(payload),
            Command::ImagesSecretSet { .. } | Command::ImagesSecretRemove { .. } => {
                render_images(Some(payload))
            }
            Command::TailnetStatus
            | Command::TailnetConfigure { .. }
            | Command::TailnetClear
            | Command::TailnetDevices { .. } => render_tailnet(Some(payload)),
            Command::ProxmoxAccounts
            | Command::ProxmoxCreate { .. }
            | Command::ProxmoxDelete { .. }
            | Command::ProxmoxObserve { .. }
            | Command::ProxmoxConfirm { .. }
            | Command::ProxmoxDiscover { .. }
            | Command::ProxmoxGuests { .. }
            | Command::ProxmoxObserveGuest { .. } => render_proxmox(Some(payload)),
            Command::ProxmoxNodes { .. } => render_proxmox_nodes(Some(payload)),
            Command::Accounts(_) => accounts::render(payload),
            Command::Registry(_) => registry::render(payload),
            Command::Requests(_) => requests::render(payload),
            Command::Dns(_) => dns::render(payload),
            Command::Hardware(_) => hardware::render(payload),
            Command::LabHardware(_) => lab_hardware::render(payload),
            Command::MachineUsb(_) => machine_usb::render(payload),
            Command::MachineRemove(_) | Command::NodesRevoke { .. } => {
                machine_remove::render(payload)
            }
            Command::MachinesJoin(_) => machine_join::render(payload),
            Command::Node(_) => node_install::render(payload),
            Command::SystemSshPublicKey => payload["publicKey"].as_str().unwrap_or("-").to_owned(),
            Command::MachineAccess(_) => machine_access::render(payload),
            Command::Services(ref action) => services::render_for(action, payload),
            Command::ProxmoxTasks { .. } => proxmox_tasks::render(payload),
            Command::ProxmoxPrivileges { .. } => proxmox_privileges::render(payload),
            Command::ProxmoxConsole { .. } => proxmox_console::render(payload),
            Command::LabArtifacts { .. } => render_lab_artifacts(payload),
            Command::CredentialsIssue { .. }
            | Command::CredentialsList
            | Command::CredentialsRevoke { .. } => render_credentials(payload),
            Command::LabPools | Command::LabPoolShow { .. } | Command::LabPoolCreate { .. } => {
                render_lab_pools(payload)
            }
            _ => render_text(Some(payload)),
        },
    }
}

fn render_credentials(payload: &Value) -> String {
    use std::fmt::Write as _;
    let line = |output: &mut String, item: &Value| {
        let _ = writeln!(
            output,
            "{}  {}  {}  expires {}  templates [{}]  versions [{}]",
            item["id"].as_str().unwrap_or("?"),
            item["owner"].as_str().unwrap_or("?"),
            item["status"].as_str().unwrap_or("?"),
            item["expiresAt"],
            join_strings(&item["templates"]),
            join_strings(&item["versions"]),
        );
    };
    let mut output = String::new();
    if let Some(items) = payload["items"].as_array() {
        if items.is_empty() {
            return "No delegated credentials.\n".to_owned();
        }
        for item in items {
            line(&mut output, item);
        }
        return output;
    }
    line(&mut output, payload);
    if let Some(token) = payload["token"].as_str() {
        let _ = writeln!(
            output,
            "Token (shown once; store it now, it cannot be read again):\n{token}"
        );
    }
    output
}

fn join_strings(value: &Value) -> String {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_desired_status(payload: &Value) -> String {
    use std::fmt::Write as _;
    let active = &payload["active"];
    if active.is_null() {
        return "No desired revision is active.\n".to_owned();
    }
    let mut output = format!(
        "Active revision {} (digest {})\n",
        active["commitSha"].as_str().unwrap_or("?"),
        active["contentDigest"].as_str().unwrap_or("?"),
    );
    if active["resourcesAvailable"].as_bool() == Some(true) {
        if let Some(counts) = active["resourceCounts"].as_object() {
            for (kind, count) in counts {
                let _ = writeln!(output, "  {kind}: {count}");
            }
        }
    } else {
        output.push_str("  Its resources are not held; fetch the revision again.\n");
    }
    output
}

fn render_plan(payload: &Value) -> String {
    use std::fmt::Write as _;
    let mut output = format!(
        "Plan {} for revision {}\n",
        payload["planId"].as_str().unwrap_or("?"),
        payload["revision"]["commitSha"].as_str().unwrap_or("?"),
    );
    let actions = payload["actions"].as_array().cloned().unwrap_or_default();
    if actions.is_empty() {
        output.push_str("Nothing to do.\n");
    }
    for action in &actions {
        let _ = writeln!(
            output,
            "{}. {} {}{}",
            action["order"],
            action["kind"].as_str().unwrap_or("?"),
            action["difference"]["identity"].as_str().unwrap_or("?"),
            if action["requiresApproval"].as_bool() == Some(true) {
                " (needs approval)"
            } else {
                ""
            },
        );
    }
    for difference in payload["unactionable"].as_array().into_iter().flatten() {
        let _ = writeln!(
            output,
            "not acting on {} [{}]: {}",
            difference["identity"].as_str().unwrap_or("?"),
            difference["state"].as_str().unwrap_or("?"),
            difference["reason"].as_str().unwrap_or(""),
        );
    }
    output
}

fn render_desired_source(payload: &Value) -> String {
    use std::fmt::Write as _;
    let mut output = String::new();
    match payload["remote"].as_str() {
        Some(remote) => {
            let _ = writeln!(output, "Remote: {remote}");
        }
        None if payload["credentialRef"].is_null() => {
            output.push_str("No desired-source remote is configured.\n");
        }
        None => {}
    }
    if let Some(reference) = payload["credentialRef"].as_str() {
        let _ = writeln!(output, "Credential reference: {reference}");
    }
    output
}

fn render_desired_settings(payload: &Value) -> String {
    format!(
        "registry.autoActivate: {}\nregistry.changeMode: {}\n",
        payload["autoActivate"].as_bool().unwrap_or(true),
        payload["changeMode"].as_str().unwrap_or("pull-request"),
    )
}

fn render_desired_history(payload: &Value) -> String {
    use std::fmt::Write as _;
    let items = payload["items"].as_array().cloned().unwrap_or_default();
    if items.is_empty() {
        return "No desired revisions have been recorded.\n".to_owned();
    }
    let mut output = String::new();
    for item in &items {
        let _ = writeln!(
            output,
            "{} {} {}",
            if item["active"].as_bool() == Some(true) {
                "*"
            } else {
                " "
            },
            item["commitSha"].as_str().unwrap_or("?"),
            item["contentDigest"].as_str().unwrap_or("?"),
        );
    }
    output
}

fn render_desired_resources(payload: &Value) -> String {
    use std::fmt::Write as _;
    let items = payload["items"].as_array().cloned().unwrap_or_default();
    if items.is_empty() {
        return "No desired resources.\n".to_owned();
    }
    let mut output = String::new();
    for item in &items {
        let _ = writeln!(
            output,
            "{} {} {}",
            item["kind"].as_str().unwrap_or("?"),
            item["id"].as_str().unwrap_or("?"),
            item["name"].as_str().unwrap_or("?"),
        );
    }
    if let Some(cursor) = payload["page"]["nextCursor"].as_str() {
        let _ = writeln!(output, "More: --cursor {cursor}");
    }
    output
}

fn render_skills(payload: &Value) -> String {
    use std::fmt::Write as _;
    let rows = payload
        .get("items")
        .and_then(Value::as_array)
        .or_else(|| payload.as_array())
        .cloned()
        .unwrap_or_else(|| vec![payload.clone()]);
    if rows.is_empty() {
        return "No skills observations.\n".to_owned();
    }
    let mut output = String::new();
    for row in rows {
        let machine = row["machineId"].as_str().unwrap_or("?");
        let status = row["availability"].as_str().unwrap_or("unknown");
        let stale = row["stale"].as_bool().unwrap_or(false);
        let _ = writeln!(
            output,
            "{machine}: {status}{}",
            if stale { " (stale)" } else { "" }
        );
        for skill in row["data"]["skills"].as_array().into_iter().flatten() {
            let agents = skill["deployedTo"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                output,
                "  {} ({}) → {agents}",
                skill["name"].as_str().unwrap_or("?"),
                skill["id"].as_str().unwrap_or("?")
            );
        }
    }
    output
}

fn render_catalog(payload: &Value) -> String {
    use std::fmt::Write as _;
    let data = payload.get("data").unwrap_or(payload);
    let rows = data
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .or_else(|| data.get("content").map(|_| vec![data.clone()]))
        .unwrap_or_default();
    if rows.is_empty() {
        return "No skill catalog entries.\n".to_owned();
    }
    let mut output = String::from("NAME\tID\tSOURCE\tPUBLISHED\tDESCRIPTION\n");
    for row in rows {
        let content = row.get("content").unwrap_or(&row);
        let name = content["name"].as_str().unwrap_or("unknown");
        let id = row["id"].as_str().unwrap_or("unknown");
        let source = match content["source"]["kind"].as_str() {
            Some("authored") => "authored",
            Some("referenced") => "referenced",
            _ => "unknown",
        };
        let published = row["publishedFrom"].as_str().unwrap_or("never");
        let description = content["description"].as_str().unwrap_or_default();
        let _ = writeln!(output, "{name}\t{id}\t{source}\t{published}\t{description}");
    }
    output
}

/// The controller request for one command: method, path, query, and body,
/// in API order.
#[allow(clippy::too_many_lines)]
fn request_for(command: &Command) -> Result<RequestShape, CliError> {
    Ok(match command {
        // `status` took one of the two routes above.
        Command::Status => unreachable!("the status command returned before dispatch"),
        Command::Events => unreachable!("the events command streams before request dispatch"),
        Command::Help { .. } => unreachable!("help is answered before request dispatch"),
        Command::System => (
            reqwest::Method::GET,
            "/api/v1/system".to_owned(),
            Vec::new(),
            None,
        ),
        Command::SkillsList { machine } => (
            reqwest::Method::GET,
            format!("/api/v1/machines/{machine}/skills"),
            Vec::new(),
            None,
        ),
        Command::SkillsMatrix => (
            reqwest::Method::GET,
            "/api/v1/skills/matrix".to_owned(),
            Vec::new(),
            None,
        ),
        Command::DesiredSourceGet => (
            reqwest::Method::GET,
            "/api/v1/desired/source".to_owned(),
            Vec::new(),
            None,
        ),
        Command::DesiredSourceSet {
            remote,
            credential_ref,
        } => (
            reqwest::Method::PUT,
            "/api/v1/desired/source".to_owned(),
            Vec::new(),
            Some(match credential_ref {
                Some(reference) => {
                    serde_json::json!({ "remote": remote, "credentialRef": reference })
                }
                None => serde_json::json!({ "remote": remote }),
            }),
        ),
        Command::DesiredSourceCredential => (
            reqwest::Method::POST,
            "/api/v1/desired/source/credential".to_owned(),
            Vec::new(),
            Some(serde_json::json!({
                "value": read_stdin_to_eof("the Git credential (token or private key)")?,
            })),
        ),
        Command::DesiredSettings => (
            reqwest::Method::GET,
            "/api/v1/desired/settings".to_owned(),
            Vec::new(),
            None,
        ),
        Command::DesiredSettingsSet {
            auto_activate,
            change_mode,
        } => {
            let mut body = serde_json::Map::new();
            if let Some(value) = auto_activate {
                body.insert("autoActivate".to_owned(), Value::Bool(*value));
            }
            if let Some(mode) = change_mode {
                body.insert("changeMode".to_owned(), Value::String(mode.clone()));
            }
            (
                reqwest::Method::PUT,
                "/api/v1/desired/settings".to_owned(),
                Vec::new(),
                Some(Value::Object(body)),
            )
        }
        Command::DesiredHistory => (
            reqwest::Method::GET,
            "/api/v1/desired/history".to_owned(),
            Vec::new(),
            None,
        ),
        Command::DesiredMutate {
            action,
            commit_sha,
            content_digest,
            ..
        } => (
            reqwest::Method::POST,
            format!("/api/v1/desired/{action}"),
            Vec::new(),
            Some(match content_digest {
                Some(digest) => {
                    serde_json::json!({ "commitSha": commit_sha, "contentDigest": digest })
                }
                None => serde_json::json!({ "commitSha": commit_sha }),
            }),
        ),
        Command::DesiredStatus => (
            reqwest::Method::GET,
            "/api/v1/desired/revision".to_owned(),
            Vec::new(),
            None,
        ),
        Command::DesiredResources {
            kind,
            cursor,
            limit,
        } => {
            let mut query = Vec::new();
            if let Some(kind) = kind {
                query.push(("kind", kind.clone()));
            }
            if let Some(cursor) = cursor {
                query.push(("cursor", cursor.clone()));
            }
            if let Some(limit) = limit {
                query.push(("limit", limit.to_string()));
            }
            (
                reqwest::Method::GET,
                "/api/v1/desired/resources".to_owned(),
                query,
                None,
            )
        }
        Command::SkillsCatalog {
            action,
            id,
            content,
        } => {
            let path = match action.as_str() {
                "list" | "create" => "/api/v1/skills/catalog".to_owned(),
                "rollout-plan" => "/api/v1/skills/catalog/rollout-plan".to_owned(),
                "rollout-rollout" => "/api/v1/skills/catalog/rollouts".to_owned(),
                "get" | "update" | "publish" | "versions" => {
                    let id = id.as_deref().ok_or_else(|| CliError {
                        message: "catalog id is required".to_owned(),
                    })?;
                    if action == "versions" {
                        format!("/api/v1/skills/catalog/{id}/versions")
                    } else if action == "publish" {
                        format!("/api/v1/skills/catalog/{id}/publish")
                    } else {
                        format!("/api/v1/skills/catalog/{id}")
                    }
                }
                _ => {
                    return Err(CliError {
                        message: format!("unknown catalog action {action:?}"),
                    });
                }
            };
            let method = match action.as_str() {
                "create" | "publish" | "rollout-plan" | "rollout-rollout" => reqwest::Method::POST,
                "update" => reqwest::Method::PUT,
                _ => reqwest::Method::GET,
            };
            let body = content.as_ref().map(|content| {
                if action.starts_with("rollout-") {
                    content.clone()
                } else {
                    serde_json::json!({"content": content})
                }
            });
            (method, path, Vec::new(), body)
        }
        Command::OperationsList { .. } => {
            let limit = match command {
                Command::OperationsList { limit: Some(limit) } => format!("?limit={limit}"),
                _ => String::new(),
            };
            (
                reqwest::Method::GET,
                format!("/api/v1/operations{limit}"),
                Vec::new(),
                None,
            )
        }
        Command::OperationsGet { id } => (
            reqwest::Method::GET,
            format!("/api/v1/operations/{id}"),
            Vec::new(),
            None,
        ),
        Command::OperationsCancel { id } => (
            reqwest::Method::POST,
            format!("/api/v1/operations/{id}/cancel"),
            Vec::new(),
            None,
        ),
        Command::AuditList {
            actor,
            action,
            resource,
            outcome,
            from,
            to,
            cursor,
            limit,
        } => (
            reqwest::Method::GET,
            "/api/v1/audit".to_owned(),
            audit_list_query(
                actor.as_ref(),
                action.as_ref(),
                resource.as_ref(),
                outcome.as_ref(),
                *from,
                *to,
                cursor.as_ref(),
                *limit,
            ),
            None,
        ),
        Command::MachinesList {
            tag,
            group,
            capability,
            status,
            cursor,
            limit,
        } => (
            reqwest::Method::GET,
            "/api/v1/machines".to_owned(),
            machines_list_query(
                tag.as_ref(),
                group.as_ref(),
                capability.as_ref(),
                status.as_ref(),
                cursor.as_ref(),
                *limit,
            ),
            None,
        ),
        Command::MachinesGet { id } => (
            reqwest::Method::GET,
            format!("/api/v1/machines/{id}"),
            Vec::new(),
            None,
        ),
        Command::MachinesLinkGuest {
            id,
            account,
            kind,
            vmid,
        } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/{id}/guest-link"),
            Vec::new(),
            Some(serde_json::json!({"accountId": account, "guestKind": kind, "vmid": vmid})),
        ),
        Command::MachinesUnlinkGuest { id } => (
            reqwest::Method::DELETE,
            format!("/api/v1/machines/{id}/guest-link"),
            Vec::new(),
            None,
        ),
        command @ (Command::MachinesOnboardCreate { .. }
        | Command::MachinesOnboardList { .. }
        | Command::MachinesOnboardGet { .. }
        | Command::MachinesOnboardTest { .. }
        | Command::MachinesOnboardDiscover { .. }
        | Command::MachinesOnboardConfirm { .. }
        | Command::MachinesOnboardAdd { .. }
        | Command::MachinesOnboardCancel { .. }) => onboard_request(command),
        Command::MachinesInstallNode { .. } => install_node_request(command),
        Command::ProjectsList {
            remote_prefix,
            name_substring,
            limit,
        } => (
            reqwest::Method::GET,
            "/api/v1/projects".to_owned(),
            {
                let mut query = Vec::new();
                if let Some(prefix) = remote_prefix {
                    query.push(("remotePrefix", prefix.clone()));
                }
                if let Some(substring) = name_substring {
                    query.push(("nameSubstring", substring.clone()));
                }
                if let Some(limit) = limit {
                    query.push(("limit", limit.to_string()));
                }
                query
            },
            None,
        ),
        Command::ProjectsGet { id } => (
            reqwest::Method::GET,
            format!("/api/v1/projects/{id}"),
            Vec::new(),
            None,
        ),
        Command::ProjectsCreate {
            remote,
            name,
            description,
        } => {
            let mut body = serde_json::json!({ "remote": remote, "name": name });
            if let Some(description) = description {
                body["description"] = serde_json::json!(description);
            }
            (
                reqwest::Method::POST,
                "/api/v1/projects".to_owned(),
                Vec::new(),
                Some(body),
            )
        }
        Command::ProjectsUpdate {
            id,
            name,
            description,
        } => {
            // An absent description means "keep the current one": the API
            // treats a missing field as no change.
            let body = match description {
                Some(description) => {
                    serde_json::json!({ "name": name, "description": description })
                }
                None => serde_json::json!({ "name": name }),
            };
            (
                reqwest::Method::PATCH,
                format!("/api/v1/projects/{id}"),
                Vec::new(),
                Some(body),
            )
        }
        Command::ProjectsDelete { id } => (
            reqwest::Method::DELETE,
            format!("/api/v1/projects/{id}"),
            Vec::new(),
            None,
        ),
        Command::ProjectsReady {
            id,
            machine,
            endpoint,
            root,
            dry_run,
            auth,
            ..
        } => (
            reqwest::Method::POST,
            format!("/api/v1/projects/{id}/ready"),
            Vec::new(),
            Some(serde_json::json!({
                "machineId": machine,
                "endpointId": endpoint,
                "auth": checkout_auth_value(auth),
                "root": root,
                "dryRun": dry_run,
                "timeoutSeconds": 1800,
            })),
        ),
        Command::ProjectsDiscover {
            id,
            machine,
            endpoint,
            auth,
            ..
        } => (
            reqwest::Method::POST,
            format!("/api/v1/projects/{id}/discoveries"),
            Vec::new(),
            Some(checkout_request_body(machine, endpoint, auth)),
        ),
        Command::ProjectsRecord { id, machine } => (
            reqwest::Method::POST,
            format!("/api/v1/projects/{id}/checkouts"),
            Vec::new(),
            Some(record_checkouts_body(machine)?),
        ),
        Command::ProjectsClone {
            id: _,
            machine,
            endpoint,
            root,
            branch,
            auth,
            ..
        } => (
            reqwest::Method::POST,
            "/api/v1/operations".to_owned(),
            Vec::new(),
            Some(checkout_operation_body(
                "projects.clone",
                machine,
                endpoint,
                auth,
                Some(root.clone()),
                branch.clone(),
            )),
        ),
        Command::ProjectsPull {
            id: _,
            machine,
            endpoint,
            root,
            auth,
            ..
        } => (
            reqwest::Method::POST,
            "/api/v1/operations".to_owned(),
            Vec::new(),
            Some(checkout_operation_body(
                "projects.pull",
                machine,
                endpoint,
                auth,
                Some(root.clone()),
                None,
            )),
        ),
        Command::ProjectsStatus {
            id: _,
            machine,
            endpoint,
            root,
            auth,
            ..
        } => (
            reqwest::Method::POST,
            "/api/v1/operations".to_owned(),
            Vec::new(),
            Some(checkout_operation_body(
                "projects.status",
                machine,
                endpoint,
                auth,
                Some(root.clone()),
                None,
            )),
        ),
        Command::ProjectsWriteConfig {
            id: _,
            machine,
            endpoint,
            root,
            file_name,
            auth,
            ..
        } => (
            reqwest::Method::POST,
            "/api/v1/operations".to_owned(),
            Vec::new(),
            Some(checkout_write_config_body(
                machine, endpoint, auth, root, file_name,
            )?),
        ),
        Command::SkillsProbe {
            machine,
            endpoint,
            auth,
            skills_root,
            artifact_url,
            artifact_sha256,
            ..
        } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/{machine}/skills/operations"),
            Vec::new(),
            Some(skills_request_body(
                machine,
                endpoint,
                auth,
                None,
                &[],
                skills_root.as_ref(),
                false,
                None,
                artifact_url.as_ref(),
                artifact_sha256.as_ref(),
            )),
        ),
        Command::SkillsDeploy {
            machine,
            endpoint,
            auth,
            skill,
            agents,
            skills_root,
            dry_run,
            ..
        } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/{machine}/skills/operations"),
            Vec::new(),
            Some(skills_request_body(
                machine,
                endpoint,
                auth,
                Some(skill.as_str()),
                agents,
                skills_root.as_ref(),
                *dry_run,
                Some("deploy"),
                None,
                None,
            )),
        ),
        Command::SkillsUndeploy {
            machine,
            endpoint,
            auth,
            skill,
            agents,
            skills_root,
            dry_run,
            ..
        } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/{machine}/skills/operations"),
            Vec::new(),
            Some(skills_request_body(
                machine,
                endpoint,
                auth,
                Some(skill.as_str()),
                agents,
                skills_root.as_ref(),
                *dry_run,
                Some("undeploy"),
                None,
                None,
            )),
        ),
        Command::SkillsLibraryOperation {
            machine,
            endpoint,
            auth,
            action,
            reference,
            references,
            source_url,
            path,
            paths,
            git_subpath,
            branch,
            name,
            description,
            icon,
            local,
            git,
            sync,
            sync_preset,
            force,
            agents,
            skills_root,
            dry_run,
            confirm,
            ..
        } => {
            let mut body = skills_request_body(
                machine,
                endpoint,
                auth,
                None,
                agents,
                skills_root.as_ref(),
                *dry_run,
                None,
                None,
                None,
            );
            body["operation"] = serde_json::json!(action.strip_prefix("skills.").unwrap_or(action));
            body["confirm"] = serde_json::json!(confirm);
            if let Some(reference) = reference {
                body["reference"] = serde_json::json!(reference);
            }
            if !references.is_empty() {
                body["references"] = serde_json::json!(references);
            }
            if let Some(source_url) = source_url {
                body["sourceUrl"] = serde_json::json!(source_url);
            }
            if let Some(path) = path {
                body["path"] = serde_json::json!(path);
            }
            if !paths.is_empty() {
                body["paths"] = serde_json::json!(paths);
            }
            if let Some(path) = git_subpath {
                body["gitSubpath"] = serde_json::json!(path);
            }
            if let Some(branch) = branch {
                body["branch"] = serde_json::json!(branch);
            }
            if let Some(name) = name {
                body["name"] = serde_json::json!(name);
            }
            if let Some(description) = description {
                body["description"] = serde_json::json!(description);
            }
            if let Some(icon) = icon {
                body["icon"] = serde_json::json!(icon);
            }
            if let Some(sync_preset) = sync_preset {
                body["syncPreset"] = serde_json::json!(sync_preset);
            }
            body["local"] = serde_json::json!(local);
            body["git"] = serde_json::json!(git);
            body["sync"] = serde_json::json!(sync);
            body["force"] = serde_json::json!(force);
            (
                reqwest::Method::POST,
                format!("/api/v1/machines/{machine}/skills/operations"),
                Vec::new(),
                Some(body),
            )
        }
        Command::FrogenvOperation {
            machine,
            endpoint,
            auth,
            action,
            root,
            command,
            ..
        } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/{machine}/frogenv/operations"),
            Vec::new(),
            Some(frogenv_request_body(
                machine,
                endpoint,
                auth,
                action,
                root.as_ref(),
                command,
            )),
        ),
        Command::MiseOperation {
            machine,
            endpoint,
            auth,
            action,
            tool,
            version,
            root,
            command,
            ..
        } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/{machine}/mise/operations"),
            Vec::new(),
            Some(mise_request_body(
                machine,
                endpoint,
                auth,
                action,
                tool.as_ref(),
                version.as_ref(),
                root.as_ref(),
                command,
            )),
        ),
        Command::ApplyWorkflow {
            machine,
            endpoint,
            auth,
            plan_id,
            ..
        } => {
            // The plan document may span multiple lines: read stdin to
            // EOF, then split it into its actions and approvals so both
            // request fields are populated.
            let document: serde_json::Value =
                serde_json::from_str(&read_stdin_to_end("the plan JSON")?).map_err(|error| {
                    CliError {
                        message: format!("the plan JSON is not valid: {error}"),
                    }
                })?;
            let actions = document.get("actions").cloned().ok_or_else(|| CliError {
                message: "the plan document must carry an actions array".to_owned(),
            })?;
            let approvals = document.get("approvals").cloned().unwrap_or_default();
            (
                reqwest::Method::POST,
                format!("/api/v1/machines/{machine}/apply"),
                Vec::new(),
                Some(serde_json::json!({
                    "machineId": machine,
                    "endpointId": endpoint,
                    "auth": checkout_auth_value(auth),
                    "planId": plan_id,
                    "actions": actions,
                    "approvals": approvals,
                    "timeoutSeconds": 1800,
                })),
            )
        }
        Command::Plan { machine } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/{machine}/plans"),
            Vec::new(),
            None,
        ),
        Command::ApplyPlan {
            machine,
            plan_id,
            endpoint,
            auth,
            approvals,
            timeout,
            ..
        } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/{machine}/plans/{plan_id}/apply"),
            Vec::new(),
            Some(serde_json::json!({
                "endpointId": endpoint,
                "auth": checkout_auth_value(auth),
                "approvals": approvals
                    .iter()
                    .map(|(order, kind)| serde_json::json!({"actionOrder": order, "kind": kind}))
                    .collect::<Vec<_>>(),
                "timeoutSeconds": timeout.unwrap_or(1800),
            })),
        ),
        Command::TailnetStatus => (
            reqwest::Method::GET,
            "/api/v1/tailnet/status".to_owned(),
            Vec::new(),
            None,
        ),
        Command::TailnetConfigure { client_id } => (
            reqwest::Method::PUT,
            "/api/v1/tailnet/config".to_owned(),
            Vec::new(),
            Some(serde_json::json!({
                "clientId": client_id,
                "clientSecret": read_stdin_line("the OAuth client secret")?,
            })),
        ),
        Command::TailnetClear => (
            reqwest::Method::DELETE,
            "/api/v1/tailnet/config".to_owned(),
            Vec::new(),
            None,
        ),
        Command::TailnetDevices { limit } => (
            reqwest::Method::GET,
            "/api/v1/tailnet/devices".to_owned(),
            limit
                .map(|limit| vec![("limit", limit.to_string())])
                .unwrap_or_default(),
            None,
        ),
        Command::Requests(action) => requests::request(action),
        Command::Dns(action) => dns::request(action),
        Command::Hardware(action) => hardware::request(action),
        Command::LabHardware(action) => lab_hardware::request(action),
        Command::MachineUsb(action) => machine_usb::request(action),
        Command::MachineRemove(args) => machine_remove::request(args)?,
        // Its first request depends on local state; `node` runs on its own.
        Command::Node(_) => (
            reqwest::Method::GET,
            "/api/v1/machines".to_owned(),
            Vec::new(),
            None,
        ),
        // The join's and the key read's first request: the controller key.
        Command::MachinesJoin(_) | Command::SystemSshPublicKey => (
            reqwest::Method::GET,
            machine_join::SSH_PUBLIC_KEY_PATH.to_owned(),
            Vec::new(),
            None,
        ),
        Command::NodesRevoke { machine_id, .. } => machine_remove::revoke_request(machine_id),
        Command::MachineAccess(action) => machine_access::request(action)?,
        Command::Services(action) => services::request(action)?,
        Command::Accounts(action) => {
            accounts::request(action, || read_stdin_line("the provider API token"))?
        }
        Command::Registry(action) => registry::request(action),
        Command::ProxmoxAccounts => (
            reqwest::Method::GET,
            "/api/v1/proxmox/accounts".to_owned(),
            Vec::new(),
            None,
        ),
        Command::ProxmoxCreate {
            name,
            host,
            port,
            token_id,
        } => {
            let mut body = serde_json::json!({
                "name": name,
                "host": host,
                "tokenId": token_id,
                "tokenSecret": read_stdin_line("the API token secret")?,
            });
            if let Some(port) = port {
                body["port"] = serde_json::json!(port);
            }
            (
                reqwest::Method::POST,
                "/api/v1/proxmox/accounts".to_owned(),
                Vec::new(),
                Some(body),
            )
        }
        Command::ProxmoxDelete { account_id } => (
            reqwest::Method::DELETE,
            format!("/api/v1/proxmox/accounts/{account_id}"),
            Vec::new(),
            None,
        ),
        Command::ProxmoxObserve { account_id } => (
            reqwest::Method::POST,
            format!("/api/v1/proxmox/accounts/{account_id}/observe"),
            Vec::new(),
            None,
        ),
        Command::ProxmoxConfirm {
            account_id,
            fingerprint,
        } => (
            reqwest::Method::POST,
            format!("/api/v1/proxmox/accounts/{account_id}/confirm"),
            Vec::new(),
            Some(serde_json::json!({ "fingerprint": fingerprint })),
        ),
        Command::ProxmoxDiscover { account_id } | Command::ProxmoxNodes { account_id } => (
            reqwest::Method::GET,
            format!("/api/v1/proxmox/accounts/{account_id}/discovery"),
            Vec::new(),
            None,
        ),
        Command::ProxmoxPrivileges { account_id } => (
            reqwest::Method::GET,
            proxmox_privileges::path(account_id),
            Vec::new(),
            None,
        ),
        Command::ProxmoxConsole {
            account_id,
            node,
            vmid,
        } => (
            reqwest::Method::POST,
            proxmox_console::path(account_id),
            Vec::new(),
            Some(proxmox_console::body(node, *vmid)),
        ),
        Command::ProxmoxGuests { account_id } => (
            reqwest::Method::GET,
            format!("/api/v1/proxmox/accounts/{account_id}/guests"),
            Vec::new(),
            None,
        ),
        Command::ProxmoxTasks {
            account_id,
            node,
            vmid,
            status,
            cursor,
            limit,
        } => proxmox_tasks::request(
            account_id,
            node.as_ref(),
            *vmid,
            status.as_ref(),
            cursor.as_ref(),
            *limit,
        ),
        Command::ProxmoxObserveGuest {
            account_id,
            vmid,
            machine_id,
        } => (
            reqwest::Method::POST,
            format!("/api/v1/proxmox/accounts/{account_id}/guests/{vmid}/observe"),
            Vec::new(),
            Some(serde_json::json!({ "machineId": machine_id })),
        ),
        Command::ProxmoxDestructive {
            action,
            account_id,
            node,
            vmid,
            params,
            ..
        } => {
            // Step one: the review. The run request is composed after the
            // review's token arrives (see follow_review). The parameters
            // arrive as JSON on standard input; the CLI never puts them
            // in argv.
            let text = match params.as_deref() {
                Some(text) => text.to_owned(),
                None => read_stdin_to_eof("the action parameters as JSON")?,
            };
            let params_value: serde_json::Value =
                serde_json::from_str(&text).map_err(|error| CliError {
                    message: format!("the action parameters are not valid JSON: {error}"),
                })?;
            (
                reqwest::Method::POST,
                format!("/api/v1/proxmox/accounts/{account_id}/guests/{vmid}/{action}/review"),
                Vec::new(),
                Some(serde_json::json!({
                    "node": node,
                    "params": params_value,
                })),
            )
        }
        Command::ImagesBuilds {
            version_id,
            limit,
            cursor,
        } => {
            let mut query: Vec<_> = version_id
                .iter()
                .map(|id| ("versionId", id.clone()))
                .collect();
            query.extend(limit.iter().map(|limit| ("limit", limit.to_string())));
            query.extend(cursor.iter().map(|cursor| ("cursor", cursor.clone())));
            (
                reqwest::Method::GET,
                "/api/v1/images/builds".to_owned(),
                query,
                None,
            )
        }
        Command::ImagesBuildShow { build_id } => (
            reqwest::Method::GET,
            format!("/api/v1/images/builds/{build_id}"),
            Vec::new(),
            None,
        ),
        Command::ImagesRecipes => (
            reqwest::Method::GET,
            "/api/v1/images/recipes".to_owned(),
            Vec::new(),
            None,
        ),
        Command::ImagesCreate {
            name,
            description,
            node,
            storage_pool,
            source,
        } => (
            reqwest::Method::POST,
            "/api/v1/images/recipes".to_owned(),
            Vec::new(),
            Some(serde_json::json!({
                "name": name,
                "description": description,
                "node": node,
                "storagePool": storage_pool,
                "source": source,
                "content": read_stdin_to_eof("the recipe content as JSON")?,
            })),
        ),
        Command::ImagesPublish {
            recipe_id,
            allow_insecure_tls,
        } => (
            reqwest::Method::POST,
            format!("/api/v1/images/recipes/{recipe_id}/publish"),
            Vec::new(),
            // Without the opt-in the request stays body-less, exactly as
            // before the option existed.
            allow_insecure_tls.then(|| serde_json::json!({ "allowInsecureTls": true })),
        ),
        Command::ImagesVersions { recipe_id } => (
            reqwest::Method::GET,
            format!("/api/v1/images/recipes/{recipe_id}/versions"),
            Vec::new(),
            None,
        ),
        Command::LabTemplates => (
            reqwest::Method::GET,
            "/api/v1/lab/templates".to_owned(),
            Vec::new(),
            None,
        ),
        Command::LabCreate {
            name,
            description,
            image_version_id,
            cores,
            memory_mib,
            disk_gib,
            readiness_probe,
            readiness_command,
            readiness_deadline_seconds,
            ttl_seconds,
            cleanup,
            audio,
            guest_os,
            ssh_user,
            interactive_user,
        } => {
            let mut body = serde_json::json!({
                "name": name,
                "description": description,
                "imageVersionId": image_version_id,
                "cores": cores,
                "memoryMib": memory_mib,
                "diskGib": disk_gib,
                "readinessProbe": readiness_probe,
                "readinessDeadlineSeconds": readiness_deadline_seconds,
                "ttlSeconds": ttl_seconds,
                "cleanup": cleanup,
            });
            if let Some(command) = &readiness_command {
                body["readinessCommand"] = serde_json::json!(command);
            }
            if let Some(guest_os) = &guest_os {
                body["guestOs"] = serde_json::json!(guest_os);
            }
            if let Some(ssh_user) = &ssh_user {
                body["sshUser"] = serde_json::json!(ssh_user);
            }
            if let Some(user) = &interactive_user {
                body["interactiveUser"] = serde_json::json!(user);
            }
            if let Some(device) = &audio {
                body["audio"] = serde_json::json!({ "device": device, "driver": "none" });
            }
            (
                reqwest::Method::POST,
                "/api/v1/lab/templates".to_owned(),
                Vec::new(),
                Some(body),
            )
        }
        Command::LabPublish { template_id } => (
            reqwest::Method::POST,
            format!("/api/v1/lab/templates/{template_id}/publish"),
            Vec::new(),
            None,
        ),
        Command::LabProvision { version_id } => (
            reqwest::Method::POST,
            format!("/api/v1/lab/versions/{version_id}/provision"),
            Vec::new(),
            None,
        ),
        Command::LabLeaseProvision {
            lease_id,
            account_id,
        } => (
            reqwest::Method::POST,
            format!("/api/v1/lab/leases/{lease_id}/provision"),
            Vec::new(),
            Some(match account_id {
                Some(account_id) => serde_json::json!({ "accountId": account_id }),
                None => serde_json::json!({}),
            }),
        ),
        Command::LabProvisions => (
            reqwest::Method::GET,
            "/api/v1/lab/provisions".to_owned(),
            Vec::new(),
            None,
        ),
        Command::LabLeases {
            project,
            purpose,
            purpose_prefix,
            states,
            owner,
        } => {
            let mut query = Vec::new();
            for (name, value) in [
                ("projectId", project),
                ("purpose", purpose),
                ("purposePrefix", purpose_prefix),
                ("owner", owner),
            ] {
                if let Some(value) = value {
                    query.push((name, value.clone()));
                }
            }
            query.extend(states.iter().map(|state| ("state", state.clone())));
            (
                reqwest::Method::GET,
                "/api/v1/lab/leases".to_owned(),
                query,
                None,
            )
        }
        Command::LabLeaseCreate {
            version_id,
            purpose,
            project,
            ..
        } => {
            let mut body = serde_json::json!({
                "templateVersionId": version_id,
                "purpose": purpose,
            });
            if let Some(project) = project {
                body["projectId"] = serde_json::json!(project);
            }
            (
                reqwest::Method::POST,
                "/api/v1/lab/leases".to_owned(),
                Vec::new(),
                Some(body),
            )
        }
        Command::LabNew {
            version_id,
            purpose,
            project,
            ..
        } => (
            reqwest::Method::POST,
            "/api/v1/lab/leases".to_owned(),
            Vec::new(),
            Some(serde_json::json!({
                "templateVersionId": version_id,
                "purpose": purpose,
                "projectId": project,
            })),
        ),
        Command::LabStatus { lease_id } => (
            reqwest::Method::GET,
            format!("/api/v1/lab/leases/{lease_id}"),
            Vec::new(),
            None,
        ),
        Command::LabExec {
            lease_id,
            script,
            timeout,
            session,
            ..
        } => {
            let mut body = serde_json::json!({
                "script": script,
                "timeoutSeconds": timeout.unwrap_or(60),
            });
            if let Some(session) = session {
                body["session"] = serde_json::json!(session);
            }
            (
                reqwest::Method::POST,
                format!("/api/v1/lab/leases/{lease_id}/exec"),
                Vec::new(),
                Some(body),
            )
        }
        Command::LabExecDetach {
            lease_id,
            script,
            timeout,
            session,
            ..
        } => {
            let mut body = serde_json::json!({ "script": script });
            if let Some(timeout) = timeout {
                body["timeoutSeconds"] = serde_json::json!(timeout);
            }
            if let Some(session) = session {
                body["session"] = serde_json::json!(session);
            }
            (
                reqwest::Method::POST,
                format!("/api/v1/lab/leases/{lease_id}/exec-detached"),
                Vec::new(),
                Some(body),
            )
        }
        Command::LabExecStatus { handle, .. } => (
            reqwest::Method::GET,
            format!("/api/v1/lab/detached-execs/{handle}"),
            Vec::new(),
            None,
        ),
        Command::LabDestroy { lease_id, keep, .. }
        | Command::LabLeaseRelease { lease_id, keep } => (
            reqwest::Method::POST,
            format!("/api/v1/lab/leases/{lease_id}/release"),
            Vec::new(),
            Some(serde_json::json!({ "keep": keep })),
        ),
        Command::LabCleanupRetry { lease_id, .. } => (
            reqwest::Method::POST,
            format!("/api/v1/lab/leases/{lease_id}/cleanup/retry"),
            Vec::new(),
            None,
        ),
        Command::LabPools => (
            reqwest::Method::GET,
            "/api/v1/lab/pools".to_owned(),
            Vec::new(),
            None,
        ),
        Command::LabPoolShow { pool_id } => (
            reqwest::Method::GET,
            format!("/api/v1/lab/pools/{pool_id}"),
            Vec::new(),
            None,
        ),
        Command::LabPoolCreate {
            template_version_id,
            account_id,
            baseline,
            size,
        } => (
            reqwest::Method::POST,
            "/api/v1/lab/pools".to_owned(),
            Vec::new(),
            Some(serde_json::json!({
                "templateVersionId": template_version_id,
                "accountId": account_id,
                "baselineSnapshot": baseline,
                "size": size,
            })),
        ),
        Command::LabPoolDelete { pool_id } => (
            reqwest::Method::DELETE,
            format!("/api/v1/lab/pools/{pool_id}"),
            Vec::new(),
            None,
        ),
        Command::LabPoolFill { pool_id, vmids, .. } => (
            reqwest::Method::POST,
            format!("/api/v1/lab/pools/{pool_id}/fill"),
            Vec::new(),
            Some(serde_json::json!({ "vmids": vmids })),
        ),
        Command::LabPoolDrain {
            pool_id,
            vmids,
            all,
        } => (
            reqwest::Method::POST,
            format!("/api/v1/lab/pools/{pool_id}/drain"),
            Vec::new(),
            Some(if *all {
                serde_json::json!({ "all": true })
            } else {
                serde_json::json!({ "vmids": vmids })
            }),
        ),
        Command::LabLeaseExtend {
            lease_id,
            by_seconds,
        } => (
            reqwest::Method::POST,
            format!("/api/v1/lab/leases/{lease_id}/extend"),
            Vec::new(),
            Some(serde_json::json!({ "bySeconds": by_seconds })),
        ),
        Command::LabSweep => (
            reqwest::Method::POST,
            "/api/v1/lab/leases/sweep".to_owned(),
            Vec::new(),
            None,
        ),
        Command::CredentialsIssue {
            owner,
            ttl_seconds,
            templates,
            versions,
            label,
        } => (
            reqwest::Method::POST,
            "/api/v1/credentials".to_owned(),
            Vec::new(),
            Some(serde_json::json!({
                "owner": owner,
                "ttlSeconds": ttl_seconds,
                "templates": templates,
                "versions": versions,
                "label": label,
            })),
        ),
        Command::CredentialsList => (
            reqwest::Method::GET,
            "/api/v1/credentials".to_owned(),
            Vec::new(),
            None,
        ),
        Command::CredentialsRevoke { credential_id } => (
            reqwest::Method::POST,
            format!("/api/v1/credentials/{credential_id}/revoke"),
            Vec::new(),
            None,
        ),
        Command::LabArtifacts {
            lease,
            project,
            cursor,
            limit,
        } => (
            reqwest::Method::GET,
            "/api/v1/lab/artifacts".to_owned(),
            lease
                .iter()
                .map(|lease| ("leaseId", lease.clone()))
                .chain(project.iter().map(|project| ("projectId", project.clone())))
                .chain(cursor.iter().map(|cursor| ("cursor", cursor.clone())))
                .chain(limit.iter().map(|limit| ("limit", limit.to_string())))
                .collect(),
            None,
        ),
        Command::LabCollect {
            lease_id, paths, ..
        } => (
            reqwest::Method::POST,
            format!("/api/v1/lab/leases/{lease_id}/artifacts/collect"),
            Vec::new(),
            Some(serde_json::json!({ "paths": paths })),
        ),
        Command::LabArtifactGet { .. } => {
            unreachable!("artifact-get downloads before request dispatch")
        }
        Command::LabPut { .. } => unreachable!("put uploads before request dispatch"),
        Command::ImagesSecretList => (
            reqwest::Method::GET,
            "/api/v1/images/secrets".to_owned(),
            Vec::new(),
            None,
        ),
        Command::ImagesSecretSet { name } => (
            reqwest::Method::POST,
            "/api/v1/images/secrets".to_owned(),
            Vec::new(),
            // The value comes from stdin only, never from an argument.
            Some(serde_json::json!({
                "name": name,
                "value": read_stdin_secret("the secret value")?,
            })),
        ),
        Command::ImagesSecretRemove { name } => (
            reqwest::Method::DELETE,
            format!("/api/v1/images/secrets/{name}"),
            Vec::new(),
            None,
        ),
        Command::ImagesAddresses => (
            reqwest::Method::GET,
            "/api/v1/images/build-addresses".to_owned(),
            Vec::new(),
            None,
        ),
        Command::ImagesAddressClear { address } => (
            reqwest::Method::POST,
            format!("/api/v1/images/build-addresses/{address}/clear"),
            Vec::new(),
            None,
        ),
        Command::ImagesPromote { version_id } => (
            reqwest::Method::POST,
            format!("/api/v1/images/versions/{version_id}/promote"),
            Vec::new(),
            None,
        ),
        Command::ImagesVersion { version_id } => (
            reqwest::Method::GET,
            format!("/api/v1/images/versions/{version_id}"),
            Vec::new(),
            None,
        ),
        Command::ImagesBuild {
            version_id,
            account_id,
            ..
        } => (
            reqwest::Method::POST,
            "/api/v1/images/builds".to_owned(),
            Vec::new(),
            Some(serde_json::json!({
                "versionId": version_id,
                "accountId": account_id,
                "timeoutSeconds": 14400,
            })),
        ),
        Command::ProxmoxLifecycle {
            action,
            account_id,
            node,
            vmid,
            timeout,
            ..
        } => (
            reqwest::Method::POST,
            format!("/api/v1/proxmox/accounts/{account_id}/guests/{vmid}/{action}"),
            Vec::new(),
            Some(serde_json::json!({
                "node": node,
                "vmid": vmid,
                "timeoutSeconds": timeout.unwrap_or(300),
            })),
        ),
        Command::TailnetImport {
            node_id,
            user,
            port,
        } => {
            let mut body = serde_json::json!({ "user": user });
            if let Some(port) = port {
                body["port"] = serde_json::json!(port);
            }
            (
                reqwest::Method::POST,
                format!("/api/v1/tailnet/devices/{node_id}/import"),
                Vec::new(),
                Some(body),
            )
        }
    })
}

/// The install-node request: a durable `machine.install-fleetd` operation
/// whose payload carries no secret — the enrollment token is minted inside
/// the executor at install time.
fn install_node_request(command: &Command) -> RequestShape {
    let Command::MachinesInstallNode {
        machine_id,
        endpoint,
        auth,
        artifact_url,
        artifact_sha256,
        controller_url,
        install_timeout,
        connect_wait,
        ..
    } = command
    else {
        unreachable!("install_node_request serves install commands only");
    };
    let auth_value = match auth {
        OnboardAuthArg::Agent => serde_json::json!({ "type": "agent" }),
        OnboardAuthArg::IdentityFile(path) => {
            serde_json::json!({ "type": "identityFile", "path": path })
        }
    };
    let mut payload = serde_json::json!({
        "machineId": machine_id,
        "endpointId": endpoint,
        "auth": auth_value,
        "timeoutSeconds": install_timeout,
    });
    if let (Some(artifact_url), Some(artifact_sha256)) = (artifact_url, artifact_sha256) {
        payload["artifactUrl"] = serde_json::json!(artifact_url);
        payload["artifactSha256"] = serde_json::json!(artifact_sha256);
    }
    if let Some(controller_url) = controller_url {
        payload["controllerUrl"] = serde_json::json!(controller_url);
    }
    if let Some(connect_wait) = connect_wait {
        payload["connectWaitSeconds"] = serde_json::json!(connect_wait);
    }
    let slack = connect_wait.unwrap_or(60) + 120;
    (
        reqwest::Method::POST,
        "/api/v1/operations".to_owned(),
        Vec::new(),
        Some(serde_json::json!({
            "kind": "machine.install-fleetd",
            "payloadJson": payload.to_string(),
            "deadlineAt": fleet_now_millis() + (install_timeout + slack) * 1000,
        })),
    )
}

/// Reads one line from standard input, for write-only secrets.
/// Reads standard input to EOF: multi-line documents (an apply plan)
/// arrive whole.
fn read_stdin_to_end(what: &str) -> Result<String, CliError> {
    use std::io::Read as _;
    let mut document = String::new();
    std::io::stdin()
        .read_to_string(&mut document)
        .map_err(|error| CliError {
            message: format!("cannot read {what} from stdin: {error}"),
        })?;
    let document = document.trim().to_owned();
    if document.is_empty() {
        return Err(CliError {
            message: format!("{what} must not be empty"),
        });
    }
    Ok(document)
}

/// Reads a secret value from standard input to EOF, removing exactly one
/// trailing `\n` or `\r\n` (the newline `echo` or a terminal adds) and
/// nothing else: interior and further trailing whitespace is the value, so
/// a PEM key keeps the same bytes the console would send.
fn read_stdin_secret(what: &str) -> Result<String, CliError> {
    use std::io::Read as _;
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|error| CliError {
            message: format!("cannot read {what} from stdin: {error}"),
        })?;
    finish_secret(text, what)
}

/// Strips one trailing newline; refuses an empty or blank value.
fn finish_secret(mut text: String, what: &str) -> Result<String, CliError> {
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    if text.trim().is_empty() {
        return Err(CliError {
            message: format!("{what} must not be empty"),
        });
    }
    Ok(text)
}

fn read_stdin_line(what: &str) -> Result<String, CliError> {
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|error| CliError {
            message: format!("cannot read {what} from stdin: {error}"),
        })?;
    let line = line.trim().to_owned();
    if line.is_empty() {
        return Err(CliError {
            message: format!("{what} must not be empty"),
        });
    }
    Ok(line)
}

/// Reads standard input to EOF: JSON documents are multi-line. Only the
/// document inputs use this; single-line secrets keep the newline-
/// terminating reader.
fn read_stdin_to_eof(what: &str) -> Result<String, CliError> {
    use std::io::Read as _;
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|error| CliError {
            message: format!("cannot read {what} from stdin: {error}"),
        })?;
    let text = text.trim().to_owned();
    if text.is_empty() {
        return Err(CliError {
            message: format!("{what} must not be empty"),
        });
    }
    Ok(text)
}

/// Wall-clock now, in epoch milliseconds.
fn fleet_now_millis() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}
/// The onboarding requests: one dispatch, in API order. The create body
/// carries only what was supplied, so the controller's defaults apply.
fn onboard_request(command: &Command) -> RequestShape {
    match command {
        Command::MachinesOnboardCreate {
            user,
            host,
            port,
            name,
            description,
            tags,
            groups,
            auth,
        } => {
            let auth_value = match auth {
                OnboardAuthArg::Agent => serde_json::json!({ "type": "agent" }),
                OnboardAuthArg::IdentityFile(path) => {
                    serde_json::json!({ "type": "identityFile", "path": path })
                }
            };
            let mut body = serde_json::json!({
                "user": user,
                "host": host,
                "auth": auth_value,
            });
            if let Some(port) = port {
                body["port"] = serde_json::json!(port);
            }
            if let Some(name) = name {
                body["name"] = serde_json::json!(name);
            }
            if let Some(description) = description {
                body["description"] = serde_json::json!(description);
            }
            if !tags.is_empty() {
                body["tags"] = serde_json::json!(tags);
            }
            if !groups.is_empty() {
                body["groups"] = serde_json::json!(groups);
            }
            (
                reqwest::Method::POST,
                "/api/v1/machines/onboarding/drafts".to_owned(),
                Vec::new(),
                Some(body),
            )
        }
        Command::MachinesOnboardList { limit } => (
            reqwest::Method::GET,
            "/api/v1/machines/onboarding/drafts".to_owned(),
            limit
                .map(|limit| vec![("limit", limit.to_string())])
                .unwrap_or_default(),
            None,
        ),
        Command::MachinesOnboardGet { id } => (
            reqwest::Method::GET,
            format!("/api/v1/machines/onboarding/drafts/{id}"),
            Vec::new(),
            None,
        ),
        Command::MachinesOnboardTest { id, .. } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/onboarding/drafts/{id}/test"),
            Vec::new(),
            None,
        ),
        Command::MachinesOnboardDiscover { id, .. } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/onboarding/drafts/{id}/discover"),
            Vec::new(),
            None,
        ),
        Command::MachinesOnboardConfirm { id, fingerprint } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/onboarding/drafts/{id}/confirm-host-key"),
            Vec::new(),
            Some(serde_json::json!({ "fingerprint": fingerprint })),
        ),
        Command::MachinesOnboardAdd { id } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/onboarding/drafts/{id}/add"),
            Vec::new(),
            None,
        ),
        Command::MachinesOnboardCancel { id } => (
            reqwest::Method::POST,
            format!("/api/v1/machines/onboarding/drafts/{id}/cancel"),
            Vec::new(),
            None,
        ),
        _ => unreachable!("onboard_request serves onboarding commands only"),
    }
}

/// The machines-list query parameters, in API order.
fn machines_list_query(
    tag: Option<&String>,
    group: Option<&String>,
    capability: Option<&String>,
    status: Option<&String>,
    cursor: Option<&String>,
    limit: Option<u32>,
) -> Vec<(&'static str, String)> {
    let mut query: Vec<(&'static str, String)> = Vec::new();
    for (name, value) in [
        ("tag", tag),
        ("group", group),
        ("capability", capability),
        ("status", status),
        ("cursor", cursor),
    ] {
        if let Some(value) = value {
            query.push((name, value.clone()));
        }
    }
    if let Some(limit) = limit {
        query.push(("limit", limit.to_string()));
    }
    query
}

#[allow(clippy::too_many_arguments)]
fn audit_list_query(
    actor: Option<&String>,
    action: Option<&String>,
    resource: Option<&String>,
    outcome: Option<&String>,
    from: Option<i64>,
    to: Option<i64>,
    cursor: Option<&String>,
    limit: Option<u32>,
) -> Vec<(&'static str, String)> {
    let mut query = Vec::new();
    for (name, value) in [
        ("actor", actor),
        ("action", action),
        ("resource", resource),
        ("outcome", outcome),
        ("cursor", cursor),
    ] {
        if let Some(value) = value {
            query.push((name, value.clone()));
        }
    }
    for (name, value) in [("from", from), ("to", to), ("limit", limit.map(i64::from))] {
        if let Some(value) = value {
            query.push((name, value.to_string()));
        }
    }
    query
}

/// Sends one controller request and answers the decoded body, refusing
/// non-2xx answers with the envelope's code and message. An empty 204 body
/// decodes as `null`.
fn send(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    method: reqwest::Method,
    path: &str,
    query: &[(&'static str, String)],
    body: Option<&Value>,
    correlation_id: String,
) -> Result<Value, CliError> {
    send_with_key(
        client,
        invocation,
        method,
        path,
        query,
        body,
        correlation_id,
        None,
    )
}

/// The `--idempotency-key` of a lease creation command.
fn lease_idempotency_key(command: &Command) -> Option<&str> {
    match command {
        Command::LabNew {
            idempotency_key, ..
        }
        | Command::LabLeaseCreate {
            idempotency_key, ..
        }
        | Command::LabExecDetach {
            idempotency_key, ..
        } => idempotency_key.as_deref(),
        _ => None,
    }
}

/// [`send`] with an `Idempotency-Key` header when a key is given.
#[allow(clippy::too_many_arguments)]
fn send_with_key(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    method: reqwest::Method,
    path: &str,
    query: &[(&'static str, String)],
    body: Option<&Value>,
    correlation_id: String,
    idempotency_key: Option<&str>,
) -> Result<Value, CliError> {
    send_classified(
        client,
        invocation,
        method,
        path,
        query,
        body,
        correlation_id,
        idempotency_key,
        None,
    )
    .map_err(|(error, _transient)| error)
}

/// [`send_with_key`] with an optional cap on this one request's time, and a
/// failure that says whether it was transient: the controller did not
/// answer, or answered 5xx (a retry may succeed), as opposed to a refusal
/// or a malformed answer (it will not).
#[allow(clippy::too_many_arguments)]
fn send_classified(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    method: reqwest::Method,
    path: &str,
    query: &[(&'static str, String)],
    body: Option<&Value>,
    correlation_id: String,
    idempotency_key: Option<&str>,
    timeout: Option<std::time::Duration>,
) -> Result<Value, (CliError, bool)> {
    let permanent = |error: CliError| (error, false);
    let mut request = with_credential(
        client
            .request(method, format!("{}{}", invocation.url, path))
            .header("x-correlation-id", correlation_id),
    )
    .map_err(permanent)?;
    if let Some(key) = idempotency_key {
        request = request.header("idempotency-key", key);
    }
    if let Some(timeout) = timeout {
        request = request.timeout(timeout);
    }
    if !query.is_empty() {
        request = request.query(query);
    }
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request.send().map_err(|error| {
        (
            CliError {
                message: format!("the controller did not answer: {error}"),
            },
            true,
        )
    })?;
    let status = reqwest::StatusCode::as_u16(&response.status());
    if status == 204 {
        return Ok(Value::Null);
    }
    let server_error = (500..600).contains(&status);
    let body: Value = response.json().map_err(|error| {
        (
            CliError {
                message: format!("the controller's answer was not JSON: {error}"),
            },
            server_error,
        )
    })?;
    if !(200..300).contains(&status) {
        let code = body["code"].as_str().unwrap_or("unknown");
        let message = body["message"].as_str().unwrap_or("no detail");
        return Err((
            CliError {
                message: format!("the controller refused ({status}, {code}): {message}"),
            },
            server_error,
        ));
    }
    Ok(body)
}

/// Reads `path`, answering `None` when the controller has no such resource.
fn get_optional(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    path: &str,
) -> Result<Option<Value>, CliError> {
    let response = with_credential(
        client
            .get(format!("{}{path}", invocation.url))
            .header("x-correlation-id", uuid::Uuid::now_v7().to_string()),
    )?
    .send()
    .map_err(|error| CliError {
        message: format!("the controller did not answer: {error}"),
    })?;
    let status = response.status().as_u16();
    if status == 404 {
        return Ok(None);
    }
    let body: Value = response.json().map_err(|error| CliError {
        message: format!("the controller's answer was not JSON: {error}"),
    })?;
    if !(200..300).contains(&status) {
        return Err(CliError {
            message: format!(
                "the controller refused ({status}, {}): {}",
                body["code"].as_str().unwrap_or("unknown"),
                body["message"].as_str().unwrap_or("no detail")
            ),
        });
    }
    Ok(Some(body))
}

/// Polls one operation to a terminal state, answering its body. Polling
/// ends at the caller's bound; a still-running operation is an error, not a
/// hang.
/// Polls an operation to a terminal state and answers its data with its
/// decoded `resultJson` (or, on failure, `errorJson`).
fn wait_for_operation_output(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    operation_id: &str,
    timeout_secs: u64,
) -> Result<(Value, Value), CliError> {
    let finished = wait_for_operation(client, invocation, operation_id, timeout_secs)?;
    let data = finished["data"].clone();
    let parse = |field: &str| {
        data[field]
            .as_str()
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
    };
    let output = parse("resultJson")
        .or_else(|| parse("errorJson"))
        .unwrap_or(Value::Null);
    Ok((data, output))
}

fn wait_for_operation(
    client: &reqwest::blocking::Client,
    invocation: &Invocation,
    operation_id: &str,
    timeout_secs: u64,
) -> Result<Value, CliError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        let body = send(
            client,
            invocation,
            reqwest::Method::GET,
            &format!("/api/v1/operations/{operation_id}"),
            &[],
            None,
            uuid::Uuid::now_v7().to_string(),
        )?;
        let state = body["data"]["state"].as_str().unwrap_or("");
        if !["pending", "running", "cancelling"].contains(&state) {
            return Ok(body);
        }
        if std::time::Instant::now() >= deadline {
            return Err(CliError {
                message: format!(
                    "the operation {operation_id} did not reach a terminal state within {timeout_secs}s; it is still durable — check `fleetctl operations get {operation_id}`"
                ),
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// Downloads one Lab artifact to `out` (FM-721): the bytes stream into a
/// sibling temporary file while they are hashed, and only bytes whose size
/// and sha256 match the artifact's metadata (and the response's `ETag`)
/// are moved into place.
fn download_artifact(
    invocation: &Invocation,
    artifact_id: &str,
    out: &str,
) -> Result<Value, CliError> {
    download_from(
        invocation,
        &format!("/api/v1/lab/artifacts/{artifact_id}"),
        &format!("/api/v1/lab/artifacts/{artifact_id}/content"),
        artifact_id,
        out,
    )
}

/// Downloads verified bytes (an artifact or a collected machine file):
/// reads the metadata at `metadata_path`, streams `content_path`, and writes
/// `out` only when the size and sha256 match both.
fn download_from(
    invocation: &Invocation,
    metadata_path: &str,
    content_path: &str,
    artifact_id: &str,
    out: &str,
) -> Result<Value, CliError> {
    let client = http_client()?;
    let metadata = send(
        &client,
        invocation,
        reqwest::Method::GET,
        metadata_path,
        &[],
        None,
        uuid::Uuid::now_v7().to_string(),
    )?;
    let expected = metadata["data"]["sha256"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let expected_size = metadata["data"]["sizeBytes"]
        .as_u64()
        .ok_or_else(|| CliError {
            message: format!("the artifact {artifact_id} has no recorded size"),
        })?;
    let mut response = with_credential(
        reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(3_600))
            .redirect(if bearer_token()?.is_some() {
                reqwest::redirect::Policy::none()
            } else {
                reqwest::redirect::Policy::default()
            })
            .build()
            .map_err(|error| CliError {
                message: format!("cannot build an HTTP client: {error}"),
            })?
            .get(format!("{}{content_path}", invocation.url))
            .header("x-correlation-id", uuid::Uuid::now_v7().to_string()),
    )?
    .send()
    .map_err(|error| CliError {
        message: format!("the controller did not answer: {error}"),
    })?;
    let status = reqwest::StatusCode::as_u16(&response.status());
    if !(200..300).contains(&status) {
        let body: Value = response.json().unwrap_or(Value::Null);
        let code = body["code"].as_str().unwrap_or("unknown");
        let message = body["message"].as_str().unwrap_or("no detail");
        return Err(CliError {
            message: format!("the controller refused ({status}, {code}): {message}"),
        });
    }
    let etag = response
        .headers()
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if etag.as_deref() != Some(format!("\"sha256:{expected}\"").as_str()) {
        return Err(CliError {
            message: format!(
                "the download's digest header {etag:?} does not match the artifact's sha256 {expected}"
            ),
        });
    }
    let (size, actual) = write_verified(&mut response, out, &expected, expected_size)?;
    Ok(serde_json::json!({
        "id": artifact_id,
        "out": out,
        "sizeBytes": size,
        "sha256": actual,
        "verified": true,
    }))
}

/// Streams one local regular file to `POST /lab/leases/{id}/files` and
/// answers the queued operation. The file is hashed first so the controller
/// can check what it received against the digest declared here; its bytes
/// are never held in memory.
fn upload_lab_file(
    invocation: &Invocation,
    lease_id: &str,
    local_path: &str,
    guest_path: &str,
    overwrite: bool,
    correlation_id: String,
) -> Result<Value, CliError> {
    let mut query = vec![("path", guest_path.to_owned())];
    if overwrite {
        query.push(("overwrite", "true".to_owned()));
    }
    upload_file(
        invocation,
        &format!("/api/v1/lab/leases/{lease_id}/files"),
        &query,
        local_path,
        correlation_id,
    )
}

/// Streams one local regular file as the body of `POST {url_path}?{query}`
/// (a Lab lease or a machine) and answers the queued operation.
fn upload_file(
    invocation: &Invocation,
    url_path: &str,
    query: &[(&'static str, String)],
    local_path: &str,
    correlation_id: String,
) -> Result<Value, CliError> {
    use sha2::Digest as _;
    use std::io::Seek as _;
    let unreadable = |error: std::io::Error| CliError {
        message: format!("cannot read {local_path}: {error}"),
    };
    let mut file = std::fs::File::open(local_path).map_err(unreadable)?;
    let size = {
        let meta = file.metadata().map_err(unreadable)?;
        if !meta.is_file() {
            return Err(CliError {
                message: format!("{local_path} is not a regular file"),
            });
        }
        meta.len()
    };
    let mut hasher = sha2::Sha256::new();
    std::io::copy(&mut file, &mut hasher).map_err(unreadable)?;
    file.rewind().map_err(unreadable)?;
    let sha256 = hasher
        .finalize()
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            use std::fmt::Write as _;
            let _ = write!(text, "{byte:02x}");
            text
        });
    // A delegated credential is never carried along a redirect.
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_hours(6))
        .redirect(if bearer_token()?.is_some() {
            reqwest::redirect::Policy::none()
        } else {
            reqwest::redirect::Policy::default()
        })
        .build()
        .map_err(|error| CliError {
            message: format!("cannot build an HTTP client: {error}"),
        })?;
    let response = with_credential(
        client
            .post(format!("{}{url_path}", invocation.url))
            .query(query)
            .header("x-correlation-id", correlation_id)
            .header("x-content-sha256", sha256)
            .header("content-type", "application/octet-stream")
            .body(reqwest::blocking::Body::sized(file, size)),
    )?
    .send()
    .map_err(|error| CliError {
        message: format!("the controller did not answer: {error}"),
    })?;
    let status = reqwest::StatusCode::as_u16(&response.status());
    let body: Value = response.json().map_err(|error| CliError {
        message: format!("the controller's answer was not JSON: {error}"),
    })?;
    if !(200..300).contains(&status) {
        let code = body["code"].as_str().unwrap_or("unknown");
        let message = body["message"].as_str().unwrap_or("no detail");
        return Err(CliError {
            message: format!("the controller refused ({status}, {code}): {message}"),
        });
    }
    Ok(body)
}

/// Streams a download into a sibling temporary file while hashing it, and
/// moves it to `out` only when its size and sha256 match; answers both.
fn write_verified(
    response: &mut reqwest::blocking::Response,
    out: &str,
    expected: &str,
    expected_size: u64,
) -> Result<(u64, String), CliError> {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    use std::io::{Read as _, Write as _};

    let target = std::path::Path::new(out);
    let partial = target.with_file_name(format!(
        ".{}.part-{}",
        target
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("artifact"),
        uuid::Uuid::now_v7()
    ));
    let fail = |message: String| {
        let _ = std::fs::remove_file(&partial);
        CliError { message }
    };
    // Owner-only: an exec log or a collected file can be sensitive.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&partial).map_err(|error| CliError {
        message: format!("cannot write {}: {error}", partial.display()),
    })?;
    let mut hasher = sha2::Sha256::new();
    let mut size: u64 = 0;
    let mut chunk = vec![0_u8; 64 * 1024];
    loop {
        let read = response
            .read(&mut chunk)
            .map_err(|error| fail(format!("the download broke off: {error}")))?;
        if read == 0 {
            break;
        }
        size += read as u64;
        // Never write more than the artifact's recorded size.
        if size > expected_size {
            return Err(fail(format!(
                "the controller sent more than the artifact's {expected_size} bytes; nothing was written to {out}"
            )));
        }
        hasher.update(&chunk[..read]);
        file.write_all(&chunk[..read])
            .map_err(|error| fail(format!("cannot write {}: {error}", partial.display())))?;
    }
    file.sync_all()
        .map_err(|error| fail(format!("cannot write {}: {error}", partial.display())))?;
    drop(file);
    let actual = hasher
        .finalize()
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        });
    if actual != expected || size != expected_size {
        return Err(fail(format!(
            "the downloaded bytes ({size} bytes, sha256 {actual}) do not match the artifact ({expected_size} bytes, sha256 {expected}); nothing was written to {out}"
        )));
    }
    // `rename` replaces an existing file on Unix; Windows needs it removed
    // first for the same overwrite behaviour.
    #[cfg(windows)]
    if target.is_file() {
        std::fs::remove_file(target)
            .map_err(|error| fail(format!("cannot replace {out}: {error}")))?;
    }
    std::fs::rename(&partial, target)
        .map_err(|error| fail(format!("cannot move the download to {out}: {error}")))?;
    Ok((size, actual))
}

/// The environment variable that carries a delegated credential token.
pub const TOKEN_ENV: &str = "FLEET_TOKEN";

/// The bearer token from [`TOKEN_ENV`], when set and non-empty. It is read
/// when a request is built and goes nowhere else: it is not stored in the
/// invocation, printed, or put in an error message.
fn bearer_token() -> Result<Option<reqwest::header::HeaderValue>, CliError> {
    let Ok(raw) = std::env::var(TOKEN_ENV) else {
        return Ok(None);
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let shaped = raw.strip_prefix("fmdc1.").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if !shaped {
        return Err(CliError {
            message: format!("{TOKEN_ENV} is not a Fleet delegated credential token"),
        });
    }
    let mut value =
        reqwest::header::HeaderValue::from_str(&format!("Bearer {raw}")).map_err(|_| CliError {
            message: format!("{TOKEN_ENV} is not a Fleet delegated credential token"),
        })?;
    // Keeps the value out of any debug output of the request.
    value.set_sensitive(true);
    Ok(Some(value))
}

/// Adds the delegated credential to a request when one is configured.
fn with_credential(
    request: reqwest::blocking::RequestBuilder,
) -> Result<reqwest::blocking::RequestBuilder, CliError> {
    Ok(match bearer_token()? {
        Some(value) => request.header(reqwest::header::AUTHORIZATION, value),
        None => request,
    })
}

fn http_client() -> Result<reqwest::blocking::Client, CliError> {
    http_client_with_timeout(30)
}

/// [`http_client`] with a longer request timeout, for a synchronous call the
/// controller bounds itself (a removal that uninstalls fleetd first).
fn http_client_with_timeout(seconds: u64) -> Result<reqwest::blocking::Client, CliError> {
    let mut builder =
        reqwest::blocking::Client::builder().timeout(std::time::Duration::from_secs(seconds));
    // A credential is never carried along a redirect.
    if bearer_token()?.is_some() {
        builder = builder.redirect(reqwest::redirect::Policy::none());
    }
    builder.build().map_err(|error| CliError {
        message: format!("cannot build an HTTP client: {error}"),
    })
}

/// Reads the node's local status surface over the Unix socket, without any
/// controller credential.
#[cfg(unix)]
fn local_status(socket: &str) -> Result<Value, CliError> {
    use std::io::{Read as _, Write as _};
    let mut stream = std::os::unix::net::UnixStream::connect(socket).map_err(|error| CliError {
        message: format!(
            "the node's local surface at {socket} is unreachable: {error}; \
                 is `fleetd run` active, or pass --url to talk to the controller directly?"
        ),
    })?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(10)));
    stream
        .write_all(b"GET /local/status HTTP/1.1\r\nHost: fleetd-local\r\nConnection: close\r\n\r\n")
        .map_err(|error| CliError {
            message: format!("the local request failed: {error}"),
        })?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|error| CliError {
            message: format!("the local response failed: {error}"),
        })?;
    let text = String::from_utf8_lossy(&response);
    let (_head, body) = text.split_once("\r\n\r\n").ok_or_else(|| CliError {
        message: "the local answer has no body separator".to_owned(),
    })?;
    serde_json::from_str(body.trim()).map_err(|error| CliError {
        message: format!("the local answer is not JSON: {error}"),
    })
}

/// Wraps a status body with its route and renders it.
fn render_routed(
    invocation: &Invocation,
    body: &Value,
    route: &'static str,
) -> Result<String, CliError> {
    let payload = serde_json::json!({ "route": route, "status": body });
    Ok(match invocation.output {
        Output::Json => serde_json::to_string_pretty(&payload).map_err(|error| CliError {
            message: format!("cannot render the answer: {error}"),
        })?,
        Output::Text => render_for_test(&payload),
    })
}

/// Renders one JSON value (or a page) as aligned human text.
/// Renders a JSON payload as human text; exposed for contract tests.
#[doc(hidden)]
#[must_use]
pub fn render_for_test(value: &Value) -> String {
    render_text(Some(value))
}

/// Renders the machine surface as human text; exposed for contract tests.
#[doc(hidden)]
#[must_use]
pub fn render_machines_for_test(value: &Value) -> String {
    render_machines(Some(value))
}

/// Renders an audit list payload in text mode.
#[must_use]
pub fn render_audit_for_test(value: &Value) -> String {
    render_audit(Some(value))
}

fn render_audit(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    let Some(items) = value.get("items").and_then(Value::as_array) else {
        return render_text(Some(value));
    };
    let mut lines = vec![format!(
        "{:<14} {:<24} {:<30} {:<24} {}",
        "TIME", "ACTOR", "ACTION", "RESOURCE", "OUTCOME"
    )];
    for item in items {
        let occurred_at = item
            .get("occurredAt")
            .and_then(Value::as_i64)
            .unwrap_or_default();
        let actor = item.get("actor").and_then(Value::as_str).unwrap_or("-");
        let action = item.get("action").and_then(Value::as_str).unwrap_or("-");
        let resource = item.get("resource").and_then(Value::as_str).unwrap_or("-");
        let outcome = item
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or_else(|| {
                if item.get("allowed").and_then(Value::as_bool) == Some(false) {
                    "denied"
                } else {
                    "pending"
                }
            });
        lines.push(format!(
            "{occurred_at:<14} {actor:<24} {action:<30} {resource:<24} {outcome}"
        ));
    }
    if items.is_empty() {
        lines.push("(no audit events)".to_owned());
    }
    if let Some(cursor) = value
        .get("page")
        .and_then(|page| page.get("nextCursor"))
        .and_then(Value::as_str)
    {
        lines.push(format!(
            "Next page: fleetctl audit list --cursor {cursor} (repeat any filters used)"
        ));
    }
    lines.join("\n")
}

fn render_machines(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    if let Some(items) = value.get("items").and_then(Value::as_array) {
        let mut lines = vec![format!(
            "{:<24} {:<10} {:<32} {}",
            "NAME", "STATUS", "ENDPOINT", "TAGS"
        )];
        for item in items {
            lines.push(machine_line(item));
        }
        if items.is_empty() {
            lines.push("(no machines)".to_owned());
        }
        if let Some(cursor) = value
            .get("page")
            .and_then(|page| page.get("nextCursor"))
            .and_then(Value::as_str)
        {
            lines.push(format!(
                "Next page: fleetctl machines list --cursor {cursor} (repeat any filters used)"
            ));
        }
        lines.join("\n")
    } else {
        machine_detail(value)
    }
}

fn render_text(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    if let Some(items) = value.get("items").and_then(Value::as_array) {
        let mut lines = vec![format!("{:<38} {:<10} {:<12}", "ID", "KIND", "STATE")];
        for item in items {
            lines.push(operation_line(item));
        }
        if items.is_empty() {
            lines.push("(no operations)".to_owned());
        }
        lines.join("\n")
    } else if value.get("kind").is_some() && value.get("state").is_some() {
        operation_detail(value)
    } else {
        // System view.
        let mut lines = Vec::new();
        for (key, val) in value.as_object().into_iter().flatten() {
            let rendered = match val {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            lines.push(format!("{key}: {rendered}"));
        }
        lines.join("\n")
    }
}

/// Renders a Lab artifact page as human text; exposed for contract tests.
#[doc(hidden)]
#[must_use]
pub fn render_lab_artifacts(payload: &Value) -> String {
    let items = payload["items"].as_array().cloned().unwrap_or_default();
    let mut lines = vec![format!(
        "{:<38} {:<9} {:>10} {:<16} NAME",
        "ID", "KIND", "BYTES", "SHA256"
    )];
    for item in &items {
        lines.push(format!(
            "{:<38} {:<9} {:>10} {:<16} {}",
            item["id"].as_str().unwrap_or("-"),
            item["kind"].as_str().unwrap_or("-"),
            item["sizeBytes"]
                .as_u64()
                .map_or_else(|| "-".to_owned(), |size| size.to_string()),
            item["sha256"]
                .as_str()
                .map_or("-", |sha| sha.get(..16).unwrap_or(sha)),
            item["name"].as_str().unwrap_or("-"),
        ));
    }
    if items.is_empty() {
        lines.push("(no Lab artifacts)".to_owned());
    }
    if let Some(next) = payload["page"]["nextCursor"].as_str() {
        lines.push(format!("more: --cursor {next}"));
    }
    lines.join("\n")
}

fn operation_line(operation: &Value) -> String {
    format!(
        "{:<38} {:<10} {:<12}",
        operation["id"].as_str().unwrap_or("-"),
        operation["kind"].as_str().unwrap_or("-"),
        operation["state"].as_str().unwrap_or("-")
    )
}

/// Renders the onboarding surface as human text; exposed for contract tests.
#[doc(hidden)]
#[must_use]
pub fn render_onboarding_for_test(value: &Value) -> String {
    render_onboarding(Some(value))
}

fn render_onboarding(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    if let Some(items) = value.get("items").and_then(Value::as_array) {
        let mut lines = vec![format!(
            "{:<38} {:<10} {:<28} {}",
            "ID", "STAGE", "ENDPOINT", "NAME"
        )];
        for item in items {
            let endpoint = format!(
                "***@{}:{}",
                item["endpoint"]["host"].as_str().unwrap_or("-"),
                item["endpoint"]["port"]
            );
            lines.push(format!(
                "{:<38} {:<10} {:<28} {}",
                item["id"].as_str().unwrap_or("-"),
                item["stage"].as_str().unwrap_or("-"),
                endpoint,
                item["name"].as_str().unwrap_or("-"),
            ));
        }
        if items.is_empty() {
            lines.push("(no onboarding drafts)".to_owned());
        }
        return lines.join("\n");
    }
    if value.get("machine").is_some() {
        // The add answer: the new machine plus the duplicates that were
        // warned about, never merged.
        let machine = &value["machine"];
        let mut lines = vec![format!(
            "machine registered: {} ({})",
            machine["id"].as_str().unwrap_or("-"),
            machine["name"].as_str().unwrap_or("-")
        )];
        for endpoint in machine["endpoints"].as_array().into_iter().flatten() {
            lines.push(format!(
                "  endpoint: {} {}{}",
                endpoint["kind"].as_str().unwrap_or("-"),
                endpoint["reference"].as_str().unwrap_or("-"),
                endpoint_os_suffix(endpoint)
            ));
        }
        match value["duplicates"].as_array() {
            Some(candidates) if !candidates.is_empty() => {
                lines.push("duplicates (warned, not merged):".to_owned());
                for candidate in candidates {
                    lines.push(format!(
                        "  {} {} ({})",
                        candidate["machineId"].as_str().unwrap_or("-"),
                        candidate["reference"].as_str().unwrap_or("-"),
                        candidate["machineStatus"].as_str().unwrap_or("-"),
                    ));
                }
            }
            _ => lines.push("duplicates: (none)".to_owned()),
        }
        return lines.join("\n");
    }
    draft_detail(value)
}

/// Renders the project surface as human text; exposed for contract tests.
#[doc(hidden)]
#[must_use]
pub fn render_projects_for_test(value: &Value) -> String {
    render_projects(Some(value))
}

fn render_projects(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    if let Some(items) = value.get("items").and_then(Value::as_array) {
        let mut lines = vec![format!("{:<38} {:<28} {}", "ID", "REMOTE", "NAME")];
        for item in items {
            lines.push(format!(
                "{:<38} {:<28} {}",
                item["id"].as_str().unwrap_or("-"),
                item["remote"].as_str().unwrap_or("-"),
                item["name"].as_str().unwrap_or("-"),
            ));
        }
        if items.is_empty() {
            lines.push("(no projects)".to_owned());
        }
        return lines.join("\n");
    }
    // Detail or mutation answer.
    let mut lines = Vec::new();
    for key in ["id", "remote", "name", "description"] {
        if let Some(rendered) = value.get(key).and_then(Value::as_str) {
            lines.push(format!("{key}: {rendered}"));
        }
    }
    match value["checkouts"].as_array() {
        Some(checkouts) if !checkouts.is_empty() => {
            lines.push("checkouts:".to_owned());
            for checkout in checkouts {
                lines.push(format!(
                    "  {} @ {} ({}{}) at {}",
                    checkout["machineId"].as_str().unwrap_or("-"),
                    checkout["root"].as_str().unwrap_or("-"),
                    checkout["branch"].as_str().unwrap_or("-"),
                    if checkout["dirty"] == true {
                        ", dirty"
                    } else {
                        ""
                    },
                    checkout["observedAt"]
                ));
            }
        }
        _ => lines.push("checkouts: (none observed)".to_owned()),
    }
    lines.join("\n")
}

/// Renders a project mutation answer (create/update), which the API returns
/// without hydrated checkouts.
fn render_project_mutation(payload: &Value) -> String {
    render_projects(Some(payload))
}

/// Renders a project deletion answer.
fn render_project_deleted() -> String {
    "project removed".to_owned()
}

/// Which Lab surface a payload belongs to: the lists share the page
/// envelope, so the renderer is scoped by command rather than guessing
/// from the payload.
/// Renders Lab pools (FM-717): one line per pool, then its members.
fn render_lab_pools(payload: &Value) -> String {
    use std::fmt::Write as _;
    let pools: Vec<&Value> = match payload["items"].as_array() {
        Some(items) => items.iter().collect(),
        None => vec![payload],
    };
    if pools.is_empty() {
        return "(no Lab pools)".to_owned();
    }
    let text = |value: &Value| value.as_str().unwrap_or("-").to_owned();
    let mut lines = Vec::new();
    for pool in pools {
        let members = pool["members"].as_array().cloned().unwrap_or_default();
        let available = members
            .iter()
            .filter(|member| member["state"] == "available")
            .count();
        lines.push(format!(
            "{}  version {}  baseline {}  {available} available, {} of {} members",
            text(&pool["id"]),
            text(&pool["templateVersionId"]),
            text(&pool["baselineSnapshot"]),
            members.len(),
            pool["size"]
        ));
        for member in members {
            let mut line = format!(
                "  {}  {}  {}  {}",
                member["vmid"],
                text(&member["state"]),
                text(&member["node"]),
                text(&member["name"])
            );
            if let Some(lease) = member["leaseId"].as_str() {
                let _ = write!(line, "  lease {lease}");
            }
            if member["draining"] == true {
                line.push_str("  draining");
            }
            if let Some(detail) = member["detail"].as_str() {
                let _ = write!(line, "  ({detail})");
            }
            lines.push(line);
        }
    }
    lines.join("\n")
}

#[derive(Clone, Copy, Debug)]
enum LabSurface {
    /// The template drafts.
    Templates,
    /// The provisioning records.
    Provisions,
    /// The leases.
    Leases,
}

/// Renders the Lab surface as human text; exposed for contract tests.
#[doc(hidden)]
#[must_use]
pub fn render_lab_for_test(value: &Value) -> String {
    render_lab(Some(value), LabSurface::Templates)
}

/// The provisions renderer for contract tests.
#[doc(hidden)]
#[must_use]
pub fn render_lab_provisions_for_test(value: &Value) -> String {
    render_lab(Some(value), LabSurface::Provisions)
}

/// The leases renderer for contract tests.
#[doc(hidden)]
#[must_use]
pub fn render_lab_leases_for_test(value: &Value) -> String {
    render_lab(Some(value), LabSurface::Leases)
}

fn render_lab(value: Option<&Value>, surface: LabSurface) -> String {
    let Some(value) = value else {
        return String::new();
    };
    // Template/provision lists: one row per entry.
    if let Some(items) = value.get("items").and_then(Value::as_array) {
        let is_lease = matches!(surface, LabSurface::Leases);
        let is_provision = !is_lease
            && items
                .first()
                .is_some_and(|item| item.get("state").is_some());
        let mut lines = if is_lease {
            vec![format!(
                "{:<38} {:<16} {:<24} {}",
                "ID", "STATE", "OWNER", "EXPIRES"
            )]
        } else if is_provision {
            vec![format!(
                "{:<38} {:<16} {:<18} {:<10} {}",
                "ID", "STATE", "GUEST", "VMID", "TEMPLATE VERSION"
            )]
        } else {
            vec![format!(
                "{:<38} {:<24} {:<10} {}",
                "ID", "NAME", "CORES", "IMAGE VERSION"
            )]
        };
        for item in items {
            if is_lease {
                lines.push(format!(
                    "{:<38} {:<16} {:<24} {}",
                    item["id"].as_str().unwrap_or("-"),
                    item["state"].as_str().unwrap_or("-"),
                    item["owner"].as_str().unwrap_or("-"),
                    item["expiresAt"]
                        .as_i64()
                        .map_or_else(|| "-".to_owned(), |v| v.to_string()),
                ));
            } else if is_provision {
                lines.push(format!(
                    "{:<38} {:<16} {:<18} {:<10} {}",
                    item["id"].as_str().unwrap_or("-"),
                    item["state"].as_str().unwrap_or("-"),
                    item["guest"].as_str().unwrap_or("-"),
                    item["vmid"]
                        .as_u64()
                        .map_or_else(|| "-".to_owned(), |v| v.to_string()),
                    item["templateVersionId"].as_str().unwrap_or("-"),
                ));
            } else {
                lines.push(format!(
                    "{:<38} {:<24} {:<10} {}",
                    item["id"].as_str().unwrap_or("-"),
                    item["name"].as_str().unwrap_or("-"),
                    item["cores"]
                        .as_u64()
                        .map_or_else(|| "-".to_owned(), |v| v.to_string()),
                    item["imageVersionId"].as_str().unwrap_or("-"),
                ));
            }
        }
        if items.is_empty() {
            lines.push(match surface {
                LabSurface::Provisions => "(no provisions)".to_owned(),
                LabSurface::Leases => "(no Lab leases)".to_owned(),
                LabSurface::Templates => "(no Lab templates)".to_owned(),
            });
        }
        return lines.join("\n");
    }
    let mut lines = Vec::new();
    for (key, val) in value.as_object().into_iter().flatten() {
        let rendered = match val {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        lines.push(format!("{key}: {rendered}"));
    }
    lines.join("\n")
}

/// Renders the image surface as human text; exposed for contract tests.
#[doc(hidden)]
#[must_use]
pub fn render_images_for_test(value: &Value) -> String {
    render_images(Some(value))
}

/// Renders the held and quarantined build addresses; exposed for tests.
#[doc(hidden)]
#[must_use]
pub fn render_build_addresses_for_test(value: &Value) -> String {
    render_build_addresses(value)
}

/// Formats Unix milliseconds as `YYYY-MM-DD HH:MM:SS` UTC.
fn utc_from_millis(millis: i64) -> String {
    let secs = millis.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Renders the held and quarantined build addresses (#402).
fn render_build_addresses(value: &Value) -> String {
    let items = value.get("items").and_then(Value::as_array);
    let mut lines = vec![format!(
        "{:<16} {:<12} {:<38} {:<20} {}",
        "ADDRESS", "STATUS", "OPERATION", "SINCE (UTC)", "UNTIL (UTC)"
    )];
    for item in items.into_iter().flatten() {
        lines.push(format!(
            "{:<16} {:<12} {:<38} {:<20} {}",
            item["address"].as_str().unwrap_or("-"),
            item["status"].as_str().unwrap_or("-"),
            item["operationId"].as_str().unwrap_or("-"),
            item["since"]
                .as_i64()
                .map_or("-".to_owned(), utc_from_millis),
            item["until"]
                .as_i64()
                .map_or("-".to_owned(), utc_from_millis),
        ));
    }
    if items.is_none_or(Vec::is_empty) {
        lines.push("(no held or quarantined build addresses)".to_owned());
    }
    lines.join("\n")
}

/// Renders the build secret names. Values are never available.
fn render_image_secrets(value: &Value) -> String {
    let names: Vec<&str> = value
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| item["reference"].as_str())
        .collect();
    if names.is_empty() {
        "(no image build secrets)".to_owned()
    } else {
        names.join("\n")
    }
}

fn render_image_builds(value: Option<&Value>) -> String {
    let Some(items) = value
        .and_then(|value| value.get("items"))
        .and_then(Value::as_array)
    else {
        return String::new();
    };
    if items.is_empty() {
        return "(no image builds)".to_owned();
    }
    let mut lines = vec![format!(
        "{:<38} {:<38} {:<12} {}",
        "ID", "VERSION", "OUTCOME", "TEMPLATE"
    )];
    for item in items {
        let template = item
            .get("template")
            .filter(|template| !template.is_null())
            .map_or_else(
                || "-".to_owned(),
                |template| {
                    format!(
                        "{}:{} {}",
                        template["node"].as_str().unwrap_or("-"),
                        template["vmid"],
                        template["name"].as_str().unwrap_or("-")
                    )
                },
            );
        lines.push(format!(
            "{:<38} {:<38} {:<12} {}",
            item["id"].as_str().unwrap_or("-"),
            item["versionId"].as_str().unwrap_or("-"),
            item["outcome"].as_str().unwrap_or("-"),
            template
        ));
    }
    lines.join("\n")
}

fn render_images(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    // Recipes/versions lists: one row per entry.
    if let Some(items) = value.get("items").and_then(Value::as_array) {
        let mut lines = vec![format!(
            "{:<38} {:<24} {:<20} {}",
            "ID", "NAME", "SOURCE", "PUBLISHED FROM"
        )];
        for item in items {
            lines.push(format!(
                "{:<38} {:<24} {:<20} {}",
                item["id"].as_str().unwrap_or("-"),
                item["name"].as_str().unwrap_or("-"),
                item["source"].as_str().unwrap_or("-"),
                item["publishedFrom"].as_str().unwrap_or("-"),
            ));
        }
        if items.is_empty() {
            lines.push("(no image recipes)".to_owned());
        }
        return lines.join("\n");
    }
    // Single recipe/version/answers: key facts only.
    let mut lines = Vec::new();
    for (key, val) in value.as_object().into_iter().flatten() {
        let rendered = match val {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        lines.push(format!("{key}: {rendered}"));
    }
    if lines.is_empty() {
        lines.push("done".to_owned());
    }
    lines.join("\n")
}

/// Applies the stdin secret rule to `text`; exposed for tests.
///
/// # Errors
///
/// Fails when the value is empty or blank.
#[doc(hidden)]
pub fn finish_secret_for_test(text: &str) -> Result<String, CliError> {
    finish_secret(text.to_owned(), "the secret value")
}

/// Renders the Proxmox surface as human text; exposed for contract tests.
#[doc(hidden)]
#[must_use]
pub fn render_proxmox_for_test(value: &Value) -> String {
    render_proxmox(Some(value))
}

/// Renders external account output as human text; exposed for tests.
#[doc(hidden)]
#[must_use]
pub fn render_accounts_for_test(value: &Value) -> String {
    accounts::render(value)
}

/// Method, path, query pairs, and JSON body of a request.
pub type AccountsRequestForTest = (String, String, Vec<(String, String)>, Option<Value>);

/// The controller request for an `accounts` subcommand, with the stdin
/// token supplied by the caller; exposed for tests.
///
/// # Errors
///
/// Fails when the request cannot be built.
#[doc(hidden)]
pub fn accounts_request_for_test(
    action: &accounts::AccountsAction,
    token: &str,
) -> Result<AccountsRequestForTest, CliError> {
    let (method, path, query, body) = accounts::request(action, || Ok(token.to_owned()))?;
    Ok((
        method.to_string(),
        path,
        query
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
        body,
    ))
}

/// Renders a requests page, request, or wait answer as human text; exposed
/// for tests.
#[doc(hidden)]
#[must_use]
pub fn render_requests_for_test(value: &Value) -> String {
    requests::render(value)
}

/// Renders the Proxmox task-history page as human text; exposed for tests.
#[doc(hidden)]
#[must_use]
pub fn render_proxmox_tasks_for_test(value: &Value) -> String {
    proxmox_tasks::render(value)
}

/// Renders the Proxmox privilege report as human text; exposed for tests.
#[doc(hidden)]
#[must_use]
pub fn render_proxmox_privileges_for_test(value: &Value) -> String {
    proxmox_privileges::render(value)
}

/// Renders the Proxmox node-capacity surface as human text; exposed for tests.
#[doc(hidden)]
#[must_use]
pub fn render_proxmox_nodes_for_test(value: &Value) -> String {
    render_proxmox_nodes(Some(value))
}

fn render_proxmox_nodes(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    let mut lines = Vec::new();
    if let Some(version) = value.get("pveVersion").and_then(Value::as_str) {
        lines.push(format!("PVE {version}"));
    }
    if let Some(observed_at) = value.get("observedAt").and_then(Value::as_i64) {
        lines.push(format!("observed at: {observed_at} (epoch ms)"));
    }
    let capacities = value
        .get("nodeCapacities")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    lines.push(format!(
        "{:<20} {:<10} {:<8} {}",
        "NODE", "CPU", "CPUS", "MEMORY USED / TOTAL"
    ));
    for capacity in &capacities {
        let cpu = capacity["cpuUsageRatio"]
            .as_f64()
            .map_or_else(|| "-".to_owned(), |ratio| format!("{:.1}%", ratio * 100.0));
        let cpu_count = capacity["cpuCount"]
            .as_u64()
            .map_or_else(|| "-".to_owned(), |count| count.to_string());
        let memory = format!(
            "{} / {}",
            human_bytes(capacity["memoryUsedBytes"].as_u64()),
            human_bytes(capacity["memoryTotalBytes"].as_u64())
        );
        let observed_at = capacity
            .get("observedAt")
            .and_then(Value::as_i64)
            .map_or_else(|| "-".to_owned(), |timestamp| timestamp.to_string());
        lines.push(format!(
            "{:<20} {:<10} {:<8} observed {:<17} {}",
            capacity["node"].as_str().unwrap_or("-"),
            cpu,
            cpu_count,
            observed_at,
            memory
        ));
        if let Some(storages) = capacity["storages"].as_array() {
            for storage in storages {
                lines.push(format!(
                    "  {:<18} {} used / {} total",
                    storage["storage"].as_str().unwrap_or("-"),
                    human_bytes(storage["usedBytes"].as_u64()),
                    human_bytes(storage["totalBytes"].as_u64())
                ));
            }
        }
    }
    if capacities.is_empty() {
        lines.push("(no Proxmox nodes reported)".to_owned());
    }
    if let Some(warnings) = value.get("warnings").and_then(Value::as_array)
        && !warnings.is_empty()
    {
        lines.push(String::new());
        lines.push("warnings:".to_owned());
        for warning in warnings.iter().filter_map(Value::as_str) {
            lines.push(format!("  {warning}"));
        }
    }
    lines.join("\n")
}

const BYTE_UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];

fn human_bytes(value: Option<u64>) -> String {
    let Some(value) = value else {
        return "-".to_owned();
    };
    let value = u128::from(value);
    let mut divisor = 1_u128;
    let mut unit = 0;
    while value / divisor >= 1024 && unit < BYTE_UNITS.len() - 1 {
        divisor *= 1024;
        unit += 1;
    }
    if unit == 0 {
        format!("{value} B")
    } else {
        let tenths = (value * 10 + divisor / 2) / divisor;
        format!("{}.{:01} {}", tenths / 10, tenths % 10, BYTE_UNITS[unit])
    }
}

/// Renders the Proxmox guests surface; exposed for contract tests. The
/// guests and accounts endpoints share the page envelope, so the renderer
/// is command-scoped rather than guessing from the payload.
#[doc(hidden)]
#[must_use]
pub fn render_proxmox_guests_for_test(value: &Value) -> String {
    render_proxmox_guests(Some(value))
}

#[allow(clippy::too_many_lines)]
fn render_proxmox_guests(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    // Guests list: one row per guest with its agent state and candidates.
    let Some(items) = value.get("items").and_then(Value::as_array) else {
        return String::new();
    };
    let mut lines = vec![format!(
        "{:<10} {:<10} {:<24} {:<12} {}",
        "VMID", "KIND", "NAME", "AGENT", "FLEET CANDIDATES"
    )];
    for guest in items {
        let agent = match &guest["agent"] {
            Value::Null => "-".to_owned(),
            agent => {
                if agent["online"] == true {
                    "online".to_owned()
                } else {
                    "unreachable".to_owned()
                }
            }
        };
        let candidates = guest["candidates"]
            .as_array()
            .map(|candidates| {
                candidates
                    .iter()
                    .filter_map(|candidate| {
                        Some(format!(
                            "{} ({})",
                            candidate["machineName"].as_str()?,
                            candidate["kind"].as_str()?
                        ))
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        lines.push(format!(
            "{:<10} {:<10} {:<24} {:<12} {}",
            guest["vmid"]
                .as_u64()
                .map_or_else(|| "-".to_owned(), |v| v.to_string()),
            guest["kind"].as_str().unwrap_or("-"),
            guest["name"].as_str().unwrap_or("-"),
            agent,
            if candidates.is_empty() {
                "-"
            } else {
                &candidates
            }
        ));
    }
    if items.is_empty() {
        lines.push("(no guests reported)".to_owned());
    }
    lines.join("\n")
}

#[allow(clippy::too_many_lines)]
fn render_proxmox(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    // Discovery: a snapshot with resources and honest warnings.
    if let Some(resources) = value.get("resources").and_then(Value::as_array) {
        let mut lines = vec![format!(
            "{:<18} {:<10} {:<28} {:<20} {}",
            "KIND", "VMID", "ID", "NAME", "STATUS"
        )];
        for resource in resources {
            lines.push(format!(
                "{:<18} {:<10} {:<28} {:<20} {}",
                resource["kind"].as_str().unwrap_or("-"),
                resource["vmid"]
                    .as_u64()
                    .map_or_else(|| "-".to_owned(), |v| v.to_string()),
                resource["id"].as_str().unwrap_or("-"),
                resource["name"].as_str().unwrap_or("-"),
                resource["status"].as_str().unwrap_or("-"),
            ));
        }
        if resources.is_empty() {
            lines.push("(no resources reported)".to_owned());
        }
        if let Some(warnings) = value.get("warnings").and_then(Value::as_array)
            && !warnings.is_empty()
        {
            lines.push(String::new());
            lines.push("warnings:".to_owned());
            for warning in warnings {
                if let Some(text) = warning.as_str() {
                    lines.push(format!("  {text}"));
                }
            }
        }
        if let Some(version) = value.get("pveVersion").and_then(Value::as_str) {
            lines.insert(0, format!("PVE {version}"));
        }
        return lines.join("\n");
    }
    // Guests list: one row per guest with its agent state and candidates.
    if let Some(items) = value.get("items").and_then(Value::as_array)
        && items.first().is_some_and(|item| item.get("vmid").is_some())
    {
        let mut lines = vec![format!(
            "{:<10} {:<10} {:<24} {:<12} {}",
            "VMID", "KIND", "NAME", "AGENT", "FLEET CANDIDATES"
        )];
        for guest in items {
            let agent = match &guest["agent"] {
                Value::Null => "-".to_owned(),
                agent => {
                    if agent["online"] == true {
                        "online".to_owned()
                    } else {
                        "unreachable".to_owned()
                    }
                }
            };
            let candidates = guest["candidates"]
                .as_array()
                .map(|candidates| {
                    candidates
                        .iter()
                        .filter_map(|candidate| {
                            Some(format!(
                                "{} ({})",
                                candidate["machineName"].as_str()?,
                                candidate["kind"].as_str()?
                            ))
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            lines.push(format!(
                "{:<10} {:<10} {:<24} {:<12} {}",
                guest["vmid"]
                    .as_u64()
                    .map_or_else(|| "-".to_owned(), |v| v.to_string()),
                guest["kind"].as_str().unwrap_or("-"),
                guest["name"].as_str().unwrap_or("-"),
                agent,
                if candidates.is_empty() {
                    "-"
                } else {
                    &candidates
                }
            ));
        }
        if items.is_empty() {
            lines.push("(no guests reported)".to_owned());
        }
        return lines.join("\n");
    }
    // Accounts list: one row per account with its trust state.
    if let Some(items) = value.get("items").and_then(Value::as_array) {
        let mut lines = vec![format!(
            "{:<38} {:<24} {:<32} {}",
            "ID", "NAME", "TOKEN ID", "TRUST"
        )];
        for account in items {
            lines.push(format!(
                "{:<38} {:<24} {:<32} {}",
                account["id"].as_str().unwrap_or("-"),
                account["name"].as_str().unwrap_or("-"),
                account["tokenId"].as_str().unwrap_or("-"),
                account["fingerprintState"].as_str().unwrap_or("-"),
            ));
        }
        if items.is_empty() {
            lines.push("(no Proxmox accounts)".to_owned());
        }
        return lines.join("\n");
    }
    // Single account / fingerprint / deletion answers: key facts only.
    let mut lines = Vec::new();
    for (key, val) in value.as_object().into_iter().flatten() {
        let rendered = match val {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        lines.push(format!("{key}: {rendered}"));
    }
    if lines.is_empty() {
        lines.push("account removed".to_owned());
    }
    lines.join("\n")
}

/// Renders the tailnet surface as human text; exposed for contract tests.
#[doc(hidden)]
#[must_use]
pub fn render_tailnet_for_test(value: &Value) -> String {
    render_tailnet(Some(value))
}

fn render_tailnet(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    if let Some(items) = value.get("items").and_then(Value::as_array) {
        let mut lines = vec![format!(
            "{:<22} {:<12} {:<30} {}",
            "NODE ID", "STATE", "DEVICE", "FLEET CANDIDATES"
        )];
        for item in items {
            let state = if item["connectedToControl"] == true {
                "connected"
            } else if item["online"] == true {
                "online"
            } else {
                "offline"
            };
            let candidates = item["candidates"]
                .as_array()
                .map(|candidates| {
                    candidates
                        .iter()
                        .filter_map(|candidate| {
                            Some(format!(
                                "{} ({})",
                                candidate["machineName"].as_str()?,
                                candidate["kind"].as_str()?
                            ))
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let device = format!(
                "{} {}",
                item["hostname"].as_str().unwrap_or("-"),
                item["addresses"]
                    .as_array()
                    .and_then(|addresses| addresses.first())
                    .and_then(Value::as_str)
                    .unwrap_or("-")
            );
            lines.push(format!(
                "{:<22} {:<12} {:<30} {}",
                item["nodeId"].as_str().unwrap_or("-"),
                state,
                device,
                if candidates.is_empty() {
                    "-"
                } else {
                    &candidates
                }
            ));
        }
        if items.is_empty() {
            lines.push("(no tailnet devices)".to_owned());
        }
        return lines.join("\n");
    }
    // Status/configure/clear answer: key facts only.
    let mut lines = Vec::new();
    for (key, val) in value.as_object().into_iter().flatten() {
        let rendered = match val {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        lines.push(format!("{key}: {rendered}"));
    }
    lines.join("\n")
}

/// ` (windows)` when the endpoint's guest OS was recorded (ADR 0021); empty
/// while unknown, so output for existing endpoints does not change.
fn endpoint_os_suffix(endpoint: &Value) -> String {
    endpoint["guestOs"]
        .as_str()
        .map(|os| format!(" ({os})"))
        .unwrap_or_default()
}

/// The draft's login-shell check (ADR 0021) as one line.
fn shell_check_line(check: &Value) -> String {
    let shell = check["shell"].as_str().unwrap_or("-");
    match (check["guestOs"].as_str(), check["refusalReason"].as_str()) {
        (_, Some(reason)) => format!(
            "shell: {shell}, refused: {reason} ({})",
            check["refusalDetail"].as_str().unwrap_or("-")
        ),
        (Some(os), None) => format!("shell: {shell} (guest OS {os})"),
        (None, None) => format!("shell: {shell} (guest OS unknown)"),
    }
}

fn draft_detail(draft: &Value) -> String {
    let mut lines = Vec::new();
    for key in ["id", "name", "description", "stage", "hostKeyStage"] {
        if let Some(value) = draft.get(key) {
            let rendered = match value {
                Value::String(text) => text.clone(),
                Value::Null => continue,
                other => other.to_string(),
            };
            lines.push(format!("{key}: {rendered}"));
        }
    }
    lines.push(format!(
        "endpoint: {}@{}:{}",
        draft["endpoint"]["user"].as_str().unwrap_or("-"),
        draft["endpoint"]["host"].as_str().unwrap_or("-"),
        draft["endpoint"]["port"]
    ));
    match &draft["auth"] {
        auth if auth["type"] == "identityFile" => lines.push(format!(
            "auth: identity file {}",
            auth["path"].as_str().unwrap_or("-")
        )),
        auth if auth["type"] == "agent" => lines.push("auth: ssh agent".to_owned()),
        _ => {}
    }
    if let Some(key) = draft.get("hostKey")
        && !key.is_null()
    {
        lines.push(format!(
            "hostKey: {} {}",
            key["keyType"].as_str().unwrap_or("-"),
            key["fingerprint"].as_str().unwrap_or("-")
        ));
    }
    if let Some(fingerprint) = draft.get("confirmedFingerprint")
        && !fingerprint.is_null()
    {
        lines.push(format!("confirmedFingerprint: {fingerprint}"));
    }
    if let Some(test) = draft.get("lastTest")
        && !test.is_null()
    {
        let outcome = if test["connectAttempted"] == true && test["connected"] == true {
            "connected"
        } else if test["connectAttempted"] == true {
            "failed"
        } else {
            "not attempted (fingerprint unconfirmed)"
        };
        lines.push(format!(
            "lastTest: {outcome}{}",
            test["detail"]
                .as_str()
                .map(|detail| format!(" ({detail})"))
                .unwrap_or_default()
        ));
    }
    if let Some(check) = draft.get("shellCheck")
        && !check.is_null()
    {
        lines.push(shell_check_line(check));
    }
    if let Some(hint) = draft.get("profileHint")
        && !hint.is_null()
    {
        lines.push(format!("profileHint: {hint}"));
    }
    match draft["facts"].as_array() {
        Some(facts) if !facts.is_empty() => {
            lines.push(format!("facts: {}", facts.len()));
            for fact in facts {
                lines.push(format!(
                    "  {}.{} = {} ({})",
                    fact["namespace"].as_str().unwrap_or("-"),
                    fact["name"].as_str().unwrap_or("-"),
                    fact["value"].as_str().unwrap_or("–"),
                    fact["status"].as_str().unwrap_or("-"),
                ));
            }
        }
        _ => lines.push("facts: (none discovered)".to_owned()),
    }
    match draft["duplicates"].as_array() {
        Some(candidates) if !candidates.is_empty() => {
            lines.push("duplicates (warned, not merged):".to_owned());
            for candidate in candidates {
                lines.push(format!(
                    "  {} {} ({})",
                    candidate["machineId"].as_str().unwrap_or("-"),
                    candidate["reference"].as_str().unwrap_or("-"),
                    candidate["machineStatus"].as_str().unwrap_or("-"),
                ));
            }
        }
        _ => {}
    }
    lines.join("\n")
}

fn machine_line(machine: &Value) -> String {
    let endpoint = machine["endpoints"]
        .as_array()
        .and_then(|endpoints| endpoints.first())
        .and_then(|endpoint| endpoint["reference"].as_str())
        .unwrap_or("-");
    let tags = machine["tags"]
        .as_array()
        .map(|tags| {
            tags.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    format!(
        "{:<24} {:<10} {:<32} {}",
        machine["name"].as_str().unwrap_or("-"),
        machine["machineStatus"].as_str().unwrap_or("-"),
        endpoint,
        tags
    )
}

fn machine_detail(machine: &Value) -> String {
    let mut lines = Vec::new();
    for key in [
        "id",
        "name",
        "description",
        "kind",
        "machineStatus",
        "lastSeenAt",
        "createdAt",
        "updatedAt",
    ] {
        if let Some(value) = machine.get(key) {
            let rendered = match value {
                Value::String(text) => text.clone(),
                Value::Null => continue,
                other => other.to_string(),
            };
            lines.push(format!("{key}: {rendered}"));
        }
    }
    if let Some(link) = machine.get("runsOn").filter(|link| !link.is_null()) {
        lines.push(format!(
            "runsOn: {} {}/{} on {}",
            link["accountId"].as_str().unwrap_or("-"),
            link["guestKind"].as_str().unwrap_or("-"),
            link["vmid"]
                .as_u64()
                .map_or_else(|| "-".to_owned(), |vmid| vmid.to_string()),
            link["node"].as_str().unwrap_or("-")
        ));
    }
    for (label, key) in [
        ("endpoints", "endpoints"),
        ("tags", "tags"),
        ("groups", "groups"),
    ] {
        if let Some(items) = machine.get(key).and_then(Value::as_array) {
            let rendered = items
                .iter()
                .map(|item| match (key, item) {
                    ("endpoints", endpoint) => format!(
                        "  {} {}{}",
                        endpoint["kind"].as_str().unwrap_or("-"),
                        endpoint["reference"].as_str().unwrap_or("-"),
                        endpoint_os_suffix(endpoint)
                    ),
                    (_, tag) => format!("  {}", tag.as_str().unwrap_or("-")),
                })
                .collect::<Vec<_>>()
                .join("\n");
            lines.push(format!(
                "{label}:{}{}",
                if rendered.is_empty() { " (none)" } else { "" },
                if rendered.is_empty() {
                    String::new()
                } else {
                    format!("\n{rendered}")
                }
            ));
        }
    }
    if let Some(observation) = machine.get("lastObservation")
        && !observation.is_null()
    {
        lines.push(format!(
            "lastObservation: {} at {}",
            observation["source"].as_str().unwrap_or("-"),
            observation["collectedAt"]
        ));
    }
    if let Some(capabilities) = machine.get("capabilities").and_then(Value::as_array) {
        if capabilities.is_empty() {
            lines.push("capabilities: (none observed)".to_owned());
        } else {
            lines.push("capabilities:".to_owned());
            for fact in capabilities {
                lines.push(format!(
                    "  {}.{} = {} ({}, {}) at {}",
                    fact["namespace"].as_str().unwrap_or("-"),
                    fact["name"].as_str().unwrap_or("-"),
                    fact["value"].as_str().unwrap_or("–"),
                    fact["status"].as_str().unwrap_or("-"),
                    fact["source"].as_str().unwrap_or("-"),
                    fact["observedAt"]
                ));
            }
        }
    }
    lines.join("\n")
}

fn operation_detail(operation: &Value) -> String {
    let mut lines = Vec::new();
    for (key, val) in operation.as_object().into_iter().flatten() {
        let rendered = match val {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        lines.push(format!("{key}: {rendered}"));
    }
    lines.join("\n")
}

/// The auth value the checkout commands share.
fn checkout_auth_value(auth: &OnboardAuthArg) -> serde_json::Value {
    match auth {
        OnboardAuthArg::Agent => serde_json::json!({ "type": "agent" }),
        OnboardAuthArg::IdentityFile(path) => {
            serde_json::json!({ "type": "identityFile", "path": path })
        }
    }
}

/// The start-discovery request body.
fn checkout_request_body(
    machine: &str,
    endpoint: &str,
    auth: &OnboardAuthArg,
) -> serde_json::Value {
    serde_json::json!({
        "machineId": machine,
        "endpointId": endpoint,
        "auth": checkout_auth_value(auth),
        "timeoutSeconds": 120,
    })
}

/// The record-checkouts request body: the discovery result read from
/// standard input supplies the checkouts.
fn record_checkouts_body(machine: &str) -> Result<serde_json::Value, CliError> {
    let stdin = read_stdin_line("the discovery result")?;
    let parsed: serde_json::Value =
        serde_json::from_str(stdin.trim()).map_err(|error| CliError {
            message: format!("the discovery result is not JSON: {error}"),
        })?;
    Ok(serde_json::json!({
        "machineId": machine,
        "checkouts": parsed["data"]["result"]["checkouts"]
            .as_array()
            .cloned()
            .unwrap_or_else(|| parsed["checkouts"].as_array().cloned().unwrap_or_default()),
    }))
}

/// The create-operation body for one checkout action.
fn checkout_operation_body(
    kind: &str,
    machine: &str,
    endpoint: &str,
    auth: &OnboardAuthArg,
    root: Option<String>,
    branch: Option<String>,
) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "machineId": machine,
        "endpointId": endpoint,
        "auth": checkout_auth_value(auth),
        "timeoutSeconds": 300,
    });
    if let Some(root) = root {
        payload["root"] = serde_json::json!(root);
    }
    if let Some(branch) = branch {
        payload["branch"] = serde_json::json!(branch);
    }
    serde_json::json!({
        "kind": kind,
        "payload": payload,
    })
}

/// The create-operation body for a guarded agent config write; the
/// contents arrive on standard input.
fn checkout_write_config_body(
    machine: &str,
    endpoint: &str,
    auth: &OnboardAuthArg,
    root: &str,
    file_name: &str,
) -> Result<serde_json::Value, CliError> {
    let contents = read_stdin_line("the file contents")?;
    Ok(serde_json::json!({
        "kind": "projects.write-config",
        "payload": {
            "machineId": machine,
            "endpointId": endpoint,
            "auth": checkout_auth_value(auth),
            "root": root,
            "fileName": file_name,
            "contents": contents,
            "timeoutSeconds": 120,
        },
    }))
}

/// Parses one `fleetctl skills` subcommand.
#[allow(clippy::too_many_lines)]
fn parse_skills_command(verb: &str, machine_id: &str, rest: &[&str]) -> Result<Command, CliError> {
    let mut endpoint: Option<String> = None;
    let mut auth: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut skills_root: Option<String> = None;
    let mut artifact_url: Option<String> = None;
    let mut artifact_sha256: Option<String> = None;
    let mut skill: Option<String> = None;
    let mut reference: Option<String> = None;
    let mut references: Vec<String> = Vec::new();
    let mut source_url: Option<String> = None;
    let mut path: Option<String> = None;
    let mut paths: Vec<String> = Vec::new();
    let mut git_subpath: Option<String> = None;
    let mut branch: Option<String> = None;
    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut icon: Option<String> = None;
    let mut local = false;
    let mut git = false;
    let mut sync = false;
    let mut sync_preset: Option<String> = None;
    let mut force = false;
    let mut agents: Vec<String> = Vec::new();
    let mut dry_run = false;
    let mut confirm = false;
    let mut wait = false;
    let mut timeout: Option<u64> = None;
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--endpoint" => endpoint = Some(value("endpoint")?.to_owned()),
            "--auth" => auth = Some(value("auth")?.to_owned()),
            "--identity" => identity = Some(value("identity")?.to_owned()),
            "--skills-root" => skills_root = Some(value("skills-root")?.to_owned()),
            "--artifact-url" => artifact_url = Some(value("artifact-url")?.to_owned()),
            "--artifact-sha256" => artifact_sha256 = Some(value("artifact-sha256")?.to_owned()),
            "--skill" => skill = Some(value("skill")?.to_owned()),
            "--reference" => reference = Some(value("reference")?.to_owned()),
            "--reference-batch" => references.push(value("reference-batch")?.to_owned()),
            "--source-url" => source_url = Some(value("source-url")?.to_owned()),
            "--path" => path = Some(value("path")?.to_owned()),
            "--path-batch" => paths.push(value("path-batch")?.to_owned()),
            "--git-subpath" => git_subpath = Some(value("git-subpath")?.to_owned()),
            "--branch" => branch = Some(value("branch")?.to_owned()),
            "--name" => name = Some(value("name")?.to_owned()),
            "--description" => description = Some(value("description")?.to_owned()),
            "--icon" => icon = Some(value("icon")?.to_owned()),
            "--local" => local = true,
            "--git" => git = true,
            "--sync" => sync = true,
            "--sync-preset" => sync_preset = Some(value("sync-preset")?.to_owned()),
            "--force" => force = true,
            "--agent" => agents.push(value("agent")?.to_owned()),
            "--dry-run" => dry_run = true,
            "--yes" => confirm = true,
            "--wait" => wait = true,
            "--timeout" => {
                let parsed = value("timeout")?;
                timeout = Some(parsed.parse().map_err(|_| CliError {
                    message: format!("--timeout must be a number, not {parsed:?}"),
                })?);
            }
            other => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
        }
    }
    let auth_arg = match (auth.as_deref(), identity) {
        (Some("agent"), _) => OnboardAuthArg::Agent,
        (Some("identity-file"), Some(path)) => OnboardAuthArg::IdentityFile(path),
        (Some("identity-file"), None) => {
            return Err(CliError {
                message: "--auth identity-file requires --identity <path>".to_owned(),
            });
        }
        (Some(other), _) => {
            return Err(CliError {
                message: format!("--auth must be agent or identity-file, not {other:?}"),
            });
        }
        (None, _) => {
            return Err(CliError {
                message: "--auth is required: agent or identity-file".to_owned(),
            });
        }
    };
    let endpoint = endpoint.ok_or_else(|| CliError {
        message: "--endpoint <endpoint-id> is required".to_owned(),
    })?;
    let library_action = match verb {
        "install" | "update" | "check" | "remove" | "adopt" | "set-source" => {
            Some(format!("skills.{verb}"))
        }
        "preset-create" => Some("presets.create".to_owned()),
        "preset-update" => Some("presets.update".to_owned()),
        "preset-delete" => Some("presets.delete".to_owned()),
        "preset-add-skill" => Some("presets.add-skill".to_owned()),
        "preset-remove-skill" => Some("presets.remove-skill".to_owned()),
        "preset-deploy" => Some("presets.deploy".to_owned()),
        "preset-undeploy" => Some("presets.undeploy".to_owned()),
        _ => None,
    };
    if library_action.is_none() && confirm {
        return Err(CliError {
            message: "--yes applies only to remove and preset-delete".to_owned(),
        });
    }
    if let Some(action) = library_action {
        if matches!(action.as_str(), "skills.remove" | "presets.delete") && !confirm {
            return Err(CliError {
                message: "this action requires explicit --yes confirmation".to_owned(),
            });
        }
        if confirm && !matches!(action.as_str(), "skills.remove" | "presets.delete") {
            return Err(CliError {
                message: "--yes applies only to remove and preset-delete".to_owned(),
            });
        }
        if dry_run
            && !matches!(
                action.as_str(),
                "skills.remove"
                    | "skills.adopt"
                    | "skills.set-source"
                    | "presets.deploy"
                    | "presets.undeploy"
                    | "presets.delete"
            )
        {
            return Err(CliError {
                message: "the pinned CLI does not support --dry-run for this action".to_owned(),
            });
        }
        let reference = reference.or(skill);
        if !references.is_empty() && action != "skills.remove" {
            return Err(CliError {
                message: "--reference-batch applies to remove only".to_owned(),
            });
        }
        if local && git || sync && sync_preset.is_some() {
            return Err(CliError {
                message: "install source and sync flags are mutually exclusive".to_owned(),
            });
        }
        if force && action != "skills.set-source" {
            return Err(CliError {
                message: "--force applies only to set-source".to_owned(),
            });
        }
        let missing = match action.as_str() {
            "skills.install" | "presets.create" | "presets.update" | "presets.delete"
            | "presets.deploy" | "presets.undeploy" => reference.is_none(),
            "skills.remove" => reference.is_none() && references.is_empty(),
            "skills.adopt" => path.is_none() && paths.is_empty(),
            "skills.set-source" => reference.is_none() || source_url.is_none(),
            "presets.add-skill" | "presets.remove-skill" => reference.is_none() || path.is_none(),
            _ => false,
        };
        if missing {
            return Err(CliError {
                message: "the selected action requires a reference or path".to_owned(),
            });
        }
        if action == "presets.update" && name.is_none() && description.is_none() && icon.is_none() {
            return Err(CliError {
                message: "preset update needs --name, --description, or --icon".to_owned(),
            });
        }
        if artifact_url.is_some() || artifact_sha256.is_some() {
            return Err(CliError {
                message: "artifact pin flags apply to probe only".to_owned(),
            });
        }
        return Ok(Command::SkillsLibraryOperation {
            machine: machine_id.to_owned(),
            endpoint,
            auth: auth_arg,
            action,
            reference,
            references,
            source_url,
            path,
            paths,
            git_subpath,
            branch,
            name,
            description,
            icon,
            local,
            git,
            sync,
            sync_preset,
            force,
            agents,
            skills_root,
            dry_run,
            confirm,
            wait,
            timeout,
        });
    }
    if verb == "probe" {
        // Probe-only flags on a mutation, or mutation-only flags on a
        // probe, are typos the caller must see, not silently dropped.
        if !agents.is_empty() || skill.is_some() || dry_run {
            return Err(CliError {
                message: "--skill/--agent/--dry-run apply to deploy and undeploy only".to_owned(),
            });
        }
        if artifact_url.is_some() != artifact_sha256.is_some() {
            return Err(CliError {
                message: "--artifact-url and --artifact-sha256 must be supplied together"
                    .to_owned(),
            });
        }
        return Ok(Command::SkillsProbe {
            machine: machine_id.to_owned(),
            endpoint,
            auth: auth_arg,
            skills_root,
            artifact_url,
            artifact_sha256,
            wait,
            timeout,
        });
    }
    match verb {
        "deploy" | "undeploy" => {
            let skill = skill.ok_or_else(|| CliError {
                message: "--skill <id> is required".to_owned(),
            })?;
            if agents.is_empty() {
                return Err(CliError {
                    message: "--agent <id> is required at least once".to_owned(),
                });
            }
            if artifact_url.is_some() || artifact_sha256.is_some() {
                return Err(CliError {
                    message: "--artifact-url/--artifact-sha256 apply to probe only".to_owned(),
                });
            }
            if verb == "deploy" {
                Ok(Command::SkillsDeploy {
                    machine: machine_id.to_owned(),
                    endpoint,
                    auth: auth_arg,
                    skill,
                    agents,
                    skills_root,
                    dry_run,
                    wait,
                    timeout,
                })
            } else {
                Ok(Command::SkillsUndeploy {
                    machine: machine_id.to_owned(),
                    endpoint,
                    auth: auth_arg,
                    skill,
                    agents,
                    skills_root,
                    dry_run,
                    wait,
                    timeout,
                })
            }
        }
        _ => Err(CliError { message: usage() }),
    }
}

/// The start-skills-operation request body.
#[allow(clippy::too_many_arguments)]
fn skills_request_body(
    machine: &str,
    endpoint: &str,
    auth: &OnboardAuthArg,
    skill: Option<&str>,
    agents: &[String],
    skills_root: Option<&String>,
    dry_run: bool,
    direction: Option<&str>,
    artifact_url: Option<&String>,
    artifact_sha256: Option<&String>,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "machineId": machine,
        "endpointId": endpoint,
        "auth": checkout_auth_value(auth),
        "agents": agents,
        "dryRun": dry_run,
        "timeoutSeconds": 300,
    });
    if let Some(skill) = skill {
        body["skillId"] = serde_json::json!(skill);
    }
    if let Some(root) = skills_root {
        body["skillsRoot"] = serde_json::json!(root);
    }
    if let Some(direction) = direction {
        body["direction"] = serde_json::json!(direction);
    }
    if let Some(url) = artifact_url {
        body["artifactUrl"] = serde_json::json!(url);
    }
    if let Some(sha256) = artifact_sha256 {
        body["artifactSha256"] = serde_json::json!(sha256);
    }
    body
}

/// Resolves the `--auth`/`--identity` pair into the shared auth argument.
/// The same input errors the same way in every command family: a silent
/// discard would make a caller believe an identity file was honored.
fn resolve_auth_argument(
    auth: Option<&str>,
    identity: Option<String>,
) -> Result<OnboardAuthArg, CliError> {
    match (auth, identity) {
        (Some("agent"), None) => Ok(OnboardAuthArg::Agent),
        (Some("agent"), Some(_)) => Err(CliError {
            message: "--identity applies to --auth identity-file only".to_owned(),
        }),
        (Some("identity-file"), Some(path)) => Ok(OnboardAuthArg::IdentityFile(path)),
        (Some("identity-file"), None) => Err(CliError {
            message: "--auth identity-file requires --identity <path>".to_owned(),
        }),
        (Some(other), _) => Err(CliError {
            message: format!("--auth must be agent or identity-file, not {other:?}"),
        }),
        (None, _) => Err(CliError {
            message: "--auth is required: agent or identity-file".to_owned(),
        }),
    }
}

/// Parses one `fleetctl frogenv` subcommand.
fn parse_frogenv_command(
    action: &str,
    machine_id: &str,
    rest: &[&str],
) -> Result<Command, CliError> {
    let valid_action = matches!(
        action,
        "status" | "setup" | "login" | "request" | "sync" | "run"
    );
    if !valid_action {
        return Err(CliError { message: usage() });
    }
    let mut endpoint: Option<String> = None;
    let mut auth: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut root: Option<String> = None;
    let mut command: Vec<String> = Vec::new();
    let mut wait = false;
    let mut timeout: Option<u64> = None;
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--endpoint" => endpoint = Some(value("endpoint")?.to_owned()),
            "--auth" => auth = Some(value("auth")?.to_owned()),
            "--identity" => identity = Some(value("identity")?.to_owned()),
            "--root" => root = Some(value("root")?.to_owned()),
            "--" => {
                // Everything after `--` is the env run command array.
                command = flags.by_ref().map(std::borrow::ToOwned::to_owned).collect();
                break;
            }
            "--wait" => wait = true,
            "--timeout" => {
                let parsed = value("timeout")?;
                timeout = Some(parsed.parse().map_err(|_| CliError {
                    message: format!("--timeout must be a number, not {parsed:?}"),
                })?);
            }
            other => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
        }
    }
    let auth_arg = resolve_auth_argument(auth.as_deref(), identity)?;
    let endpoint = endpoint.ok_or_else(|| CliError {
        message: "--endpoint <endpoint-id> is required".to_owned(),
    })?;
    // `run` requires a root and a command; the other actions take
    // neither, and the separator itself is run-only: a bare `--` on a
    // non-run action is a malformed form, not an empty command.
    if action == "run" {
        if root.is_none() {
            return Err(CliError {
                message: "--root <path> is required for env run".to_owned(),
            });
        }
        if command.is_empty() {
            return Err(CliError {
                message: "a command must follow `--` for env run".to_owned(),
            });
        }
    } else if root.is_some() || !command.is_empty() {
        return Err(CliError {
            message: "--root and a command apply to env run only".to_owned(),
        });
    }
    Ok(Command::FrogenvOperation {
        machine: machine_id.to_owned(),
        endpoint,
        auth: auth_arg,
        action: action.to_owned(),
        root,
        command,
        wait,
        timeout,
    })
}

/// The start-frogenv-operation request body.
fn frogenv_request_body(
    machine: &str,
    endpoint: &str,
    auth: &OnboardAuthArg,
    action: &str,
    root: Option<&String>,
    command: &[String],
) -> serde_json::Value {
    let action = match action {
        "status" => "status",
        "setup" => "setup",
        "login" => "login",
        "request" => "request",
        "sync" => "sync",
        _ => "envRun",
    };
    let mut body = serde_json::json!({
        "machineId": machine,
        "endpointId": endpoint,
        "auth": checkout_auth_value(auth),
        "action": action,
        "timeoutSeconds": 300,
    });
    if let Some(root) = root {
        body["root"] = serde_json::json!(root);
    }
    if !command.is_empty() {
        body["command"] = serde_json::json!(command);
    }
    body
}

/// Parses one `fleetctl mise` subcommand.
fn parse_mise_command(action: &str, machine_id: &str, rest: &[&str]) -> Result<Command, CliError> {
    let valid_action = matches!(action, "inventory" | "status" | "install" | "exec");
    if !valid_action {
        return Err(CliError { message: usage() });
    }
    let mut endpoint: Option<String> = None;
    let mut auth: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut tool: Option<String> = None;
    let mut version: Option<String> = None;
    let mut root: Option<String> = None;
    let mut command: Vec<String> = Vec::new();
    let mut wait = false;
    let mut timeout: Option<u64> = None;
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--endpoint" => endpoint = Some(value("endpoint")?.to_owned()),
            "--auth" => auth = Some(value("auth")?.to_owned()),
            "--identity" => identity = Some(value("identity")?.to_owned()),
            "--tool" => tool = Some(value("tool")?.to_owned()),
            "--version" => version = Some(value("version")?.to_owned()),
            "--root" => root = Some(value("root")?.to_owned()),
            "--" => {
                // Everything after `--` is the exec command array.
                command = flags.by_ref().map(std::borrow::ToOwned::to_owned).collect();
                break;
            }
            "--wait" => wait = true,
            "--timeout" => {
                let parsed = value("timeout")?;
                timeout = Some(parsed.parse().map_err(|_| CliError {
                    message: format!("--timeout must be a number, not {parsed:?}"),
                })?);
            }
            other => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
        }
    }
    let auth_arg = resolve_auth_argument(auth.as_deref(), identity)?;
    let endpoint = endpoint.ok_or_else(|| CliError {
        message: "--endpoint <endpoint-id> is required".to_owned(),
    })?;
    // Action-specific requirements: install needs tool+version, exec
    // needs root+command, and the read-only actions take neither.
    if action == "install" {
        if tool.is_none() || version.is_none() {
            return Err(CliError {
                message: "--tool <name> and --version <pin> are required for install".to_owned(),
            });
        }
    } else if action == "exec" {
        if root.is_none() {
            return Err(CliError {
                message: "--root <path> is required for exec".to_owned(),
            });
        }
        if command.is_empty() {
            return Err(CliError {
                message: "a command must follow `--` for exec".to_owned(),
            });
        }
    } else if tool.is_some() || version.is_some() || root.is_some() || !command.is_empty() {
        return Err(CliError {
            message: "--tool/--version apply to install and --root/-- apply to exec only"
                .to_owned(),
        });
    }
    Ok(Command::MiseOperation {
        machine: machine_id.to_owned(),
        endpoint,
        auth: auth_arg,
        action: action.to_owned(),
        tool,
        version,
        root,
        command,
        wait,
        timeout,
    })
}

/// The start-mise-operation request body.
#[allow(clippy::too_many_arguments)]
fn mise_request_body(
    machine: &str,
    endpoint: &str,
    auth: &OnboardAuthArg,
    action: &str,
    tool: Option<&String>,
    version: Option<&String>,
    root: Option<&String>,
    command: &[String],
) -> serde_json::Value {
    let action = match action {
        "inventory" => "inventory",
        "status" => "status",
        "install" => "install",
        _ => "exec",
    };
    let mut body = serde_json::json!({
        "machineId": machine,
        "endpointId": endpoint,
        "auth": checkout_auth_value(auth),
        "action": action,
        "timeoutSeconds": 300,
    });
    if let Some(tool) = tool {
        body["tool"] = serde_json::json!(tool);
    }
    if let Some(version) = version {
        body["version"] = serde_json::json!(version);
    }
    if let Some(root) = root {
        body["root"] = serde_json::json!(root);
    }
    if !command.is_empty() {
        body["command"] = serde_json::json!(command);
    }
    body
}

/// Parses one `fleetctl apply` subcommand: the plan identity and its
/// flags; the plan JSON itself is read from standard input at request
/// time.
fn parse_apply_plan_command(machine_id: &str, rest: &[&str]) -> Result<Command, CliError> {
    let (mut endpoint, mut auth, mut identity, mut plan_id) = (None, None, None, None);
    let (mut wait, mut timeout) = (false, None);
    let mut approvals = Vec::new();
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--endpoint" => endpoint = Some(value("endpoint")?.to_owned()),
            "--auth" => auth = Some(value("auth")?.to_owned()),
            "--identity" => identity = Some(value("identity")?.to_owned()),
            "--plan-id" => plan_id = Some(value("plan-id")?.to_owned()),
            "--approve" => {
                let raw = value("approve")?;
                let (order, kind) = raw
                    .split_once(':')
                    .and_then(|(order, kind)| Some((order.parse::<u32>().ok()?, kind)))
                    .filter(|(_, kind)| !kind.is_empty())
                    .ok_or_else(|| CliError {
                        message: format!("--approve must be <order>:<kind>, not {raw:?}"),
                    })?;
                approvals.push((order, kind.to_owned()));
            }
            "--wait" => wait = true,
            "--timeout" => {
                let parsed = value("timeout")?;
                timeout = Some(parsed.parse().map_err(|_| CliError {
                    message: format!("--timeout must be a number, not {parsed:?}"),
                })?);
            }
            other => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
        }
    }
    let auth: Option<String> = auth;
    Ok(Command::ApplyPlan {
        machine: machine_id.to_owned(),
        plan_id: plan_id.ok_or_else(|| CliError {
            message: "--plan-id <id> is required".to_owned(),
        })?,
        endpoint: endpoint.ok_or_else(|| CliError {
            message: "--endpoint <endpoint-id> is required".to_owned(),
        })?,
        auth: resolve_auth_argument(auth.as_deref(), identity)?,
        approvals,
        wait,
        timeout,
    })
}

fn parse_apply_command(machine_id: &str, rest: &[&str]) -> Result<Command, CliError> {
    let mut endpoint: Option<String> = None;
    let mut auth: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut plan_id: Option<String> = None;
    let mut wait = false;
    let mut timeout: Option<u64> = None;
    let mut flags = rest.iter().copied();
    while let Some(flag) = flags.next() {
        let mut value = |name: &str| {
            flags.next().ok_or_else(|| CliError {
                message: format!("--{name} requires a value"),
            })
        };
        match flag {
            "--endpoint" => endpoint = Some(value("endpoint")?.to_owned()),
            "--auth" => auth = Some(value("auth")?.to_owned()),
            "--identity" => identity = Some(value("identity")?.to_owned()),
            "--plan-id" => plan_id = Some(value("plan-id")?.to_owned()),
            "--wait" => wait = true,
            "--timeout" => {
                let parsed = value("timeout")?;
                timeout = Some(parsed.parse().map_err(|_| CliError {
                    message: format!("--timeout must be a number, not {parsed:?}"),
                })?);
            }
            other => {
                return Err(CliError {
                    message: format!("unknown flag {other:?}; see the usage below\n\n{}", usage()),
                });
            }
        }
    }
    let auth_arg = resolve_auth_argument(auth.as_deref(), identity)?;
    Ok(Command::ApplyWorkflow {
        machine: machine_id.to_owned(),
        endpoint: endpoint.ok_or_else(|| CliError {
            message: "--endpoint <endpoint-id> is required".to_owned(),
        })?,
        auth: auth_arg,
        plan_id: plan_id.ok_or_else(|| CliError {
            message: "--plan-id <id> is required".to_owned(),
        })?,
        wait,
        timeout,
    })
}

#[cfg(test)]
mod proxmox_destroy_tests {
    use super::*;
    #[test]
    fn positional_destroy_uses_review_flow_and_wait() {
        let invocation = parse(
            &[
                "proxmox",
                "destroy",
                "account",
                "pve",
                "101",
                "--purge",
                "--wait",
                "--timeout",
                "42",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        let Command::ProxmoxDestructive {
            action,
            account_id,
            node,
            vmid,
            params,
            wait,
            timeout,
        } = invocation.command
        else {
            panic!("expected reviewed operation")
        };
        assert_eq!(
            (action.as_str(), account_id.as_str(), node.as_str(), vmid),
            ("destroy", "account", "pve", 101)
        );
        assert!(wait);
        assert_eq!(timeout, Some(42));
        assert_eq!(
            serde_json::from_str::<Value>(&params.unwrap()).unwrap(),
            serde_json::json!({"purge":true})
        );
    }
    #[test]
    fn destroy_reviews_runs_and_waits_over_http() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for response in [
                serde_json::json!({"data":{"reviewToken":"review-token","params":{"purge":false}}}),
                serde_json::json!({"data":{"id":"op-1","state":"pending"}}),
                serde_json::json!({"data":{"id":"op-1","state":"succeeded"}}),
            ] {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut bytes = Vec::new();
                loop {
                    let mut chunk = [0; 4096];
                    let count = socket.read(&mut chunk).unwrap();
                    assert!(count > 0);
                    bytes.extend_from_slice(&chunk[..count]);
                    if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&bytes[..end]);
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|length| length.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if bytes.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                seen.push(String::from_utf8(bytes).unwrap());
                let body = response.to_string();
                write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
            }
            seen
        });
        let invocation = parse(
            &[
                "--url", &url, "--output", "json", "proxmox", "destroy", "account", "pve", "101",
                "--wait",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        let result: Value = serde_json::from_str(&run(&invocation).unwrap()).unwrap();
        assert_eq!(result["state"], "succeeded");
        let seen = server.join().unwrap();
        assert!(
            seen[0].starts_with("POST /api/v1/proxmox/accounts/account/guests/101/destroy/review ")
        );
        assert!(
            seen[1].starts_with("POST /api/v1/proxmox/accounts/account/guests/101/destroy/run ")
        );
        assert!(seen[1].contains("review-token"));
        assert!(seen[2].starts_with("GET /api/v1/operations/op-1 "));
    }

    #[test]
    fn destroy_validates_pve_vmid_bounds() {
        for id in ["100", "999999999"] {
            assert!(
                parse(&["proxmox", "destroy", "account", "pve", id].map(str::to_owned)).is_ok()
            );
        }
        for id in ["1", "99", "1000000000", "4294967295"] {
            assert!(
                parse(&["proxmox", "destroy", "account", "pve", id].map(str::to_owned)).is_err(),
                "accepted invalid PVE VMID {id}"
            );
        }
    }
    #[test]
    fn destroy_rejects_invalid_target_and_flags() {
        for args in [
            vec!["proxmox", "destroy", "account", "pve", "0"],
            vec!["proxmox", "destroy", "account", "pve", "101", "--skiplock"],
            vec!["proxmox", "destroy", "account", "pve", "101", "--timeout"],
        ] {
            assert!(parse(&args.into_iter().map(str::to_owned).collect::<Vec<_>>()).is_err());
        }
    }
}
