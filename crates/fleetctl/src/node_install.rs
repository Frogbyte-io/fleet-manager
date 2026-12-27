//! `fleetctl node install|status|uninstall` (ADR 0022).
//!
//! `node install` runs **on the Windows machine being added**, as the user
//! whose coding agents work there, and needs no elevation:
//!
//! 1. stops an earlier background program and places the binaries that lie
//!    beside this `fleetctl` in `%LOCALAPPDATA%\fleet\bin`;
//! 2. registers the machine with a node endpoint only, or keeps the machine
//!    this state directory already belongs to;
//! 3. has `fleetd` enroll with a single-use token passed on standard input;
//! 4. adds the logon entry under `HKCU`, starts the background program, and
//!    waits until the controller reports the machine connected. The
//!    programs' directory goes on the user's `PATH`, because the `fleet`
//!    skill calls `fleetctl` by name;
//! 5. has the controller collect the inventory, waits for the Skills Manager
//!    install that queues, and rolls the `fleet` skill out to the agents.
//!
//! The machine id is recorded before the enrollment, so an install that was
//! interrupted continues with the same machine. Everything the steps need
//! from Windows goes through [`NodeHost`], so they are tested without it.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::{CliError, Command, Invocation, Output};

/// The binaries an installation consists of.
pub const BINARIES: [&str; 3] = ["fleetctl.exe", "fleetd.exe", "fleetd-background.exe"];
/// The logon entry's name under the user's `Run` key.
pub const AUTOSTART_NAME: &str = "Fleet";
/// The machine a not yet finished install registered.
const PENDING_FILE: &str = "pending-machine-id";
/// The default bound on the wait for the first connection.
const DEFAULT_WAIT_SECONDS: u64 = 60;
/// The bound on each wait for a skills operation: it includes a download.
const SKILLS_WAIT_SECONDS: u64 = 360;

/// The `node` commands.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NodeAction {
    /// Install, or update an existing installation.
    Install {
        /// The machine name; the hostname when unset.
        name: Option<String>,
        /// The machine's tags.
        tags: Vec<String>,
        /// The bound on the wait for the first connection, in seconds.
        timeout: u64,
    },
    /// Report this machine's node.
    Status,
    /// Stop and remove the node from this machine.
    Uninstall,
}

fn error(message: impl Into<String>) -> CliError {
    CliError {
        message: message.into(),
    }
}

/// Parses the words after `node`.
pub(crate) fn parse(rest: &[&str], output: &mut Output) -> Result<Command, CliError> {
    let Some((verb, flags)) = rest.split_first() else {
        return Err(error("node needs install, status or uninstall"));
    };
    let (mut name, mut tags, mut timeout) = (None, Vec::new(), DEFAULT_WAIT_SECONDS);
    let mut flags = flags.iter().copied();
    while let Some(flag) = flags.next() {
        let installing = *verb == "install";
        let mut value = || {
            flags
                .next()
                .filter(|value| !value.starts_with("--") && !value.trim().is_empty())
                .ok_or_else(|| error(format!("{flag} requires a value")))
        };
        match flag {
            "--name" if installing => name = Some(value()?.to_owned()),
            "--tag" if installing => tags.push(value()?.to_owned()),
            "--timeout" if installing => {
                timeout = value()?
                    .parse()
                    .ok()
                    .filter(|seconds| (1..=3600).contains(seconds))
                    .ok_or_else(|| error("--timeout must be a number of seconds from 1 to 3600"))?;
            }
            "--output" => {
                *output = match value()? {
                    "json" => Output::Json,
                    "text" => Output::Text,
                    other => {
                        return Err(error(format!(
                            "--output must be json or text, not {other:?}"
                        )));
                    }
                };
            }
            other => return Err(error(format!("unknown argument {other:?} for node {verb}"))),
        }
    }
    Ok(Command::Node(match *verb {
        "install" => NodeAction::Install {
            name,
            tags,
            timeout,
        },
        "status" => NodeAction::Status,
        "uninstall" => NodeAction::Uninstall,
        other => {
            return Err(error(format!(
                "unknown node command {other:?}; use install, status or uninstall"
            )));
        }
    }))
}

/// This machine as the node commands see it. [`SystemHost`] is the real one.
pub trait NodeHost {
    /// The per-user Fleet directory (`%LOCALAPPDATA%\fleet`).
    ///
    /// # Errors
    ///
    /// Fails where a per-user node is not supported.
    fn fleet_dir(&self) -> Result<PathBuf, String>;
    /// The directory the running `fleetctl` and its companions lie in.
    ///
    /// # Errors
    ///
    /// Fails when the running program cannot be located.
    fn source_dir(&self) -> Result<PathBuf, String>;
    /// This machine's name.
    fn hostname(&self) -> Option<String>;
    /// The user's `fleetctl` config file.
    fn config_file(&self) -> Option<PathBuf>;
    /// Enrolls with `fleetd`, passing the token on standard input.
    ///
    /// # Errors
    ///
    /// Fails when `fleetd` cannot run or refuses.
    fn enroll(
        &self,
        fleetd: &Path,
        controller: &str,
        state_dir: &Path,
        token: &str,
    ) -> Result<(), String>;
    /// The logon entry's current command.
    fn autostart(&self) -> Option<String>;
    /// Sets the logon entry to start `program`, or removes it.
    ///
    /// # Errors
    ///
    /// Fails when Windows refuses the change.
    fn set_autostart(&self, program: Option<&Path>) -> Result<(), String>;
    /// Puts `bin` on the user's `PATH`, or takes it off. Answers whether that
    /// changed anything; the rest of the value stays as it was.
    ///
    /// # Errors
    ///
    /// Fails when Windows refuses the change.
    fn set_on_path(&self, bin: &Path, present: bool) -> Result<bool, String>;
    /// Starts the background program, detached from this console.
    ///
    /// # Errors
    ///
    /// Fails when it cannot start.
    fn start(&self, program: &Path) -> Result<(), String>;
    /// Whether the background program runs on this state directory.
    ///
    /// # Errors
    ///
    /// Fails when that cannot be told.
    fn is_running(&self, state_dir: &Path) -> Result<bool, String>;
    /// Stops the background program and waits for it.
    ///
    /// # Errors
    ///
    /// Fails when it does not stop in time.
    fn stop(&self, state_dir: &Path) -> Result<bool, String>;
}

/// The controller calls the node commands make.
pub trait NodeApi {
    /// `GET path`; `None` for a 404.
    ///
    /// # Errors
    ///
    /// Fails on any other refusal or a transport problem.
    fn get(&self, path: &str) -> Result<Option<Value>, CliError>;
    /// `POST path`.
    ///
    /// # Errors
    ///
    /// Fails on a refusal or a transport problem.
    fn post(&self, path: &str, body: &Value) -> Result<Value, CliError>;
}

/// `fleetd` speaks plain HTTP to a named port; say so before anything is
/// registered instead of failing after.
///
/// # Errors
///
/// Fails on a controller URL `fleetd` cannot use.
pub fn node_controller(url: &str) -> Result<String, CliError> {
    let base = url.trim_end_matches('/');
    base.strip_prefix("http://")
        .and_then(|rest| rest.rsplit_once(':'))
        .filter(|(host, port)| {
            !host.is_empty() && !host.contains('/') && port.parse::<u16>().is_ok()
        })
        .map(|_| base.to_owned())
        .ok_or_else(|| {
            error(format!(
                "a node needs the controller as http://<host>:<port>, not {url:?}"
            ))
        })
}

fn read_id(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_owned())
        .filter(|text| {
            !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

fn write(path: &Path, text: &str) -> Result<(), CliError> {
    std::fs::write(path, format!("{text}\n"))
        .map_err(|cause| error(format!("cannot write {}: {cause}", path.display())))
}

/// Copies the binaries into place. A running program cannot be overwritten
/// on Windows but can be renamed, so the old file steps aside first.
fn place_binaries(source: &Path, target: &Path) -> Result<(), CliError> {
    for name in BINARIES {
        if !source.join(name).is_file() {
            return Err(error(format!(
                "{name} is not beside this fleetctl in {}; download all of {}",
                source.display(),
                BINARIES.join(", ")
            )));
        }
    }
    std::fs::create_dir_all(target)
        .map_err(|cause| error(format!("cannot create {}: {cause}", target.display())))?;
    let same = std::fs::canonicalize(source).ok() == std::fs::canonicalize(target).ok();
    if same {
        return Ok(());
    }
    for name in BINARIES {
        let (file, aside, staged) = (
            target.join(name),
            target.join(format!("{name}.old")),
            target.join(format!("{name}.new")),
        );
        let failed =
            |cause: std::io::Error| error(format!("cannot place {}: {cause}", file.display()));
        std::fs::copy(source.join(name), &staged).map_err(failed)?;
        let _ = std::fs::remove_file(&aside);
        let replaced = file.exists();
        if replaced {
            std::fs::rename(&file, &aside).map_err(failed)?;
        }
        if let Err(cause) = std::fs::rename(&staged, &file) {
            if replaced {
                let _ = std::fs::rename(&aside, &file);
            }
            return Err(failed(cause));
        }
        let _ = std::fs::remove_file(&aside);
    }
    Ok(())
}

/// The enrolled machine this state directory belongs to, when the
/// controller still accepts its identity.
fn enrolled(api: &dyn NodeApi, state_dir: &Path) -> Result<Option<String>, CliError> {
    let (Some(id), true) = (
        read_id(&state_dir.join("machine-id")),
        state_dir.join("credential").is_file(),
    ) else {
        return Ok(None);
    };
    let Some(node) = api.get(&format!("/api/v1/machines/{id}/node"))? else {
        // The machine was removed from Fleet: this is a new one.
        return Ok(None);
    };
    match node["identity"]["status"].as_str() {
        Some("active") => Ok(Some(id)),
        // Someone revoked this node on purpose; joining again is a decision.
        Some("revoked") => Err(error(format!(
            "this machine's node ({id}) was revoked on the controller; run `fleetctl node uninstall` here first, then remove the machine or choose another --name"
        ))),
        _ => Ok(None),
    }
}

/// Registers this machine, or continues with the one an interrupted
/// install registered.
fn register(
    api: &dyn NodeApi,
    state_dir: &Path,
    name: &str,
    tags: &[String],
) -> Result<String, CliError> {
    let pending = state_dir.join(PENDING_FILE);
    if let Some(id) = read_id(&pending)
        && let Some(node) = api.get(&format!("/api/v1/machines/{id}/node"))?
        && node["identity"].is_null()
    {
        return Ok(id);
    }
    let machine = api.post(
        "/api/v1/machines/node",
        &json!({ "name": name, "tags": tags }),
    )?;
    let id = machine["id"]
        .as_str()
        .ok_or_else(|| error("the controller registered a machine without an id"))?
        .to_owned();
    write(&pending, &id)?;
    Ok(id)
}

fn step(text: &str) {
    eprintln!("fleetctl: {text}");
}

/// Changes the user's `PATH`. The node works without it, so a failure is
/// part of the summary.
fn change_path(host: &dyn NodeHost, bin: &Path, present: bool) -> Value {
    match host.set_on_path(bin, present) {
        Ok(changed) => json!({ "changed": changed, "problem": null }),
        Err(problem) => json!({ "changed": false, "problem": problem }),
    }
}

/// Installs or updates the node.
///
/// # Errors
///
/// Fails on the first step that does; running the command again continues.
pub fn install(
    host: &dyn NodeHost,
    api: &dyn NodeApi,
    controller: &str,
    name: Option<&str>,
    tags: &[String],
    wait: Duration,
) -> Result<Value, CliError> {
    let controller = node_controller(controller)?;
    let root = host.fleet_dir().map_err(error)?;
    let (bin, state_dir) = (root.join("bin"), root.join("node"));
    std::fs::create_dir_all(&state_dir)
        .map_err(|cause| error(format!("cannot create {}: {cause}", state_dir.display())))?;

    // Everything that can refuse comes before anything is stopped.
    let existing = enrolled(api, &state_dir)?;
    let name = match name {
        Some(name) => name.to_owned(),
        None => host
            .hostname()
            .ok_or_else(|| error("this machine's name is unknown; pass --name"))?,
    };
    if host.stop(&state_dir).map_err(error)? {
        step("stopped the running background program");
    }
    place_binaries(&host.source_dir().map_err(error)?, &bin)?;

    let resumed = existing.is_some();
    let machine_id = if let Some(id) = existing {
        step(&format!("this machine is already enrolled as {id}"));
        id
    } else {
        let id = register(api, &state_dir, &name, tags)?;
        step(&format!("registered machine {name} ({id})"));
        let token = api.post(
            &format!("/api/v1/machines/{id}/node/enrollments"),
            &json!({}),
        )?;
        let token = token["token"]
            .as_str()
            .ok_or_else(|| error("the controller returned no enrollment token"))?;
        host.enroll(&bin.join("fleetd.exe"), &controller, &state_dir, token)
            .map_err(error)?;
        let _ = std::fs::remove_file(state_dir.join(PENDING_FILE));
        step("enrolled; the node key stays on this machine");
        id
    };

    write(&state_dir.join("controller"), &controller)?;
    // Later `fleetctl` runs find the controller; a config the user already
    // has is theirs.
    if let Some(config) = host.config_file()
        && !config.exists()
    {
        if let Some(parent) = config.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|cause| error(format!("cannot create {}: {cause}", parent.display())))?;
        }
        write(&config, &format!("url = {}", json!(controller)))?;
    }
    let background = bin.join("fleetd-background.exe");
    host.set_autostart(Some(&background)).map_err(error)?;
    host.start(&background).map_err(error)?;
    step("started the background program; it starts again at logon");
    let path_entry = change_path(host, &bin, true);
    if path_entry["changed"] == true {
        step("added fleetctl to your PATH; programs that are already open do not see it yet");
    }

    let deadline = Instant::now() + wait;
    let path = format!("/api/v1/machines/{machine_id}");
    let status = loop {
        let status = api
            .get(&path)?
            .and_then(|machine| machine["machineStatus"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "unknown".to_owned());
        if status == "connected" || Instant::now() >= deadline {
            break status;
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    let connected = status == "connected";
    // The controller asks a node for its inventory only when told to. The
    // node is installed either way, so a failure here is only reported.
    let (skills_manager, problem) = if connected {
        match collect_inventory(api, &machine_id, deadline) {
            Ok(follow_up) => (follow_up, None),
            Err(cause) => (Value::Null, Some(format!("no inventory yet: {cause}"))),
        }
    } else {
        (Value::Null, None)
    };
    Ok(json!({
        "action": "install",
        "machineId": machine_id,
        "resumed": resumed,
        "controller": controller,
        "machineStatus": status,
        "connected": connected,
        "inventory": connected && problem.is_none(),
        "skillsManager": { "followUp": skills_manager },
        "problem": problem,
        "binDir": bin,
        "path": path_entry,
        "logFile": state_dir.join("fleetd.log"),
    }))
}

/// Has the controller collect the node's inventory, and waits for the result.
/// Answers what the controller did about Skills Manager; null when it is not
/// this command's to set up (the machine also has an SSH endpoint, or the
/// controller is older than node skills).
fn collect_inventory(
    api: &dyn NodeApi,
    machine_id: &str,
    deadline: Instant,
) -> Result<Value, String> {
    let operation = api
        .post(
            "/api/v1/operations",
            &json!({
                "kind": "node.inventory",
                "payloadJson": json!({ "machineId": machine_id }).to_string(),
            }),
        )
        .map_err(|cause| cause.message)?;
    let id = operation["id"]
        .as_str()
        .ok_or("the controller returned no operation")?;
    loop {
        let operation = api
            .get(&format!("/api/v1/operations/{id}"))
            .map_err(|cause| cause.message)?
            .unwrap_or_default();
        match operation["state"].as_str().unwrap_or("unknown") {
            "succeeded" => {
                return Ok(operation["resultJson"]
                    .as_str()
                    .and_then(|text| serde_json::from_str::<Value>(text).ok())
                    .map(|mut result| result["skillsManager"].take())
                    .unwrap_or_default());
            }
            "pending" | "running" if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(500));
            }
            state => return Err(format!("operation {id} is {state}")),
        }
    }
}

/// Reports the node: what runs here, and what the controller sees.
///
/// # Errors
///
/// Fails when this machine cannot be inspected.
pub fn status(host: &dyn NodeHost, api: &dyn NodeApi) -> Result<Value, CliError> {
    let root = host.fleet_dir().map_err(error)?;
    let state_dir = root.join("node");
    let machine_id = read_id(&state_dir.join("machine-id"));
    let (machine_status, problem) = match &machine_id {
        None => (None, None),
        Some(id) => match api.get(&format!("/api/v1/machines/{id}")) {
            Ok(Some(machine)) => (machine["machineStatus"].as_str().map(str::to_owned), None),
            Ok(None) => (None, Some("the controller has no such machine".to_owned())),
            Err(cause) => (None, Some(cause.message)),
        },
    };
    Ok(json!({
        "action": "status",
        "machineId": machine_id,
        "running": host.is_running(&state_dir).map_err(error)?,
        "autostart": host.autostart().is_some(),
        "connected": machine_status.as_deref() == Some("connected"),
        "machineStatus": machine_status,
        "problem": problem,
        "logFile": state_dir.join("fleetd.log"),
    }))
}

/// Removes the node from this machine. The local removal does not depend
/// on the controller; a revoke that fails is reported.
///
/// # Errors
///
/// Fails when the background program or its files cannot be removed.
pub fn uninstall(host: &dyn NodeHost, api: &dyn NodeApi) -> Result<Value, CliError> {
    let root = host.fleet_dir().map_err(error)?;
    let state_dir = root.join("node");
    let machine_id = read_id(&state_dir.join("machine-id"));
    host.set_autostart(None).map_err(error)?;
    host.stop(&state_dir).map_err(error)?;
    let path_entry = change_path(host, &root.join("bin"), false);
    // An identity that is already gone needs no revoke.
    let problem = machine_id.as_ref().and_then(|id| {
        let node = format!("/api/v1/machines/{id}/node");
        match api.get(&node) {
            Ok(Some(view)) if view["identity"]["status"] == "active" => {
                api.post(&format!("{node}/revoke"), &json!({})).err()
            }
            Ok(_) => None,
            Err(cause) => Some(cause),
        }
        .map(|cause| cause.message)
    });
    if state_dir.exists() {
        std::fs::remove_dir_all(&state_dir)
            .map_err(|cause| error(format!("cannot remove {}: {cause}", state_dir.display())))?;
    }
    Ok(json!({
        "action": "uninstall",
        "machineId": machine_id,
        "revoked": machine_id.is_some() && problem.is_none(),
        "path": path_entry,
        "problem": problem,
    }))
}

/// Waits for Skills Manager and rolls the `fleet` skill out, over the node
/// endpoint this install made. The node is installed either way, so a
/// failure is part of the summary.
fn set_up_skills(api: &HttpApi<'_>, summary: &mut Value) -> Result<(), CliError> {
    let follow_up = summary["skillsManager"]["followUp"].clone();
    let Some(machine_id) = summary["machineId"].as_str().map(str::to_owned) else {
        return Ok(());
    };
    if follow_up.is_null() {
        return Ok(());
    }
    let machine = api
        .get(&format!("/api/v1/machines/{machine_id}"))?
        .unwrap_or_default();
    let endpoint_id = machine["endpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|endpoint| endpoint["kind"] == "fleetd")
        .and_then(|endpoint| endpoint["id"].as_str())
        .ok_or_else(|| error("the controller shows no node endpoint for this machine"))?;
    let (manager, skills, _) = crate::machine_join::deploy_skills(
        &api.client,
        api.invocation,
        &crate::machine_join::SkillsTarget {
            machine_id: &machine_id,
            endpoint_id,
            follow_up: &follow_up,
            agents: &[],
            timeout: SKILLS_WAIT_SECONDS,
        },
    );
    summary["skillsManager"] = manager;
    summary["skills"] = skills;
    Ok(())
}

struct HttpApi<'a> {
    client: reqwest::blocking::Client,
    invocation: &'a Invocation,
}

impl NodeApi for HttpApi<'_> {
    fn get(&self, path: &str) -> Result<Option<Value>, CliError> {
        crate::get_optional(&self.client, self.invocation, path)
            .map(|answer| answer.map(|mut body| body["data"].take()))
    }

    fn post(&self, path: &str, body: &Value) -> Result<Value, CliError> {
        crate::send(
            &self.client,
            self.invocation,
            reqwest::Method::POST,
            path,
            &[],
            Some(body),
            uuid::Uuid::now_v7().to_string(),
        )
        .map(|mut body| body["data"].take())
    }
}

/// `fleetctl status` where there is no local socket: this machine's node, in
/// the shape the socket's answer has.
#[cfg(not(unix))]
pub(crate) fn run_local_status(invocation: &Invocation) -> Result<(String, u8), CliError> {
    let api = HttpApi {
        client: crate::http_client()?,
        invocation,
    };
    let summary = status(&SystemHost, &api)?;
    let healthy = summary["connected"] == true;
    let text = match invocation.output {
        Output::Json => json!({ "route": "local", "status": summary }).to_string(),
        Output::Text => render(&summary),
    };
    Ok((text, u8::from(!healthy)))
}

/// Runs a `node` command on the real machine.
pub(crate) fn run(invocation: &Invocation, action: &NodeAction) -> Result<(String, u8), CliError> {
    let host = SystemHost;
    let api = HttpApi {
        client: crate::http_client()?,
        invocation,
    };
    let mut summary = match action {
        NodeAction::Install {
            name,
            tags,
            timeout,
        } => install(
            &host,
            &api,
            &invocation.url,
            name.as_deref(),
            tags,
            Duration::from_secs(*timeout),
        )?,
        NodeAction::Status => status(&host, &api)?,
        NodeAction::Uninstall => uninstall(&host, &api)?,
    };
    if let Err(cause) = set_up_skills(&api, &mut summary) {
        summary["skills"] = json!({ "status": "failed", "reason": cause.message });
    }
    let healthy = match action {
        NodeAction::Uninstall => summary["problem"].is_null(),
        _ => summary["connected"] == true,
    };
    let text = match invocation.output {
        Output::Json => summary.to_string(),
        Output::Text => render(&summary),
    };
    Ok((text, u8::from(!healthy)))
}

/// The human summary.
#[must_use]
pub fn render(summary: &Value) -> String {
    let text = |key: &str| summary[key].as_str().unwrap_or("-");
    let problem = summary["problem"]
        .as_str()
        .map(|problem| format!("\n  problem: {problem}"))
        .unwrap_or_default()
        + &summary["path"]["problem"]
            .as_str()
            .map(|problem| format!("\n  your PATH was not changed: {problem}"))
            .unwrap_or_default();
    let skills = match summary["skills"]["status"].as_str() {
        None => String::new(),
        Some("deployed") => {
            let agents: Vec<&str> = summary["skills"]["agents"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            format!("\n  fleet skill deployed to {}", agents.join(", "))
        }
        Some(status) => format!(
            "\n  fleet skill {status}: {}\n  the machine stays connected; run the same command again to retry",
            summary["skills"]["reason"].as_str().unwrap_or("-")
        ),
    };
    match summary["action"].as_str() {
        Some("install") if summary["connected"] == true => format!(
            "connected: this machine is {} on {}\n  it reconnects by itself and starts at logon{skills}{problem}",
            text("machineId"),
            text("controller")
        ),
        Some("install") => format!(
            "installed as {}, but the controller reports it {:?}, not connected\n  it keeps trying; see {}",
            text("machineId"),
            text("machineStatus"),
            text("logFile")
        ),
        Some("uninstall") => format!(
            "removed the node from this machine\n  the machine record {} stays on the controller; `fleetctl machines remove` deletes it{problem}",
            text("machineId")
        ),
        _ => format!(
            "machine {}\n  controller sees: {}\n  background program running: {}\n  starts at logon: {}\n  log: {}{problem}",
            text("machineId"),
            text("machineStatus"),
            summary["running"],
            summary["autostart"],
            text("logFile")
        ),
    }
}

/// The real machine.
#[derive(Debug)]
pub struct SystemHost;

#[cfg(not(windows))]
impl NodeHost for SystemHost {
    fn fleet_dir(&self) -> Result<PathBuf, String> {
        Err("`fleetctl node` sets up a Windows machine; on Linux use `fleetctl machines join`, then install fleetd from the console".to_owned())
    }
    fn source_dir(&self) -> Result<PathBuf, String> {
        self.fleet_dir()
    }
    fn hostname(&self) -> Option<String> {
        None
    }
    fn config_file(&self) -> Option<PathBuf> {
        None
    }
    fn enroll(&self, _: &Path, _: &str, _: &Path, _: &str) -> Result<(), String> {
        self.fleet_dir().map(|_| ())
    }
    fn autostart(&self) -> Option<String> {
        None
    }
    fn set_autostart(&self, _: Option<&Path>) -> Result<(), String> {
        self.fleet_dir().map(|_| ())
    }
    fn set_on_path(&self, _: &Path, _: bool) -> Result<bool, String> {
        self.fleet_dir().map(|_| false)
    }
    fn start(&self, _: &Path) -> Result<(), String> {
        self.fleet_dir().map(|_| ())
    }
    fn is_running(&self, _: &Path) -> Result<bool, String> {
        self.fleet_dir().map(|_| false)
    }
    fn stop(&self, _: &Path) -> Result<bool, String> {
        self.fleet_dir().map(|_| false)
    }
}

#[cfg(windows)]
mod windows_host {
    use super::{AUTOSTART_NAME, NodeHost, Path, PathBuf, SystemHost};
    use std::io::Write as _;
    use std::os::windows::process::CommandExt as _;
    use std::process::{Command, Output, Stdio};

    const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    /// Edits the user's `Path` value in place: unexpanded, with its registry
    /// type kept, which neither `setx` nor `reg.exe`'s console output allows.
    /// Clearing a variable that does not exist makes .NET tell running
    /// programs that the environment changed.
    const PATH_SCRIPT: &str = r"
$ErrorActionPreference = 'Stop'
$bin = $env:FLEET_PATH_ENTRY
$want = $env:FLEET_PATH_PRESENT -eq '1'
if ($bin.Contains(';')) { throw 'the directory name contains a semicolon' }
$key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
$kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
if (@($key.GetValueNames()) -contains 'Path') { $kind = $key.GetValueKind('Path') }
if (@('String', 'ExpandString') -notcontains [string]$kind) { throw 'the Path value is not text' }
$raw = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
$old = [string]$key.GetValue('Path', '', $raw)
$others = @($old.Split(';') | Where-Object {
    [Environment]::ExpandEnvironmentVariables($_).Trim([char]34).TrimEnd('\') -ine $bin.TrimEnd('\')
})
$present = $others.Count -ne $old.Split(';').Count
if ($present -eq $want) { 'unchanged'; exit 0 }
if (-not $want) { $new = $others -join ';' }
elseif ($old -eq '') { $new = $bin }
else { $new = $old.TrimEnd(';') + ';' + $bin }
if ($new -eq '') { $key.DeleteValue('Path') } else { $key.SetValue('Path', $new, $kind) }
$key.Close()
[Environment]::SetEnvironmentVariable('FLEET_PATH_CHANGED', $null, 'User')
'changed'
";

    fn known(folder: known_folders::KnownFolder) -> Result<PathBuf, String> {
        known_folders::get_known_folder_path(folder)
            .ok_or_else(|| "Windows did not report one of its folders".to_owned())
    }

    fn reg(args: &[&str]) -> Result<Output, String> {
        Command::new(known(known_folders::KnownFolder::System)?.join("reg.exe"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("cannot run reg.exe: {error}"))
    }

    impl SystemHost {
        /// Asks the installed `fleetd`, which owns the lock, about the
        /// background program. `None` when no `fleetd` is installed.
        fn background(&self, verb: &str, state_dir: &Path) -> Result<Option<String>, String> {
            let fleetd = self.fleet_dir()?.join("bin").join("fleetd.exe");
            if !fleetd.is_file() || !state_dir.is_dir() {
                return Ok(None);
            }
            let answer = Command::new(&fleetd)
                .arg(verb)
                .arg("--state-dir")
                .arg(state_dir)
                .stdin(Stdio::null())
                .output()
                .map_err(|error| format!("Windows did not start {}: {error}", fleetd.display()))?;
            if answer.status.success() {
                return Ok(Some(
                    String::from_utf8_lossy(&answer.stdout).trim().to_owned(),
                ));
            }
            Err(String::from_utf8_lossy(&answer.stderr).trim().to_owned())
        }
    }

    impl NodeHost for SystemHost {
        fn fleet_dir(&self) -> Result<PathBuf, String> {
            Ok(known(known_folders::KnownFolder::LocalAppData)?.join("fleet"))
        }

        fn source_dir(&self) -> Result<PathBuf, String> {
            std::env::current_exe()
                .ok()
                .and_then(|program| program.parent().map(Path::to_path_buf))
                .ok_or_else(|| "cannot locate the running fleetctl".to_owned())
        }

        fn hostname(&self) -> Option<String> {
            std::env::var("COMPUTERNAME")
                .ok()
                .map(|name| name.trim().to_lowercase())
                .filter(|name| !name.is_empty())
        }

        fn config_file(&self) -> Option<PathBuf> {
            crate::controller_url::config_file(|name| std::env::var_os(name), true)
        }

        fn enroll(
            &self,
            fleetd: &Path,
            controller: &str,
            state_dir: &Path,
            token: &str,
        ) -> Result<(), String> {
            let mut child = Command::new(fleetd)
                .args(["enroll", "--controller", controller, "--token-stdin"])
                .arg("--state-dir")
                .arg(state_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|error| {
                    format!(
                        "Windows did not start {}: {error}; Smart App Control or an antivirus may have blocked it",
                        fleetd.display()
                    )
                })?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(token.as_bytes())
                    .map_err(|error| format!("cannot pass the token to fleetd: {error}"))?;
            }
            let answer = child
                .wait_with_output()
                .map_err(|error| format!("cannot wait for fleetd: {error}"))?;
            if answer.status.success() {
                return Ok(());
            }
            Err(format!(
                "the enrollment failed: {}",
                String::from_utf8_lossy(&answer.stderr).trim()
            ))
        }

        fn autostart(&self) -> Option<String> {
            let answer = reg(&["query", RUN_KEY, "/v", AUTOSTART_NAME]).ok()?;
            answer
                .status
                .success()
                .then(|| String::from_utf8_lossy(&answer.stdout).trim().to_owned())
        }

        fn set_autostart(&self, program: Option<&Path>) -> Result<(), String> {
            let answer = match program {
                Some(program) => {
                    let quoted = format!("\"{}\"", program.display());
                    reg(&[
                        "add",
                        RUN_KEY,
                        "/v",
                        AUTOSTART_NAME,
                        "/t",
                        "REG_SZ",
                        "/d",
                        &quoted,
                        "/f",
                    ])?
                }
                None if self.autostart().is_none() => return Ok(()),
                None => reg(&["delete", RUN_KEY, "/v", AUTOSTART_NAME, "/f"])?,
            };
            if answer.status.success() {
                return Ok(());
            }
            Err(format!(
                "Windows refused the logon entry: {}",
                String::from_utf8_lossy(&answer.stderr).trim()
            ))
        }

        fn set_on_path(&self, bin: &Path, present: bool) -> Result<bool, String> {
            let powershell = known(known_folders::KnownFolder::System)?
                .join(r"WindowsPowerShell\v1.0\powershell.exe");
            let answer = Command::new(powershell)
                .args(["-NoProfile", "-NonInteractive", "-Command", PATH_SCRIPT])
                .env("FLEET_PATH_ENTRY", bin)
                .env("FLEET_PATH_PRESENT", if present { "1" } else { "0" })
                .stdin(Stdio::null())
                .output()
                .map_err(|error| format!("cannot run PowerShell: {error}"))?;
            match String::from_utf8_lossy(&answer.stdout).trim() {
                "changed" if answer.status.success() => Ok(true),
                "unchanged" if answer.status.success() => Ok(false),
                _ => Err(String::from_utf8_lossy(&answer.stderr)
                    .lines()
                    .next()
                    .unwrap_or("PowerShell gave no reason")
                    .trim()
                    .to_owned()),
            }
        }

        fn start(&self, program: &Path) -> Result<(), String> {
            Command::new(program)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(DETACHED_PROCESS)
                .spawn()
                .map(|_| ())
                .map_err(|error| {
                    format!(
                        "Windows did not start {}: {error}; Smart App Control or an antivirus may have blocked it",
                        program.display()
                    )
                })
        }

        fn is_running(&self, state_dir: &Path) -> Result<bool, String> {
            Ok(self.background("background-status", state_dir)?.as_deref() == Some("running"))
        }

        fn stop(&self, state_dir: &Path) -> Result<bool, String> {
            Ok(self.background("background-stop", state_dir)?.as_deref() == Some("stopped"))
        }
    }
}

#[cfg(test)]
mod tests;
