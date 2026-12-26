//! Skills actions a Windows `fleetd` runs on its own machine (ADR 0022).
//!
//! The controller sends one [`SkillsAction`]: which fixed action, and its
//! values. It never sends script text. The node checks every value, builds
//! the script from [`crate::windows`] itself, and runs it under Windows
//! PowerShell with a deadline and bounded output. What it answers is the
//! same protocol the scripts speak over SSH, so the controller treats both
//! routes alike.
//!
//! The Skills Manager release a node installs is the one compiled into the
//! node ([`crate::release_pin`]). The controller only says that it wants an
//! install and which digest it expects: a controller that could name the
//! download could run any program on the machine.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use base64::Engine as _;
use fleet_provider_ssh::{ExecutionResult, ScriptMetadata};
use serde::{Deserialize, Serialize};

use crate::windows::{
    catalog_rollout_script, gate_script, is_agent_id, is_native_token, is_skill_name,
    is_skill_reference, mutation_script, probe_script, referenced_rollout_script, refusal,
};

/// The node command kind that carries a [`SkillsAction`].
pub const COMMAND_KIND: &str = "node.skills";

/// The most stdout one action may answer with. A probe carries four base64
/// documents, so this is most of a result frame.
const MAX_STDOUT_BYTES: usize = 832 * 1024;
/// The most stdout a mutation keeps: the CLI's answer about one skill.
const MAX_MUTATION_STDOUT_BYTES: usize = 64 * 1024;
const MAX_STDERR_BYTES: usize = 16 * 1024;
/// The most agents one action may name, as on the SSH route.
const MAX_AGENTS: usize = 32;

/// One file of an authored skill.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SkillFile {
    /// The `/`-separated path inside the skill; the script checks it.
    pub path: String,
    /// The file's text.
    pub content: String,
    /// The SHA-256 the staged file must have.
    pub sha256: String,
}

/// One fixed action and its values.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "action",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum SkillsAction {
    /// Which Skills Manager is installed.
    VersionGate {},
    /// The agents, skills and presets.
    Probe {
        /// Install the node's own pinned release first when none is present.
        /// The value is the digest the controller expects that release to
        /// have, so a node with another pin refuses instead of installing it.
        install_sha256: Option<String>,
    },
    /// Deploy one skill to agents.
    Deploy {
        /// The skill id, name or directory name.
        skill: String,
        /// The agent ids.
        agents: Vec<String>,
        /// Report without changing anything.
        dry_run: bool,
    },
    /// Undeploy one skill from agents.
    Undeploy {
        /// The skill id, name or directory name.
        skill: String,
        /// The agent ids.
        agents: Vec<String>,
        /// Report without changing anything.
        dry_run: bool,
    },
    /// Stage, install and deploy one authored catalog version.
    CatalogRollout {
        /// The skill name.
        name: String,
        /// The catalog version's content digest.
        digest: String,
        /// The skill's files.
        files: Vec<SkillFile>,
        /// The agent ids.
        agents: Vec<String>,
    },
    /// Install and deploy one skill from its pinned source.
    ReferencedRollout {
        /// The skill name.
        name: String,
        /// The source reference, revision included.
        reference: String,
        /// Whether the source is a Git repository.
        git: bool,
        /// The agent ids.
        agents: Vec<String>,
    },
}

impl SkillsAction {
    /// Whether running the action twice is harmless, so its result needs no
    /// journal record to replay.
    #[must_use]
    pub fn is_repeatable(&self) -> bool {
        // A probe that installs places the binary only when there is none.
        matches!(self, Self::VersionGate {} | Self::Probe { .. })
    }

    fn stdout_limit(&self) -> usize {
        if self.is_repeatable() {
            MAX_STDOUT_BYTES
        } else {
            MAX_MUTATION_STDOUT_BYTES
        }
    }

    /// Checks every value by the rules of the SSH route.
    ///
    /// # Errors
    ///
    /// Names the first value that breaks them.
    pub fn validate(&self) -> Result<(), String> {
        let (value, agents) = match self {
            Self::VersionGate {} | Self::Probe { .. } => return Ok(()),
            Self::Deploy { skill, agents, .. } | Self::Undeploy { skill, agents, .. } => {
                (refusal("the skill id", skill, is_skill_reference), agents)
            }
            Self::CatalogRollout { name, agents, .. } => {
                (refusal("the skill name", name, is_skill_name), agents)
            }
            Self::ReferencedRollout {
                name,
                reference,
                agents,
                ..
            } => (
                refusal("the skill name", name, is_skill_name)
                    .or_else(|| refusal("the skill source reference", reference, is_native_token)),
                agents,
            ),
        };
        if agents.is_empty() || agents.len() > MAX_AGENTS {
            return Err(format!("the action must name 1 to {MAX_AGENTS} agents"));
        }
        let agent = || {
            agents
                .iter()
                .find_map(|agent| refusal("an agent id", agent, is_agent_id))
        };
        value.or_else(agent).map_or(Ok(()), Err)
    }

    /// The fixed script and its values.
    fn script(&self) -> Result<(String, ScriptMetadata), String> {
        let mut environment = Vec::new();
        let mut arguments = Vec::new();
        let script = match self {
            Self::VersionGate {} => gate_script(),
            Self::Probe { install_sha256 } => {
                if let Some(expected) = install_sha256 {
                    let pin = crate::release_pin(Some("windows"), Some(std::env::consts::ARCH))
                        .map_err(|why| why.to_string())?;
                    if !pin.sha256.eq_ignore_ascii_case(expected) {
                        return Err("this node installs another Skills Manager release than the controller asks for; run the install command on the machine again to update the node".to_owned());
                    }
                    environment.push(("FLEET_PIN_URL".to_owned(), pin.url.to_owned()));
                    environment.push(("FLEET_PIN_SHA256".to_owned(), pin.sha256.to_owned()));
                }
                probe_script()
            }
            Self::Deploy {
                skill,
                agents,
                dry_run,
            } => {
                arguments.push(skill.clone());
                arguments.extend(agents.iter().cloned());
                mutation_script("deploy", *dry_run)
            }
            Self::Undeploy {
                skill,
                agents,
                dry_run,
            } => {
                arguments.push(skill.clone());
                arguments.extend(agents.iter().cloned());
                mutation_script("undeploy", *dry_run)
            }
            Self::CatalogRollout {
                name,
                digest,
                files,
                agents,
            } => {
                arguments = catalog_rollout_arguments(name, digest, files, agents);
                catalog_rollout_script()
            }
            Self::ReferencedRollout {
                name,
                reference,
                git,
                agents,
            } => {
                arguments = vec![
                    name.clone(),
                    reference.clone(),
                    git.to_string(),
                    agents.len().to_string(),
                ];
                arguments.extend(agents.iter().cloned());
                referenced_rollout_script()
            }
        };
        Ok((
            script,
            ScriptMetadata {
                working_directory: String::new(),
                environment,
                arguments,
            },
        ))
    }
}

/// The positional arguments of an authored rollout, on either route.
#[must_use]
pub fn catalog_rollout_arguments(
    name: &str,
    digest: &str,
    files: &[SkillFile],
    agents: &[String],
) -> Vec<String> {
    let mut arguments = vec![name.to_owned(), digest.to_owned(), files.len().to_string()];
    for file in files {
        arguments.push(file.path.clone());
        arguments.push(base64::engine::general_purpose::STANDARD.encode(&file.content));
        arguments.push(file.sha256.clone());
    }
    arguments.push(agents.len().to_string());
    arguments.extend(agents.iter().cloned());
    arguments
}

/// What the node answers for one action.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionResult {
    /// The script's exit code; absent when the deadline ended it.
    pub exit_code: Option<i32>,
    /// Bounded stdout.
    pub stdout: String,
    /// Bounded stderr.
    pub stderr: String,
    /// Whether stdout was cut.
    pub truncated_stdout: bool,
    /// Whether stderr was cut.
    pub truncated_stderr: bool,
    /// Whether the deadline ended the action.
    pub killed_by_deadline: bool,
}

impl From<ActionResult> for ExecutionResult {
    fn from(result: ActionResult) -> Self {
        Self {
            exit_code: result.exit_code,
            stdout: result.stdout,
            stderr: result.stderr,
            truncated_stdout: result.truncated_stdout,
            truncated_stderr: result.truncated_stderr,
            killed_by_deadline: result.killed_by_deadline,
        }
    }
}

/// Windows PowerShell 5.1 from the system directory, or `None` on another
/// OS, where a node runs no skills actions.
#[must_use]
pub fn powershell() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        known_folders::get_known_folder_path(known_folders::KnownFolder::System)
            .map(|system| system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
    }
    #[cfg(not(windows))]
    None
}

/// Checks and runs one action with `powershell`, for at most `deadline`.
///
/// # Errors
///
/// Fails when a value is refused or PowerShell cannot be run; a script that
/// ran and failed is a result, not an error.
pub fn run(
    powershell: &Path,
    action: &SkillsAction,
    deadline: Duration,
) -> Result<ActionResult, String> {
    action.validate()?;
    let (script, metadata) = action.script()?;
    let input = format!(
        "{}\n{}\n",
        fleet_provider_ssh::encode_metadata(&metadata),
        base64::engine::general_purpose::STANDARD.encode(script)
    );
    let mut command = Command::new(powershell);
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            fleet_provider_ssh::shell::POWERSHELL_BOOTSTRAP,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    run_bounded(command, input, action.stdout_limit(), deadline)
}

/// Runs `command` with `input`, ending its whole process tree at `deadline`.
fn run_bounded(
    mut command: Command,
    input: String,
    stdout_limit: usize,
    deadline: Duration,
) -> Result<ActionResult, String> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let ends_at = Instant::now() + deadline;
    let mut child = command
        .spawn()
        .map_err(|error| format!("cannot start PowerShell: {error}"))?;
    // PowerShell waits for its input before it runs anything, so it is in
    // the tree before it can start a program.
    let tree = match Tree::adopt(&child) {
        Ok(tree) => tree,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        // Its own thread: a child that stops reading must not hold this one.
        std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    }
    let stdout = drain(child.stdout.take(), stdout_limit);
    let stderr = drain(child.stderr.take(), MAX_STDERR_BYTES);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() >= ends_at => break None,
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(error) => {
                tree.kill(&mut child);
                return Err(format!("cannot wait for PowerShell: {error}"));
            }
        }
    };
    // Something the script started may still hold a pipe open: the streams
    // get what is left of the deadline, and ending the tree closes them.
    let collected = status.and_then(|status| {
        let left = || ends_at.saturating_duration_since(Instant::now());
        let out = stdout.recv_timeout(left()).ok()?;
        let err = stderr.recv_timeout(left()).ok()?;
        Some((status, out, err))
    });
    tree.kill(&mut child);
    Ok(match collected {
        Some((status, (out, truncated_stdout), (err, truncated_stderr))) => ActionResult {
            exit_code: Some(status.code().unwrap_or(1)),
            stdout: String::from_utf8_lossy(&out).into_owned(),
            stderr: String::from_utf8_lossy(&err).into_owned(),
            truncated_stdout,
            truncated_stderr,
            killed_by_deadline: false,
        },
        None => ActionResult {
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated_stdout: false,
            truncated_stderr: false,
            killed_by_deadline: true,
        },
    })
}

/// Reads a stream to its end, keeping at most `limit` bytes.
fn drain(
    stream: Option<impl std::io::Read + Send + 'static>,
    limit: usize,
) -> Receiver<(Vec<u8>, bool)> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut cut = false;
        if let Some(mut stream) = stream {
            // The rest is read and dropped, so the child never blocks.
            let _ = stream
                .by_ref()
                .take(u64::try_from(limit).unwrap_or(u64::MAX))
                .read_to_end(&mut kept);
            cut = std::io::copy(&mut stream, &mut std::io::sink()).unwrap_or(0) > 0;
        }
        let _ = sender.send((kept, cut));
    });
    receiver
}

/// Everything the action started.
struct Tree {
    #[cfg(unix)]
    group: rustix::process::Pid,
    #[cfg(windows)]
    job: win32job::Job,
}

impl Tree {
    #[cfg_attr(unix, allow(clippy::unnecessary_wraps))]
    fn adopt(child: &Child) -> Result<Self, String> {
        #[cfg(unix)]
        {
            Ok(Self {
                group: rustix::process::Pid::from_child(child),
            })
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle as _;
            let mut info = win32job::ExtendedLimitInfo::new();
            info.limit_kill_on_job_close();
            let job = win32job::Job::create_with_limit_info(&info)
                .map_err(|error| format!("cannot create a job for PowerShell: {error}"))?;
            job.assign_process(child.as_raw_handle() as isize)
                .map_err(|error| format!("cannot put PowerShell in its job: {error}"))?;
            Ok(Self { job })
        }
    }

    fn kill(self, child: &mut Child) {
        #[cfg(unix)]
        let _ = rustix::process::kill_process_group(self.group, rustix::process::Signal::KILL);
        // Closing the job's last handle ends every process in it.
        #[cfg(windows)]
        drop(self.job);
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(value: serde_json::Value) -> Result<SkillsAction, serde_json::Error> {
        serde_json::from_value(value)
    }

    /// The machine's own Windows PowerShell, or the `pwsh` the script
    /// fixtures use elsewhere.
    fn test_powershell() -> Option<PathBuf> {
        let found = powershell().or_else(|| {
            let candidate = std::env::var("FLEET_PWSH").unwrap_or_else(|_| "pwsh".to_owned());
            fleet_provider_ssh::pwsh_starts(&candidate)
                .ok()
                .map(|()| PathBuf::from(candidate))
        });
        assert!(
            found.is_some() || std::env::var_os("FLEET_REQUIRE_PWSH").is_none(),
            "FLEET_REQUIRE_PWSH is set but no PowerShell was found"
        );
        if found.is_none() {
            eprintln!("SKIPPED: no working PowerShell (pwsh on PATH, or FLEET_PWSH)");
        }
        found
    }

    fn powershell_command(powershell: &Path, text: &str) -> Command {
        let mut command = Command::new(powershell);
        command
            .args(["-NoProfile", "-NonInteractive", "-Command", text])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    #[test]
    fn a_command_with_script_text_or_a_download_is_refused() {
        assert_eq!(
            parse(json!({ "action": "version-gate" })).unwrap(),
            SkillsAction::VersionGate {}
        );
        assert_eq!(
            parse(json!({ "action": "probe", "installSha256": "ab" })).unwrap(),
            SkillsAction::Probe {
                install_sha256: Some("ab".to_owned())
            }
        );
        for bad in [
            json!({ "action": "run", "script": "whoami" }),
            json!({ "action": "version-gate", "script": "whoami" }),
            json!({ "action": "probe", "url": "https://example.com/a.exe" }),
            json!({ "script": "whoami" }),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_nodes_own_release_is_installed() {
        let other = SkillsAction::Probe {
            install_sha256: Some("0".repeat(64)),
        };
        assert!(other.script().unwrap_err().contains("another"));
        if let Ok(pin) = crate::release_pin(Some("windows"), Some(std::env::consts::ARCH)) {
            let own = SkillsAction::Probe {
                install_sha256: Some(pin.sha256.to_owned()),
            };
            let (_, metadata) = own.script().unwrap();
            assert_eq!(metadata.environment[0].1, pin.url);
        }
    }

    #[test]
    fn values_outside_the_rules_are_refused() {
        let agents = vec!["codex".to_owned()];
        let deploy = |skill: &str, agents: &[String]| SkillsAction::Deploy {
            skill: skill.to_owned(),
            agents: agents.to_vec(),
            dry_run: false,
        };
        assert!(deploy("fleet", &agents).validate().is_ok());
        assert!(deploy("a\" & calc", &agents).validate().is_err());
        assert!(
            deploy("fleet", &["Bad Agent".to_owned()])
                .validate()
                .is_err()
        );
        assert!(deploy("fleet", &[]).validate().is_err());
        assert!(
            deploy("fleet", &vec!["codex".to_owned(); 33])
                .validate()
                .is_err()
        );
        let referenced = SkillsAction::ReferencedRollout {
            name: "fleet".to_owned(),
            reference: "https://example.com/a b".to_owned(),
            git: true,
            agents,
        };
        assert!(referenced.validate().is_err());
    }

    #[test]
    fn an_action_runs_through_the_real_bootstrap() {
        let Some(powershell) = test_powershell() else {
            return;
        };
        let answer = run(
            &powershell,
            &SkillsAction::VersionGate {},
            Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(answer.exit_code, Some(0), "{}", answer.stderr);
        // Absent on a CI machine; a developer's own CLI answers its version.
        assert!(
            answer.stdout.contains(r#"{"present":false}"#) || answer.stdout.contains("version64"),
            "{}",
            answer.stdout
        );
    }

    #[test]
    fn the_deadline_ends_the_script_and_output_is_bounded() {
        let Some(powershell) = test_powershell() else {
            return;
        };
        let started = Instant::now();
        let late = run_bounded(
            powershell_command(&powershell, "Start-Sleep -Seconds 60"),
            String::new(),
            1024,
            Duration::from_secs(3),
        )
        .unwrap();
        assert!(late.killed_by_deadline);
        assert_eq!(late.exit_code, None);
        assert!(started.elapsed() < Duration::from_secs(30));

        let long = run_bounded(
            powershell_command(&powershell, "[Console]::Out.Write('x' * 5000); exit 7"),
            String::new(),
            1024,
            Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(long.exit_code, Some(7));
        assert_eq!(long.stdout.len(), 1024);
        assert!(long.truncated_stdout);
    }
}
