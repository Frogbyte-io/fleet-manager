//! Node command execution: the kinds a node can be asked to run.
//!
//! `node.noop` does bounded, observable no work; `node.diagnostic` reports
//! the node's own facts — software version, platform, monotonic uptime, and
//! the journal's size. Neither spawns a process, touches a shell, or reads
//! anything but this daemon's own state. `node.inventory` runs the fixed
//! probes. `node.skills` is the one privileged kind, on Windows only: it runs
//! a script built into this program, chosen and filled in by a typed action
//! (`fleet_provider_skills_manager::node`), never text the controller sent.
//! See `docs/architecture/controller-node-protocol.md#commands-and-privilege`.
//!
//! Every execution follows the journal contract: acceptance is recorded
//! before work starts, the result is recorded before it is reported, and a
//! command that already has a terminal result is replayed from the journal
//! instead of re-executed. A `node.skills` action that is harmless to repeat
//! (a version check or a probe) stays out of the journal: its answer can be
//! hundreds of kilobytes, and running it again gives a newer one.

use std::sync::Arc;
use std::time::{Duration, Instant};

use fleet_protocol::wire;
use fleet_provider_skills_manager::node as skills;

use crate::inventory::InventoryState;
use crate::journal::{JournalFault, JournalResult, NodeJournal};
use crate::probes::{ProbeRunner, standard_probes};
use crate::state::NodeState;

/// The command kinds this build executes. Anything else is rejected.
pub const SUPPORTED_KINDS: [&str; 4] = [
    "node.noop",
    "node.diagnostic",
    "node.inventory",
    skills::COMMAND_KIND,
];

/// The longest a skills action may run, whatever deadline the command names.
const MAX_SKILLS_DURATION: Duration = Duration::from_hours(1);

/// The result of executing (or refusing) one command.
#[derive(Clone, Debug)]
pub struct CommandOutcome {
    /// The wire result status.
    pub status: wire::ResultStatus,
    /// The bounded payload (UTF-8 JSON for these kinds).
    pub payload: String,
    /// The fault, when the command was rejected before executing.
    pub fault: Option<JournalFault>,
    /// Whether the result payload was truncated.
    pub output_truncated: bool,
}

/// The deadline the command carries, in epoch milliseconds.
#[must_use]
pub fn deadline_passed(deadline_unix_millis: i64) -> bool {
    deadline_unix_millis <= fleet_core::SystemClock::now_unix_millis()
}

/// Executes one command to its outcome, honoring the journal contract.
/// The result is recorded in the journal before being returned, so a crash
/// between execution and reporting still replays the result.
///
/// # Errors
///
/// Fails when the journal refuses a write; the caller then answers with a
/// failed result rather than executing twice on a retry.
#[allow(clippy::too_many_lines)]
pub fn execute(
    journal: &Arc<NodeJournal>,
    state: &Arc<NodeState>,
    inventory: &Arc<InventoryState>,
    command: &wire::Command,
) -> Result<CommandOutcome, String> {
    let operation_id = command.operation_id.as_str();
    if operation_id.is_empty() {
        return Ok(rejected(
            wire::FaultCode::MalformedIdentity,
            "the command carries no operation id",
        ));
    }
    if command.kind == skills::COMMAND_KIND
        && !deadline_passed(command.deadline_unix_millis)
        && let Ok(action) = serde_json::from_slice::<skills::SkillsAction>(&command.payload)
        && action.is_repeatable()
    {
        return Ok(run_skills(skills::powershell().as_deref(), command));
    }
    if !SUPPORTED_KINDS.contains(&command.kind.as_str()) {
        // The refusal is journaled as terminal, so a redelivery replays it
        // instead of re-evaluating it.
        let outcome = rejected(
            wire::FaultCode::SessionRejected,
            &format!("the node does not execute {:?} commands", command.kind),
        );
        journal
            .record_accepted(operation_id, &command.kind)
            .map_err(|error| error.to_string())?;
        journal
            .record_result(operation_id, to_journal(&outcome))
            .map_err(|error| error.to_string())?;
        return Ok(outcome);
    }
    // A deadline in the past is a timed-out command that never ran.
    if deadline_passed(command.deadline_unix_millis) {
        let outcome = CommandOutcome {
            status: wire::ResultStatus::TimedOut,
            payload: String::new(),
            fault: None,
            output_truncated: false,
        };
        journal
            .record_accepted(operation_id, &command.kind)
            .map_err(|error| error.to_string())?;
        journal
            .record_result(operation_id, to_journal(&outcome))
            .map_err(|error| error.to_string())?;
        return Ok(outcome);
    }

    // Dedupe: a terminal result replays; an in-flight acceptance ignores
    // the duplicate frame (the original execution will report).
    if let Some(replayed) = journal.terminal_result(operation_id) {
        return Ok(CommandOutcome {
            status: status_from(&replayed.status),
            payload: replayed.payload,
            fault: replayed.fault,
            output_truncated: replayed.output_truncated,
        });
    }
    if journal.is_in_flight(operation_id) {
        return Err(format!(
            "operation {operation_id} is already in flight; its result will be reported by the original execution"
        ));
    }

    journal
        .record_accepted(operation_id, &command.kind)
        .map_err(|error| error.to_string())?;

    let started = Instant::now();
    let outcome = match command.kind.as_str() {
        "node.noop" => CommandOutcome {
            status: wire::ResultStatus::Succeeded,
            payload: serde_json::json!({ "kind": "node.noop" }).to_string(),
            fault: None,
            output_truncated: false,
        },
        "node.diagnostic" => CommandOutcome {
            status: wire::ResultStatus::Succeeded,
            payload: serde_json::json!({
                "nodeVersion": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "uptimeMillis": state_uptime_millis(),
                "machineId": state.machine_id().unwrap_or_default(),
                "journalRecords": journal.record_count(),
            })
            .to_string(),
            fault: None,
            output_truncated: false,
        },
        "node.inventory" => collect_inventory(inventory, command)?,
        skills::COMMAND_KIND => run_skills(skills::powershell().as_deref(), command),
        other => rejected(
            wire::FaultCode::SessionRejected,
            &format!("the node does not execute {other:?} commands"),
        ),
    };
    // BEST_EFFORT cancellation for these kinds: the work is complete before
    // any cancellation could race it, so it trivially stopped.
    let _ = command.cancellation;

    let journal_result = JournalResult {
        status: status_name(outcome.status),
        exit_code: None,
        output_truncated: outcome.output_truncated,
        duration_millis: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
        stopped: outcome.status != wire::ResultStatus::Failed,
        fault: outcome.fault.clone(),
        payload: outcome.payload.clone(),
    };
    journal
        .record_result(operation_id, journal_result)
        .map_err(|error| error.to_string())?;
    Ok(outcome)
}

/// The node's monotonic uptime. `Instant` cannot be shared across threads
/// through a static without `OnceLock` gymnastics, so the diagnostic
/// command reports the process wall age tracked from first use.
fn state_uptime_millis() -> i64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static STARTED: OnceLock<Instant> = OnceLock::new();
    let started = STARTED.get_or_init(Instant::now);
    i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX)
}

/// Collects one inventory round and serializes the report within the
/// command's output bound.
fn collect_inventory(
    inventory: &Arc<InventoryState>,
    command: &wire::Command,
) -> Result<CommandOutcome, String> {
    let expected_revision = serde_json::from_slice::<serde_json::Value>(&command.payload)
        .ok()
        .and_then(|payload| payload["expectedRevision"].as_u64());
    let report = inventory
        .collect(
            &ProbeRunner::new(standard_probes()),
            expected_revision,
            fleet_core::SystemClock::now_unix_millis(),
        )
        .map_err(|error| format!("the inventory collection failed: {error}"))?;
    let payload = serde_json::to_vec(&report)
        .map_err(|error| format!("the inventory report does not serialize: {error}"))?;
    let bound = usize::try_from(command.max_output_bytes).unwrap_or(usize::MAX);
    let truncated = payload.len() > bound;
    Ok(CommandOutcome {
        status: wire::ResultStatus::Succeeded,
        payload: String::from_utf8_lossy(&payload[..bound.min(payload.len())]).into_owned(),
        fault: None,
        output_truncated: truncated,
    })
}

/// Runs one skills action with `powershell`, which only Windows has. The
/// answer always fits the command's output bound: an answer that does not
/// is reported as cut, without its text.
fn run_skills(powershell: Option<&std::path::Path>, command: &wire::Command) -> CommandOutcome {
    let Some(powershell) = powershell else {
        return rejected(
            wire::FaultCode::SessionRejected,
            "skills run over a node only on Windows; use the machine's SSH endpoint",
        );
    };
    let action = match serde_json::from_slice::<skills::SkillsAction>(&command.payload) {
        Ok(action) => action,
        Err(error) => {
            return rejected(
                wire::FaultCode::MalformedFrame,
                &format!("this node does not know the skills action: {error}"),
            );
        }
    };
    let left = command.deadline_unix_millis - fleet_core::SystemClock::now_unix_millis();
    let deadline = Duration::from_millis(u64::try_from(left).unwrap_or(0)).min(MAX_SKILLS_DURATION);
    let mut result = match skills::run(powershell, &action, deadline) {
        Ok(result) => result,
        Err(message) => {
            return CommandOutcome {
                status: wire::ResultStatus::Failed,
                payload: String::new(),
                fault: Some(JournalFault {
                    code: wire::FaultCode::SessionRejected as i32,
                    message,
                }),
                output_truncated: false,
            };
        }
    };
    let bound = usize::try_from(command.max_output_bytes).unwrap_or(usize::MAX);
    let mut payload = serde_json::to_string(&result).unwrap_or_default();
    if payload.len() > bound {
        result.stdout = String::new();
        result.truncated_stdout = true;
        payload = serde_json::to_string(&result).unwrap_or_default();
    }
    CommandOutcome {
        status: wire::ResultStatus::Succeeded,
        payload,
        fault: None,
        output_truncated: result.truncated_stdout || result.truncated_stderr,
    }
}

fn rejected(code: wire::FaultCode, message: &str) -> CommandOutcome {
    CommandOutcome {
        status: wire::ResultStatus::Rejected,
        payload: String::new(),
        fault: Some(JournalFault {
            code: code as i32,
            message: message.to_owned(),
        }),
        output_truncated: false,
    }
}

fn status_name(status: wire::ResultStatus) -> String {
    match status {
        wire::ResultStatus::Succeeded => "succeeded".to_owned(),
        wire::ResultStatus::Cancelled => "cancelled".to_owned(),
        wire::ResultStatus::TimedOut => "timed_out".to_owned(),
        wire::ResultStatus::Rejected => "rejected".to_owned(),
        wire::ResultStatus::Failed | wire::ResultStatus::Unspecified => "failed".to_owned(),
    }
}

fn status_from(name: &str) -> wire::ResultStatus {
    match name {
        "succeeded" => wire::ResultStatus::Succeeded,
        "cancelled" => wire::ResultStatus::Cancelled,
        "timed_out" => wire::ResultStatus::TimedOut,
        "rejected" => wire::ResultStatus::Rejected,
        _ => wire::ResultStatus::Failed,
    }
}

fn to_journal(outcome: &CommandOutcome) -> JournalResult {
    JournalResult {
        status: status_name(outcome.status),
        exit_code: None,
        output_truncated: outcome.output_truncated,
        duration_millis: 0,
        stopped: outcome.status != wire::ResultStatus::Failed,
        fault: outcome.fault.clone(),
        payload: outcome.payload.clone(),
    }
}

/// Builds the wire result for an outcome.
#[must_use]
pub fn to_wire(operation_id: &str, outcome: &CommandOutcome) -> wire::CommandResult {
    wire::CommandResult {
        operation_id: operation_id.to_owned(),
        status: outcome.status as i32,
        exit_code: 0,
        output_truncated: outcome.output_truncated,
        duration_millis: 0,
        stopped: outcome.status != wire::ResultStatus::Failed,
        fault: outcome.fault.as_ref().map(|fault| wire::Fault {
            code: fault.code,
            message: fault.message.clone(),
            retry: wire::FaultRetry::Never as i32,
            supported_protocol_versions: None,
        }),
        payload: outcome.payload.clone().into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn journal() -> (tempfile::TempDir, Arc<NodeJournal>) {
        let dir = tempfile::tempdir().unwrap();
        let journal = Arc::new(NodeJournal::open(&dir.path().join("journal.ndjson")).unwrap());
        (dir, journal)
    }

    fn inventory() -> Arc<InventoryState> {
        let dir = tempfile::tempdir().unwrap();
        Arc::new(InventoryState::open(&dir.path().join("inventory.json")).unwrap())
    }

    fn state() -> Arc<NodeState> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path()).unwrap();
        Arc::new(NodeState::open(dir.path()).unwrap())
    }

    fn command(kind: &str, operation_id: &str) -> wire::Command {
        wire::Command {
            operation_id: operation_id.to_owned(),
            kind: kind.to_owned(),
            kind_schema_version: 1,
            deadline_unix_millis: i64::MAX,
            idempotency_key: String::new(),
            authorization_digest: String::new(),
            max_output_bytes: 256 * 1024,
            cancellation: wire::CancellationPolicy::BestEffort as i32,
            payload: Vec::new(),
        }
    }

    #[test]
    fn an_unknown_kind_is_rejected_without_execution() {
        let (_dir, journal) = journal();
        let state = state();
        let outcome = execute(
            &journal,
            &state,
            &inventory(),
            &command("shell.exec", "op-x"),
        )
        .unwrap();
        assert_eq!(outcome.status, wire::ResultStatus::Rejected);
        assert!(outcome.fault.is_some());
        // A rejected command is journaled as terminal, so a redelivery
        // replays the refusal instead of re-evaluating it.
        assert_eq!(journal.terminal_result("op-x").unwrap().status, "rejected");
    }

    #[test]
    fn an_expired_deadline_times_out_without_executing() {
        let (_dir, journal) = journal();
        let state = state();
        let mut expired = command("node.noop", "op-y");
        expired.deadline_unix_millis = 0;
        let outcome = execute(&journal, &state, &inventory(), &expired).unwrap();
        assert_eq!(outcome.status, wire::ResultStatus::TimedOut);
        assert_eq!(journal.terminal_result("op-y").unwrap().status, "timed_out");
    }

    #[test]
    fn a_replayed_result_never_re_executes() {
        let (_dir, journal) = journal();
        let state = state();
        let first = execute(
            &journal,
            &state,
            &inventory(),
            &command("node.noop", "op-z"),
        )
        .unwrap();
        let replay = execute(
            &journal,
            &state,
            &inventory(),
            &command("node.noop", "op-z"),
        )
        .unwrap();
        assert_eq!(first.status, wire::ResultStatus::Succeeded);
        assert_eq!(replay.status, wire::ResultStatus::Succeeded);
        assert_eq!(replay.payload, first.payload, "the journal replayed it");
    }

    #[test]
    fn an_in_flight_command_refuses_a_duplicate_rather_than_restarting() {
        let (_dir, journal) = journal();
        let state = state();
        // Acceptance without a result stands in for a command that is
        // executing right now.
        journal.record_accepted("op-flight", "node.noop").unwrap();
        let error = execute(
            &journal,
            &state,
            &inventory(),
            &command("node.noop", "op-flight"),
        )
        .expect_err("a duplicate in flight is refused");
        assert!(error.contains("already in flight"), "{error}");
    }

    #[test]
    fn the_diagnostic_result_carries_bounded_facts() {
        let (_dir, journal) = journal();
        let state = state();
        let outcome = execute(
            &journal,
            &state,
            &inventory(),
            &command("node.diagnostic", "op-d"),
        )
        .unwrap();
        assert_eq!(outcome.status, wire::ResultStatus::Succeeded);
        let facts: serde_json::Value = serde_json::from_str(&outcome.payload).unwrap();
        assert_eq!(facts["os"], std::env::consts::OS);
        assert!(facts["journalRecords"].as_i64().unwrap() >= 1);
        assert!(outcome.payload.len() < 4096);
    }

    #[test]
    fn a_skills_answer_over_the_bound_is_reported_as_cut() {
        let candidate = std::env::var("FLEET_PWSH").unwrap_or_else(|_| "pwsh".to_owned());
        let powershell = skills::powershell().unwrap_or_else(|| candidate.into());
        let mut command = command(skills::COMMAND_KIND, "op-s");
        command.payload = br#"{"action":"version-gate"}"#.to_vec();
        let outcome = run_skills(Some(&powershell), &command);
        if outcome.status == wire::ResultStatus::Failed {
            eprintln!("SKIPPED: no working PowerShell: {:?}", outcome.fault);
            return;
        }
        assert_eq!(outcome.status, wire::ResultStatus::Succeeded);
        let whole: skills::ActionResult = serde_json::from_str(&outcome.payload).unwrap();
        assert_eq!(whole.exit_code, Some(0), "{}", whole.stderr);
        assert!(!whole.stdout.is_empty());

        command.max_output_bytes = u32::try_from(outcome.payload.len() - 1).unwrap();
        let cut = run_skills(Some(&powershell), &command);
        assert!(cut.output_truncated);
        let cut: skills::ActionResult = serde_json::from_str(&cut.payload).unwrap();
        assert!(cut.truncated_stdout && cut.stdout.is_empty());

        command.payload = br#"{"action":"run","script":"whoami"}"#.to_vec();
        let refused = run_skills(Some(&powershell), &command);
        assert_eq!(refused.status, wire::ResultStatus::Rejected);
    }
}
