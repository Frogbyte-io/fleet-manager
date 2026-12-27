//! Catches a Windows node up after it reconnects (#665, ADR 0022).
//!
//! Such a machine is a workstation that is off half the time, and nobody asks
//! Fleet to look again when it comes back. A new session that lasts
//! [`SETTLE`] gets an ordinary `node.inventory` and, when Skills Manager was
//! observed before, a read-only `skills.probe`. Each is queued only while its
//! last observation is older than [`MIN_AGE`], and a machine is tried at most
//! once per [`MIN_AGE`], so a flapping connection or a controller restart
//! queues nothing extra.
//!
//! A machine without a recorded Windows inventory is left to the join
//! command, which collects the first one itself.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use fleet_application::machine::MachinePort;
use fleet_application::operation::{NewOperation, Operations};
use fleet_application::skills::SkillsPort;
use fleet_core::EndpointKind;

use crate::gateway::GatewayService;

/// How often the live sessions are looked at.
pub const TICK: Duration = Duration::from_secs(10);
/// How long a session lasts before it is refreshed. A join collects the
/// inventory within this time, which leaves nothing to do here.
pub const SETTLE: Duration = Duration::from_secs(30);
/// The age at which an observation is taken again, and the least time
/// between two tries on one machine.
pub const MIN_AGE: Duration = Duration::from_secs(600);
/// The deadline of a queued probe.
const PROBE_TIMEOUT_SECONDS: u64 = 120;

/// What is known about one machine's session.
#[derive(Debug)]
struct Seen {
    boot_session: String,
    since: i64,
    done: bool,
    tried_at: Option<i64>,
}

/// Queues the refreshes. One instance runs beside the worker.
pub struct NodeRefresher {
    gateway: Arc<GatewayService>,
    machines: Arc<dyn MachinePort>,
    snapshots: Arc<dyn SkillsPort>,
    operations: Arc<Operations>,
    seen: tokio::sync::Mutex<HashMap<String, Seen>>,
}

impl std::fmt::Debug for NodeRefresher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeRefresher").finish_non_exhaustive()
    }
}

fn millis(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

impl NodeRefresher {
    /// Composes the refresher over the live sessions, the two observations
    /// and the operation use cases.
    #[must_use]
    pub fn new(
        gateway: Arc<GatewayService>,
        machines: Arc<dyn MachinePort>,
        snapshots: Arc<dyn SkillsPort>,
        operations: Arc<Operations>,
    ) -> Self {
        Self {
            gateway,
            machines,
            snapshots,
            operations,
            seen: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Looks at the live sessions once, and answers the ids of the operations
    /// it queued.
    pub async fn tick(&self, now: i64) -> Vec<String> {
        let mut seen = self.seen.lock().await;
        let live: HashMap<String, String> = self.gateway.connected_sessions().into_iter().collect();
        // A machine that left is remembered while its last try still counts.
        seen.retain(|machine_id, entry| {
            live.contains_key(machine_id)
                || entry.tried_at.is_some_and(|at| now - at < millis(MIN_AGE))
        });
        let mut queued = Vec::new();
        for (machine_id, boot_session) in live {
            let entry = seen.entry(machine_id.clone()).or_insert_with(|| Seen {
                boot_session: boot_session.clone(),
                since: now,
                done: false,
                tried_at: None,
            });
            if entry.boot_session != boot_session {
                entry.boot_session = boot_session;
                entry.since = now;
                entry.done = false;
            }
            if entry.done
                || now - entry.since < millis(SETTLE)
                || entry.tried_at.is_some_and(|at| now - at < millis(MIN_AGE))
            {
                continue;
            }
            match self.due(&machine_id, now).await {
                Ok(due) => {
                    entry.done = true;
                    if due.is_empty() {
                        continue;
                    }
                    entry.tried_at = Some(now);
                    for new in due {
                        match self.create(&new).await {
                            Ok(id) => queued.push(id),
                            Err(error) => eprintln!(
                                "node refresh: {} for machine {machine_id} was not queued: {error}",
                                new.kind
                            ),
                        }
                    }
                }
                Err(error) => {
                    // Looked at again once it has settled anew.
                    entry.since = now;
                    eprintln!("node refresh: machine {machine_id} is unreadable: {error}");
                }
            }
        }
        queued
    }

    /// The operations whose observation is too old on this machine.
    async fn due(&self, machine_id: &str, now: i64) -> Result<Vec<NewOperation>, String> {
        let old = |at: i64| now - at >= millis(MIN_AGE);
        let machine = self
            .machines
            .get(machine_id)
            .await
            .map_err(|failure| failure.to_string())?;
        let windows = machine.capabilities.iter().any(|fact| {
            fact.namespace == "os"
                && fact.name == "family"
                && fact
                    .value
                    .as_deref()
                    .is_some_and(|family| family.eq_ignore_ascii_case("windows"))
        });
        let mut due = Vec::new();
        if !windows {
            return Ok(due);
        }
        if machine
            .last_observation
            .as_ref()
            .is_some_and(|observation| old(observation.collected_at))
        {
            due.push(operation(
                "node.inventory",
                &serde_json::json!({ "machineId": machine_id }),
            ));
        }
        // With an SSH endpoint too, the recorded skills can be those of
        // another account; the node would replace them with its own.
        let ssh = machine
            .endpoints
            .iter()
            .any(|endpoint| endpoint.kind == EndpointKind::Ssh);
        let node = machine
            .endpoints
            .iter()
            .find(|endpoint| endpoint.kind == EndpointKind::Fleetd);
        if let (false, Some(endpoint)) = (ssh, node)
            && self
                .snapshots
                .get(machine_id)
                .await
                .map_err(|failure| failure.to_string())?
                .is_some_and(|snapshot| old(snapshot.observed_at))
        {
            due.push(operation(
                "skills.probe",
                &serde_json::json!({
                    "machineId": machine_id,
                    "endpointId": endpoint.id,
                    "auth": { "type": "agent" },
                    "timeoutSeconds": PROBE_TIMEOUT_SECONDS,
                }),
            ));
        }
        Ok(due)
    }

    async fn create(&self, new: &NewOperation) -> Result<String, String> {
        self.operations
            .create(
                &fleet_auth::LanAllowAllAuthorizer,
                fleet_auth::LAN_PRINCIPAL_ID,
                new,
            )
            .await
            .map(|operation| operation.id)
            .map_err(|error| error.to_string())
    }

    /// Ticks until `shutdown` resolves.
    pub async fn run(self: Arc<Self>, shutdown: impl std::future::Future<Output = ()>) {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => return,
                () = tokio::time::sleep(TICK) => {}
            }
            // A tick only queues, so shutdown waits for it instead of
            // dropping it between an operation and its audit event.
            let _ = self.tick(fleet_core::SystemClock::now_unix_millis()).await;
        }
    }
}

fn operation(kind: &str, payload: &serde_json::Value) -> NewOperation {
    NewOperation {
        kind: kind.to_owned(),
        payload_json: Some(payload.to_string()),
        ..Default::default()
    }
}
