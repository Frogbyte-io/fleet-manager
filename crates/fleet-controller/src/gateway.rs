//! The node gateway: the controller side of the outbound WebSocket session.
//!
//! A node connects to `GET /api/node/v1/connect` after obtaining a
//! short-lived session by key proof (see `fleet-application::node` and the
//! enrollment contract in `proto/README.md`). The gateway owns four things,
//! and nothing else:
//!
//! 1. **Session admission.** The upgrade request must present a live node
//!    session (`x-fleet-node-session`) and offer the node-protocol
//!    subprotocol. Neither is negotiable; both failures are actionable.
//! 2. **Version negotiation.** The first frame must be `Hello`; the
//!    controller negotiates a common protocol and inventory-schema version
//!    with the FM-007 machinery and answers `Welcome` — or a typed `Fault`
//!    that names which peer is behind.
//! 3. **One session per node.** The registry holds at most one live session
//!    per machine. A second connect supersedes the first: the older loop is
//!    notified with a stored permit, answers `Fault{SESSION_REJECTED}` and
//!    closes, so a reconnecting node always wins without wedging the
//!    registry.
//! 4. **Sparse state.** Heartbeats update the registry's memory only. A
//!    background sweeper transitions `connected` → `stale` after two missed
//!    intervals and persists **only on transition**; a closed connection
//!    persists `offline` once. Connect/disconnect/superseded transitions are
//!    audited; staleness is observable in durable node state, deliberately
//!    not audited, because an offline node flaps faster than an operator can
//!    read the ledger.
//!
//! Commands, inventory deltas, and journal reconciliation are later issues
//! (FM-206/FM-207); this channel carries liveness and negotiation only.
#![warn(missing_docs)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode, header::SEC_WEBSOCKET_PROTOCOL};
use axum::response::Response;
use fleet_application::audit::AuditIntent;
use fleet_application::machine_setup::{MachineSetup, MachineSetupPort, SetupFollowUp, SetupKind};
use fleet_application::node::{GatewayState, NodePort, Nodes, SessionValidity};
use fleet_application::operation::AuditPort;
use fleet_core::{CorrelationId, ErrorCode, PublicError, RetryClass};
use fleet_protocol::wire;
use fleet_protocol::{
    HEARTBEAT_INTERVAL_MILLIS, MAX_IN_FLIGHT_COMMANDS, MAX_RESULT_PAYLOAD_BYTES, ProtocolFault,
    SUPPORTED_PROTOCOL_VERSIONS, VersionRange, decode_frame, encode_frame, negotiate_feature_flags,
    negotiate_protocol_version, session_limits,
};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt as _, StreamExt as _};
use std::str::FromStr as _;
use uuid::Uuid;

/// The WebSocket subprotocol this build speaks. A client that does not offer
/// it is refused before any protocol frame flows.
pub const NODE_SUBPROTOCOL: &str = "fleet.node.v1";
/// The HTTP header that carries the node session on the upgrade request.
pub const SESSION_HEADER: &str = "x-fleet-node-session";

/// How many heartbeat intervals a session may go without a heartbeat before
/// it is considered stale: two, so one lost frame is not a state change.
pub const STALE_AFTER_HEARTBEATS: i64 = 2;

/// The sweeper's tick. Short enough that a stale session is seen within a
/// few seconds; a tick on a quiet registry is a read of an empty map.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// One live gateway session.
#[derive(Debug)]
pub struct SessionEntry {
    /// The node's boot/session id from `Hello`.
    pub boot_session: String,
    /// The negotiated protocol version.
    pub protocol_version: u32,
    /// The last heartbeat's monotonically increasing sequence.
    pub heartbeat_sequence: AtomicU64,
    /// The journal position the node last reported.
    pub journal_position: AtomicU64,
    /// The last heartbeat's arrival, in Unix epoch milliseconds.
    pub last_seen_millis: AtomicI64,
    /// Commands dispatched and awaiting their results.
    pub in_flight: std::sync::atomic::AtomicU32,
    /// The outbound frame channel: dispatch pushes Command frames here and
    /// the session loop owns the actual send.
    pub outbound: tokio::sync::mpsc::Sender<wire::Frame>,
    /// Awaiting command results, keyed by operation id.
    pub pending: Arc<Mutex<HashMap<String, tokio::sync::oneshot::Sender<wire::CommandResult>>>>,
    /// The gateway state last persisted for this session.
    pub persisted_state: Mutex<GatewayState>,
    /// The supersede signal: holds a permit when a newer session takes over,
    /// so a loop that is mid-read still observes the takeover on return.
    pub superseded: Arc<tokio::sync::Notify>,
    /// Set before `superseded` is notified when the machine was removed
    /// (#616), so the loop audits the closure as such, not as a takeover.
    pub machine_removed: std::sync::atomic::AtomicBool,
}

impl SessionEntry {
    fn new(
        boot_session: String,
        protocol_version: u32,
        now_millis: i64,
        outbound: tokio::sync::mpsc::Sender<wire::Frame>,
    ) -> Self {
        Self {
            boot_session,
            protocol_version,
            heartbeat_sequence: AtomicU64::new(0),
            journal_position: AtomicU64::new(0),
            last_seen_millis: AtomicI64::new(now_millis),
            in_flight: std::sync::atomic::AtomicU32::new(0),
            outbound,
            pending: Arc::new(Mutex::new(HashMap::new())),
            persisted_state: Mutex::new(GatewayState::Offline),
            superseded: Arc::new(tokio::sync::Notify::new()),
            machine_removed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The registry's view of freshness, computed against a sweeper tick.
    fn observed_state(&self, now_millis: i64, stale_after_millis: i64) -> GatewayState {
        if now_millis - self.last_seen_millis.load(Ordering::Relaxed) > stale_after_millis {
            GatewayState::Stale
        } else {
            GatewayState::Connected
        }
    }
}

/// The in-memory registry of live sessions, at most one per machine.
#[derive(Debug, Default)]
pub struct Registry {
    sessions: Mutex<HashMap<String, Arc<SessionEntry>>>,
    /// Machines removed from Fleet (#616): a session for one is never
    /// registered again. Locked before `sessions`.
    ///
    /// This mark lives in this process only. It is not persisted, never
    /// pruned, and gone after a restart; it grows by one id per removal.
    /// That is safe because machine ids are never reused (the store mints a
    /// fresh UUIDv7 per registration), so a stale mark can never block a
    /// different machine, and after a restart the removed machine's node has
    /// no identity left to authenticate with. If machine ids ever become
    /// reusable (re-registering a machine under its old id, say), clear the
    /// mark when an id is registered again, or key it by node identity
    /// instead, or a re-added machine's node is refused until the next
    /// restart (#624).
    removed: Mutex<HashSet<String>>,
}

impl Registry {
    /// Inserts a session, superseding any previous one for the machine.
    /// Returns the superseded entry so its loop can drain it, or `Err` when
    /// the machine was removed (nothing is registered or superseded then).
    fn insert(
        &self,
        machine_id: &str,
        entry: Arc<SessionEntry>,
    ) -> Result<Option<Arc<SessionEntry>>, ()> {
        let superseded = {
            let removed = self.removed.lock().expect("uncontended");
            if removed.contains(machine_id) {
                return Err(());
            }
            let mut sessions = self.sessions.lock().expect("uncontended");
            sessions
                .insert(machine_id.to_owned(), entry)
                .inspect(|old| {
                    old.superseded.notify_one();
                })
        };
        if let Some(old) = &superseded {
            eprintln!(
                "node gateway: superseding session for machine {machine_id} (old boot session {})",
                old.boot_session
            );
        }
        Ok(superseded)
    }

    /// Removes the session if it is still the registered one; a superseded
    /// loop exits later and must not remove its replacement.
    fn remove_if_current(&self, machine_id: &str, boot_session: &str) {
        let mut sessions = self.sessions.lock().expect("uncontended");
        if sessions
            .get(machine_id)
            .map(|entry| entry.boot_session == boot_session)
            .unwrap_or(false)
        {
            sessions.remove(machine_id);
        }
    }

    fn all(&self) -> Vec<(String, Arc<SessionEntry>)> {
        self.sessions
            .lock()
            .expect("uncontended")
            .iter()
            .map(|(machine_id, entry)| (machine_id.clone(), entry.clone()))
            .collect()
    }
}

/// The gateway service: the registry plus the ports it persists through.
#[derive(Debug)]
pub struct GatewayService {
    nodes: Arc<Nodes>,
    port: Arc<dyn NodePort>,
    audit: Arc<dyn AuditPort>,
    registry: Arc<Registry>,
    events: Option<Arc<fleet_application::events::EventHub>>,
}

impl GatewayService {
    /// Composes the gateway from the node trust service and its storage.
    #[must_use]
    pub fn new(nodes: Arc<Nodes>, port: Arc<dyn NodePort>, audit: Arc<dyn AuditPort>) -> Self {
        Self {
            nodes,
            port,
            audit,
            registry: Arc::new(Registry::default()),
            events: None,
        }
    }

    /// Attaches the controller's shared fleet event publisher.
    #[must_use]
    pub fn with_events(mut self, events: Arc<fleet_application::events::EventHub>) -> Self {
        self.events = Some(events);
        self
    }

    /// The WebSocket upgrade handler, mounted at `/api/node/v1/connect`.
    ///
    /// # Panics
    ///
    /// Panics only if a pinned literal error code stops being valid syntax,
    /// which is a constant path the protocol crate's tests pin.
    async fn connect(
        State(self_arc): State<Arc<GatewayService>>,
        ws: WebSocketUpgrade,
        headers: HeaderMap,
    ) -> Result<Response, fleet_api::ApiErrorResponse> {
        let reject = |code: &'static str, message: String, status: StatusCode| {
            let public = PublicError::new(
                ErrorCode::from_str(code).expect("the literal is valid"),
                message,
                RetryClass::Never,
            );
            fleet_api::ApiError::new(&public, correlation()).with_status(status)
        };

        // The subprotocol is the outer transport contract: a client that
        // does not offer it cannot have been built for this protocol.
        let offers_subprotocol = headers
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|value| value.to_str().ok())
            .map(|value| {
                value
                    .split(',')
                    .any(|candidate| candidate.trim() == NODE_SUBPROTOCOL)
            })
            .unwrap_or(false);
        if !offers_subprotocol {
            return Err(reject(
                "node_protocol_subprotocol",
                format!("the upgrade must offer the WebSocket subprotocol {NODE_SUBPROTOCOL:?}"),
                StatusCode::BAD_REQUEST,
            ));
        }

        // The session is the whole authentication: present it or stop here.
        let Some(session_token) = headers
            .get(SESSION_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
        else {
            return Err(reject(
                "node_session_required",
                format!("the upgrade must present a node session in {SESSION_HEADER:?}"),
                StatusCode::UNAUTHORIZED,
            ));
        };
        let machine_id = match self_arc.nodes.validate_session(&session_token).await {
            Ok(SessionValidity::Valid { machine_id, .. }) => machine_id,
            Ok(SessionValidity::Invalid { detail }) => {
                return Err(reject(
                    "node_session_rejected",
                    detail,
                    StatusCode::UNAUTHORIZED,
                ));
            }
            Err(error) => {
                return Err(reject(
                    "node_session_rejected",
                    error.to_string(),
                    StatusCode::UNAUTHORIZED,
                ));
            }
        };

        Ok(ws
            .protocols([NODE_SUBPROTOCOL])
            .on_upgrade(move |socket| async move {
                self_arc
                    .serve_session(socket, machine_id, session_token)
                    .await;
            }))
    }

    /// One connected node session: negotiate, then serve heartbeats until
    /// the socket closes or a newer session supersedes this one.
    async fn serve_session(
        self: Arc<Self>,
        socket: WebSocket,
        machine_id: String,
        session_token: String,
    ) {
        let (mut sender, mut receiver) = socket.split();
        let now = fleet_core::SystemClock::now_unix_millis();
        let boot_session = Uuid::now_v7().to_string();

        // Handshake: Hello or nothing.
        let Some(wire::Frame {
            payload: Some(wire::frame::Payload::Hello(hello)),
            ..
        }) = receive_frame(&mut receiver, &machine_id).await
        else {
            send_fault(
                &mut sender,
                ProtocolFault::new(wire::FaultCode::MalformedFrame),
            )
            .await;
            return;
        };

        // Version negotiation is the handshake's second gate: a mismatch is
        // answered with the typed fault that names the supported range, so
        // an operator can see exactly which peer is behind.
        let negotiate = |wire_range: Option<&wire::VersionRange>| match wire_range {
            Some(raw) => match VersionRange::from_wire(raw) {
                Ok(range) => negotiate_protocol_version(range, SUPPORTED_PROTOCOL_VERSIONS),
                Err(_) => Err(ProtocolFault::new(wire::FaultCode::MalformedFrame)),
            },
            None => Err(ProtocolFault::new(wire::FaultCode::MalformedFrame)),
        };
        let negotiated = match negotiate(hello.protocol_versions.as_ref()) {
            Ok(version) => version,
            Err(fault) => {
                eprintln!(
                    "node gateway: refusing machine {machine_id}: {}",
                    fault.message()
                );
                send_fault(&mut sender, fault).await;
                return;
            }
        };
        let inventory_schema_version = match negotiate(hello.inventory_schema_versions.as_ref()) {
            Ok(version) => version,
            Err(fault) => {
                eprintln!(
                    "node gateway: refusing machine {machine_id} inventory schema: {}",
                    fault.message()
                );
                send_fault(&mut sender, fault).await;
                return;
            }
        };

        // Admit the session, superseding any earlier one for this machine.
        // The outbound channel is the loop's single write path: dispatch
        // pushes Command frames, the loop sends them.
        let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::channel::<wire::Frame>(32);
        let entry = Arc::new(SessionEntry::new(
            boot_session.clone(),
            negotiated.value(),
            now,
            outbound_tx,
        ));
        // The session was validated before the upgrade, and the handshake
        // took time: a machine removed since (#616) deleted its node identity
        // and sessions. Validate again BEFORE registering, failing closed:
        // a session no longer valid, or a store that cannot say, refuses this
        // connection and leaves any older session untouched. A removal that
        // lands between this check and the registration is caught by the
        // registry, which never registers a session for a removed machine.
        match self.nodes.validate_session(&session_token).await {
            Ok(SessionValidity::Valid { .. }) => {}
            other => {
                if let Err(error) = &other {
                    eprintln!(
                        "node gateway: refusing machine {machine_id}: the session could not be re-checked: {error}"
                    );
                }
                send_fault(
                    &mut sender,
                    ProtocolFault::new(wire::FaultCode::SessionRejected),
                )
                .await;
                return;
            }
        }
        match self.registry.insert(&machine_id, entry.clone()) {
            Ok(Some(_)) => self.audit_event(&machine_id, "gateway_superseded"),
            Ok(None) => {}
            Err(()) => {
                send_fault(
                    &mut sender,
                    ProtocolFault::new(wire::FaultCode::SessionRejected),
                )
                .await;
                return;
            }
        }

        let welcome = wire::Frame {
            message_id: Uuid::now_v7().to_string(),
            correlation_id: String::new(),
            sent_at_unix_millis: now,
            payload: Some(wire::frame::Payload::Welcome(wire::Welcome {
                protocol_version: negotiated.value(),
                inventory_schema_version: inventory_schema_version.value(),
                session_id: boot_session.clone(),
                enabled_feature_flags: negotiate_feature_flags::<String, String>(
                    &[],
                    &hello.feature_flags,
                ),
                limits: Some(session_limits()),
                heartbeat_interval_millis: HEARTBEAT_INTERVAL_MILLIS,
            })),
        };
        if !send_frame(&mut sender, welcome).await {
            self.finish_session(&machine_id, &boot_session, &entry)
                .await;
            return;
        }

        // The connect transition is durable and audited, once.
        self.persist_transition(&machine_id, GatewayState::Connected, &entry)
            .await;
        self.audit_event(&machine_id, "gateway_connected");
        eprintln!(
            "node gateway: machine {machine_id} connected (boot session {boot_session}, \
             protocol {}, {} feature flags offered)",
            negotiated,
            // Node-supplied strings stay out of the log: only the count.
            hello.feature_flags.len()
        );

        // The session loop: heartbeats and command results in, dispatched
        // commands and supersede out.
        loop {
            tokio::select! {
                _ = entry.superseded.notified() => {
                    send_fault(&mut sender, ProtocolFault::new(wire::FaultCode::SessionRejected)).await;
                    let event = if entry.machine_removed.load(Ordering::SeqCst) {
                        "gateway_closed_machine_removed"
                    } else {
                        "gateway_superseded"
                    };
                    self.audit_event(&machine_id, event);
                    self.finish_session(&machine_id, &boot_session, &entry).await;
                    return;
                }
                frame = outbound_rx.recv() => {
                    match frame {
                        Some(frame) => {
                            if !send_frame(&mut sender, frame).await {
                                // The socket is dead; the inbound arm (or the
                                // next select) will observe it and settle.
                                continue;
                            }
                        }
                        None => continue,
                    }
                }
                frame = receive_frame(&mut receiver, &machine_id) => {
                    match frame {
                        None => {
                            self.audit_event(&machine_id, "gateway_disconnected");
                            self.finish_session(&machine_id, &boot_session, &entry).await;
                            return;
                        }
                        Some(wire::Frame {
                            payload: Some(wire::frame::Payload::Heartbeat(heartbeat)),
                            ..
                        }) => {
                            entry
                                .heartbeat_sequence
                                .store(heartbeat.sequence, Ordering::Relaxed);
                            entry
                                .journal_position
                                .store(heartbeat.journal_position, Ordering::Relaxed);
                            let seen = fleet_core::SystemClock::now_unix_millis();
                            entry.last_seen_millis.store(seen, Ordering::Relaxed);
                            // A recovered heartbeat un-marks staleness; the
                            // persist helper writes only on transition.
                            self.persist_transition(&machine_id, GatewayState::Connected, &entry).await;
                        }
                        Some(wire::Frame {
                            payload: Some(wire::frame::Payload::CommandResult(result)),
                            ..
                        }) => {
                            // Route the result to its dispatch; a result with
                            // no waiter (for example after a cancel) is
                            // dropped — the journal on the node remembers it.
                            let waiter = entry
                                .pending
                                .lock()
                                .expect("uncontended")
                                .remove(&result.operation_id);
                            if let Some(waiter) = waiter {
                                let _ = waiter.send(result);
                            } else {
                                // The id is node-supplied: only a scrubbed,
                                // short prefix reaches the log.
                                let operation_id: String =
                                    fleet_core::scrub_failure_detail(&result.operation_id)
                                        .chars()
                                        .take(64)
                                        .collect();
                                eprintln!(
                                    "node gateway: late result for operation {operation_id} \
                                     (no dispatch is waiting)"
                                );
                            }
                        }
                        Some(_) => {
                            // An unexpected frame cannot be acted on; the
                            // peer is told in the protocol's own vocabulary.
                            send_fault(&mut sender, ProtocolFault::new(wire::FaultCode::UnknownPayload)).await;
                        }
                    }
                }
            }
        }
    }

    /// Persists a gateway-state transition when, and only when, the state
    /// actually changed. Heartbeats call this with `Connected`; the stored
    /// state is already `Connected`, so nothing is written.
    async fn persist_transition(
        &self,
        machine_id: &str,
        state: GatewayState,
        entry: &SessionEntry,
    ) {
        {
            let mut persisted = entry.persisted_state.lock().expect("uncontended");
            if *persisted == state {
                return;
            }
            *persisted = state;
        }
        let last_seen = entry.last_seen_millis.load(Ordering::Relaxed);
        if let Err(error) = self
            .port
            .record_gateway_state(machine_id, state, Some(&entry.boot_session), last_seen)
            .await
        {
            eprintln!("node gateway: cannot persist {state:?} for machine {machine_id}: {error}");
        } else {
            eprintln!("node gateway: machine {machine_id} is now {}", state.id());
            if let Some(events) = &self.events {
                events.publish(fleet_application::events::EventKind::MachineChanged);
            }
        }
    }

    /// Leaves the registry and settles the durable state to offline, once.
    async fn finish_session(&self, machine_id: &str, boot_session: &str, entry: &SessionEntry) {
        self.registry.remove_if_current(machine_id, boot_session);
        entry.last_seen_millis.store(
            fleet_core::SystemClock::now_unix_millis(),
            Ordering::Relaxed,
        );
        self.persist_transition(machine_id, GatewayState::Offline, entry)
            .await;
        eprintln!("node gateway: machine {machine_id} session ended");
    }

    /// Appends one gateway audit event under the node actor.
    fn audit_event(&self, machine_id: &str, event: &'static str) {
        let mut metadata = fleet_application::audit::AuditMetadata::default();
        if metadata.insert("event", event).is_err() {
            return;
        }
        let intent = AuditIntent {
            actor: format!("node:{machine_id}"),
            action: "node.gateway".to_owned(),
            resource: Some(machine_id.to_owned()),
            decision: fleet_application::authz::Decision::allow(),
            correlation_id: None,
            operation_id: None,
            metadata,
        };
        let audit = self.audit.clone();
        tokio::spawn(async move {
            if let Err(error) = audit.record_intent(&intent).await {
                eprintln!("node gateway: audit write failed: {error}");
            }
        });
    }

    /// The staleness sweeper: transitions open-but-quiet sessions to stale
    /// and back, persisting only on transitions.
    pub async fn run_staleness_sweeper(
        self: Arc<Self>,
        shutdown: impl std::future::Future<Output = ()> + Send,
    ) {
        self.run_staleness_sweeper_with(
            SWEEP_INTERVAL,
            STALE_AFTER_HEARTBEATS * HEARTBEAT_INTERVAL_MILLIS,
            shutdown,
        )
        .await;
    }

    /// The parameterized sweeper the production runner uses with its
    /// constants and tests use with compressed timing.
    pub async fn run_staleness_sweeper_with(
        self: Arc<Self>,
        tick: Duration,
        stale_after_millis: i64,
        shutdown: impl std::future::Future<Output = ()> + Send,
    ) {
        let mut interval = tokio::time::interval(tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut shutdown = std::pin::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => {
                    eprintln!("node gateway sweeper draining");
                    return;
                }
                _ = interval.tick() => {
                    let now = fleet_core::SystemClock::now_unix_millis();
                    for (machine_id, entry) in self.registry.all() {
                        let observed = entry.observed_state(now, stale_after_millis);
                        if observed == GatewayState::Connected {
                            continue;
                        }
                        self.persist_transition(&machine_id, observed, &entry).await;
                    }
                }
            }
        }
    }

    /// The machines with a live, heartbeating session, each with that
    /// session's boot id.
    #[must_use]
    pub fn connected_sessions(&self) -> Vec<(String, String)> {
        self.registry
            .all()
            .into_iter()
            .filter(|(_, entry)| {
                *entry.persisted_state.lock().expect("uncontended") == GatewayState::Connected
            })
            .map(|(machine_id, entry)| (machine_id, entry.boot_session.clone()))
            .collect()
    }

    /// The live session registered for a machine, for observability and
    /// tests. None means no open session.
    #[must_use]
    pub async fn session_of(&self, machine_id: &str) -> Option<Arc<SessionEntry>> {
        self.registry
            .sessions
            .lock()
            .expect("uncontended")
            .get(machine_id)
            .cloned()
    }

    /// Ends a machine's live session the way a newer session supersedes it:
    /// the loop sends the node a fault and closes. Used when the machine is
    /// removed (#616), so its node is not left connected to nothing. Answers
    /// whether a session was open.
    #[must_use]
    pub fn close_session(&self, machine_id: &str) -> bool {
        // Tombstone first, under the same lock order as registration, so a
        // connection that passed its checks before the delete cannot register
        // after this close.
        let entry = {
            let mut removed = self.registry.removed.lock().expect("uncontended");
            removed.insert(machine_id.to_owned());
            self.registry
                .sessions
                .lock()
                .expect("uncontended")
                .get(machine_id)
                .cloned()
        };
        entry.is_some_and(|entry| {
            entry.machine_removed.store(true, Ordering::SeqCst);
            entry.superseded.notify_one();
            true
        })
    }

    /// Dispatches one command to a live node and awaits its result.
    ///
    /// Delivery is at-least-once by contract: a node that already executed
    /// the command replays the journaled result, so a retry after a lost
    /// result is idempotent. The in-flight bound is the flow-control gate —
    /// a node that is behind answers with [`DispatchError::Backpressure`]
    /// rather than accumulating unbounded work.
    ///
    /// # Errors
    ///
    /// Returns a [`DispatchError`] for every refusal; none of them is
    /// secret-bearing.
    pub async fn dispatch(
        &self,
        machine_id: &str,
        command: wire::Command,
    ) -> Result<wire::CommandResult, DispatchError> {
        let Some(entry) = self.session_of(machine_id).await else {
            return Err(DispatchError::Offline {
                machine_id: machine_id.to_owned(),
            });
        };
        // Flow control: compare-and-set the in-flight counter against the
        // protocol's advertised bound.
        let claimed = entry.in_flight.fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |current| (current < MAX_IN_FLIGHT_COMMANDS).then_some(current + 1),
        );
        if claimed.is_err() {
            return Err(DispatchError::Backpressure {
                limit: MAX_IN_FLIGHT_COMMANDS,
            });
        }

        let slot = DispatchSlot {
            entry: entry.clone(),
            operation_id: command.operation_id.clone(),
        };

        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        let waiter = entry
            .pending
            .lock()
            .expect("uncontended")
            .insert(command.operation_id.clone(), result_tx);
        if let Some(previous) = waiter {
            // A dispatch for this operation is already outstanding; the
            // protocol treats command ids as unique per operation.
            let _ = previous.send(wire::CommandResult {
                operation_id: command.operation_id.clone(),
                status: wire::ResultStatus::Failed as i32,
                exit_code: 0,
                output_truncated: false,
                duration_millis: 0,
                stopped: false,
                fault: Some(wire::Fault {
                    code: wire::FaultCode::MalformedIdentity as i32,
                    message: "a dispatch for this operation was already outstanding".to_owned(),
                    retry: wire::FaultRetry::Never as i32,
                    supported_protocol_versions: None,
                }),
                payload: Vec::new(),
            });
            return Err(DispatchError::Duplicate {
                operation_id: command.operation_id.clone(),
            });
        }

        let frame = wire::Frame {
            message_id: Uuid::now_v7().to_string(),
            correlation_id: String::new(),
            sent_at_unix_millis: fleet_core::SystemClock::now_unix_millis(),
            payload: Some(wire::frame::Payload::Command(command)),
        };
        if entry.outbound.send(frame).await.is_err() {
            return Err(DispatchError::Disconnected {
                machine_id: machine_id.to_owned(),
            });
        }
        let outcome = result_rx.await;
        drop(slot);
        // A dropped waiter means the session loop ended: the node is gone.
        outcome.map_err(|_| DispatchError::Disconnected {
            machine_id: machine_id.to_owned(),
        })
    }
}

/// One claimed in-flight slot and its waiter. Dropping it gives both back to
/// the session they were taken from, however the dispatch ends: a result, a
/// refusal, or a caller that stopped waiting. A newer session of the same
/// machine is never touched.
struct DispatchSlot {
    entry: Arc<SessionEntry>,
    operation_id: String,
}

impl Drop for DispatchSlot {
    fn drop(&mut self) {
        self.entry
            .pending
            .lock()
            .expect("uncontended")
            .remove(&self.operation_id);
        self.entry.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Why a dispatch did not happen or did not finish. None of these is a
/// secret; they are operation-error material verbatim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DispatchError {
    /// No live gateway session for the machine.
    Offline {
        /// The machine that was unreachable.
        machine_id: String,
    },
    /// The node is at its in-flight bound.
    Backpressure {
        /// The bound that refused the dispatch.
        limit: u32,
    },
    /// A dispatch for this operation is already outstanding.
    Duplicate {
        /// The operation dispatched twice.
        operation_id: String,
    },
    /// The session ended before the result came back.
    Disconnected {
        /// The machine that went away.
        machine_id: String,
    },
    /// The result did not arrive within the dispatch timeout.
    Timeout {
        /// The operation whose result never came.
        operation_id: String,
    },
}

impl std::fmt::Display for DispatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Offline { machine_id } => {
                write!(f, "the node for machine {machine_id} is not connected")
            }
            Self::Backpressure { limit } => {
                write!(f, "the node is at its in-flight command limit ({limit})")
            }
            Self::Duplicate { operation_id } => {
                write!(f, "operation {operation_id} is already dispatched")
            }
            Self::Disconnected { machine_id } => write!(
                f,
                "the node for machine {machine_id} disconnected before the result; its state is unknown"
            ),
            Self::Timeout { operation_id } => {
                write!(f, "operation {operation_id} produced no result in time")
            }
        }
    }
}

impl std::error::Error for DispatchError {}

/// The operation executor for node-backed kinds: dispatch through the
/// gateway and map the node's result onto the operation's terminal state.
///
/// The timeout story follows the operation, not the executor: an operation
/// with a deadline awaits exactly that long; one without gets
/// [`DEFAULT_DISPATCH_TIMEOUT_MILLIS`]. The worker's own deadline sweep
/// remains the backstop for anything that outlives both.
#[derive(Debug)]
pub struct NodeCommandExecutor {
    gateway: Arc<GatewayService>,
    machines: Arc<dyn fleet_application::machine::MachinePort>,
    fallback: Arc<dyn fleet_application::worker::OperationExecutor>,
    setup_hook: Option<Arc<dyn MachineSetupPort>>,
}

/// The default await for node results when the operation carries no
/// deadline: two minutes covers a slow LAN node with margin.
pub const DEFAULT_DISPATCH_TIMEOUT_MILLIS: i64 = 120_000;

/// The age of a node's facts from which the next inventory is a full one.
const DELTA_MAX_FACT_AGE_MILLIS: i64 = 60 * 60 * 1000;

impl NodeCommandExecutor {
    /// Composes the executor: node kinds here, everything else through the
    /// fallback (the SSH executor).
    #[must_use]
    pub fn new(
        gateway: Arc<GatewayService>,
        machines: Arc<dyn fleet_application::machine::MachinePort>,
        fallback: Arc<dyn fleet_application::worker::OperationExecutor>,
    ) -> Self {
        Self {
            gateway,
            machines,
            fallback,
            setup_hook: None,
        }
    }

    /// Runs `hook` after the inventory of a Windows machine Fleet reaches
    /// only through its node (ADR 0022). Such a machine has no install or
    /// onboarding operation on the controller, so its first inventory, which
    /// says what it is, is where Fleet can set it up.
    #[must_use]
    pub fn with_setup_hook(mut self, hook: Arc<dyn MachineSetupPort>) -> Self {
        self.setup_hook = Some(hook);
        self
    }

    /// The setup follow-up of an ingested inventory, or `None` when the
    /// machine is set up another way. Never fails the inventory. The hook
    /// queues only while Skills Manager was never observed on the machine
    /// ([`SetupKind::Upgrade`]), so later inventories change nothing.
    async fn setup_follow_up(
        &self,
        operation: &fleet_application::operation::Operation,
        machine_id: &str,
    ) -> Option<SetupFollowUp> {
        let machine = match self.machines.get(machine_id).await {
            Ok(machine) => machine,
            Err(failure) => {
                eprintln!("inventory {}: no setup follow-up: {failure}", operation.id);
                return None;
            }
        };
        let windows = machine.capabilities.iter().any(|fact| {
            fact.namespace == "os"
                && fact.name == "family"
                && fact
                    .value
                    .as_deref()
                    .is_some_and(|family| family.eq_ignore_ascii_case("windows"))
        });
        let mut node = None;
        for endpoint in &machine.endpoints {
            match endpoint.kind {
                fleet_core::EndpointKind::Ssh => return None,
                fleet_core::EndpointKind::Fleetd => node = Some(endpoint),
            }
        }
        let endpoint = node.filter(|_| windows)?;
        let Some(hook) = &self.setup_hook else {
            return Some(SetupFollowUp::Disabled);
        };
        let setup = MachineSetup {
            machine_id: machine_id.to_owned(),
            endpoint_id: endpoint.id.clone(),
            // A node endpoint needs no SSH authentication; the field is part
            // of every skills payload.
            auth: fleet_application::onboarding::OnboardAuth::Agent,
            trigger: operation.id.clone(),
            correlation_id: Some(
                operation
                    .correlation_id
                    .clone()
                    .unwrap_or_else(|| operation.id.clone()),
            ),
            kind: SetupKind::Upgrade,
        };
        let outcome = tokio::time::timeout(
            crate::install::SETUP_HOOK_TIMEOUT,
            hook.machine_set_up(
                &fleet_auth::LanAllowAllAuthorizer,
                fleet_auth::LAN_PRINCIPAL_ID,
                &setup,
            ),
        )
        .await
        .unwrap_or_else(|_| SetupFollowUp::Failed {
            reason: "the Skills Manager follow-up timed out".to_owned(),
        });
        if let SetupFollowUp::Failed { reason } = &outcome {
            eprintln!(
                "inventory {}: the setup follow-up was not queued: {reason}",
                operation.id
            );
        }
        Some(outcome.public())
    }

    /// The operation's dispatch deadline in Unix milliseconds.
    fn deadline_for(operation: &fleet_application::operation::Operation) -> i64 {
        operation.deadline_at.unwrap_or_else(|| {
            fleet_core::SystemClock::now_unix_millis() + DEFAULT_DISPATCH_TIMEOUT_MILLIS
        })
    }
}

#[async_trait::async_trait]
impl fleet_application::worker::OperationExecutor for NodeCommandExecutor {
    async fn execute(
        &self,
        operations: &fleet_application::operation::Operations,
        operation: &fleet_application::operation::Operation,
    ) -> Result<(), String> {
        match operation.kind.as_str() {
            "node.noop" | "node.diagnostic" => self.execute_node(operations, operation).await,
            "node.inventory" => self.execute_inventory(operations, operation).await,
            _ => self.fallback.execute(operations, operation).await,
        }
    }
}

impl NodeCommandExecutor {
    /// Dispatches one node command and drives the operation to a terminal
    /// state from the node's result.
    async fn execute_node(
        &self,
        operations: &fleet_application::operation::Operations,
        operation: &fleet_application::operation::Operation,
    ) -> Result<(), String> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct NodePayload {
            machine_id: String,
        }
        let payload: NodePayload = serde_json::from_str(
            operation
                .payload_json
                .as_deref()
                .ok_or("the operation carries no payload")?,
        )
        .map_err(|error| format!("the payload is not a valid node dispatch: {error}"))?;
        if payload.machine_id.is_empty() || payload.machine_id.len() > 64 {
            return Err("the payload's machine id is malformed".to_owned());
        }

        let deadline = Self::deadline_for(operation);
        let remaining = deadline - fleet_core::SystemClock::now_unix_millis();
        if remaining <= 0 {
            return complete(operations, &operation.id, "timed_out", None, None).await;
        }
        operations
            .record_progress(
                &operation.id,
                Some(0),
                Some(1),
                Some(&format!("dispatched to machine {}", payload.machine_id)),
            )
            .await
            .map_err(|error| error.to_string())?;

        let command = wire::Command {
            operation_id: operation.id.clone(),
            kind: operation.kind.clone(),
            kind_schema_version: 1,
            deadline_unix_millis: deadline,
            idempotency_key: operation.idempotency_key.clone().unwrap_or_default(),
            authorization_digest: String::new(),
            max_output_bytes: MAX_RESULT_PAYLOAD_BYTES,
            cancellation: wire::CancellationPolicy::BestEffort as i32,
            payload: Vec::new(),
        };
        let dispatch = self.gateway.dispatch(&payload.machine_id, command);
        let outcome = match tokio::time::timeout(
            std::time::Duration::from_millis(u64::try_from(remaining).unwrap_or(u64::MAX)),
            dispatch,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => Err(DispatchError::Timeout {
                operation_id: operation.id.clone(),
            }),
        };

        match outcome {
            Ok(result) => {
                // Cut here (not only in the blanket scrub below) so the
                // stored result says honestly that the output was cut.
                let (payload_text, payload_cut) = fleet_core::scrub_and_bound_with(
                    &String::from_utf8_lossy(&result.payload),
                    false,
                    str::to_owned,
                );
                // The node's payload and fault message are node-supplied
                // text: scrub and bound every string before it is stored.
                let mut result_value = serde_json::json!({
                    "status": wire::ResultStatus::try_from(result.status)
                        .map(fleet_result_status_name)
                        .unwrap_or_else(|_| "failed".to_owned()),
                    "exitCode": result.exit_code,
                    "outputTruncated": result.output_truncated || payload_cut,
                    "durationMillis": result.duration_millis,
                    "stopped": result.stopped,
                    "fault": result.fault.as_ref().map(|fault| serde_json::json!({
                        "code": fault.code,
                        "message": fault.message,
                    })),
                    "payload": payload_text,
                });
                fleet_core::redact_json_strings(&mut result_value);
                let result_json = result_value.to_string();
                let state = match wire::ResultStatus::try_from(result.status) {
                    Ok(wire::ResultStatus::Succeeded) => "succeeded",
                    Ok(wire::ResultStatus::Cancelled) => "cancelled",
                    Ok(wire::ResultStatus::TimedOut) => "timed_out",
                    _ => "failed",
                };
                if state == "failed" {
                    complete(operations, &operation.id, state, None, Some(&result_json)).await
                } else {
                    complete(operations, &operation.id, state, Some(&result_json), None).await
                }
            }
            Err(DispatchError::Offline { machine_id }) => Err(format!(
                "the node for machine {machine_id} is not connected;                  create a new operation once it reconnects"
            )),
            Err(DispatchError::Backpressure { limit }) => Err(format!(
                "the node is at its in-flight command limit ({limit}); retry later"
            )),
            Err(DispatchError::Duplicate { operation_id }) => Err(format!(
                "operation {operation_id} is already dispatched; a duplicate dispatch is refused"
            )),
            Err(DispatchError::Disconnected { machine_id }) => Err(format!(
                "the node for machine {machine_id} disconnected before the result;                  its state is unknown and the operation failed without evidence of execution"
            )),
            Err(DispatchError::Timeout { .. }) => {
                complete(operations, &operation.id, "timed_out", None, None).await
            }
        }
    }
}

impl NodeCommandExecutor {
    /// Dispatches an inventory collection and ingests the node's report:
    /// capability facts upsert with provenance, and the whole report lands
    /// as the machine's newest snapshot. Observations are recorded data —
    /// no per-snapshot audit event; the operation's own audit intent is the
    /// trace, so volatile collections cannot flood the ledger.
    /// Whether a delta is not enough: it leaves unchanged facts out, so they
    /// keep their old observation time and would age to stale on a machine
    /// that was just looked at.
    async fn needs_full_inventory(&self, machine_id: &str) -> Result<bool, String> {
        let machine = self
            .machines
            .get(machine_id)
            .await
            .map_err(|failure| format!("the machine is unreadable: {failure}"))?;
        let oldest = fleet_core::SystemClock::now_unix_millis() - DELTA_MAX_FACT_AGE_MILLIS;
        Ok(machine.capabilities.iter().any(|fact| {
            fact.source.starts_with("fleetd/") && fact.observed_at.unix_millis() < oldest
        }))
    }

    async fn execute_inventory(
        &self,
        operations: &fleet_application::operation::Operations,
        operation: &fleet_application::operation::Operation,
    ) -> Result<(), String> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct InventoryPayload {
            machine_id: String,
            /// The revision the controller believes the node is on; a
            /// mismatch or absence asks for a full snapshot.
            expected_revision: Option<u64>,
        }
        let payload: InventoryPayload = serde_json::from_str(
            operation
                .payload_json
                .as_deref()
                .ok_or("the operation carries no payload")?,
        )
        .map_err(|error| format!("the payload is not a valid inventory dispatch: {error}"))?;
        if payload.machine_id.is_empty() || payload.machine_id.len() > 64 {
            return Err("the payload's machine id is malformed".to_owned());
        }

        let deadline = Self::deadline_for(operation);
        let remaining = deadline - fleet_core::SystemClock::now_unix_millis();
        if remaining <= 0 {
            return complete(operations, &operation.id, "timed_out", None, None).await;
        }
        operations
            .record_progress(
                &operation.id,
                Some(0),
                Some(1),
                Some(&format!("collecting inventory on {}", payload.machine_id)),
            )
            .await
            .map_err(|error| error.to_string())?;

        // The revision the controller last ingested decides delta versus
        // full snapshot: agreement produces a delta, drift produces the
        // full snapshot the gap rule demands.
        let expected_revision = match payload.expected_revision {
            Some(explicit) => Some(explicit),
            None if self.needs_full_inventory(&payload.machine_id).await? => None,
            None => self
                .machines
                .latest_inventory_revision(&payload.machine_id)
                .await
                .map_err(|failure| {
                    format!("the last inventory revision is unreadable: {failure}")
                })?,
        };
        let command = wire::Command {
            operation_id: operation.id.clone(),
            kind: operation.kind.clone(),
            kind_schema_version: 1,
            deadline_unix_millis: deadline,
            idempotency_key: operation.idempotency_key.clone().unwrap_or_default(),
            authorization_digest: String::new(),
            max_output_bytes: MAX_RESULT_PAYLOAD_BYTES,
            cancellation: wire::CancellationPolicy::BestEffort as i32,
            payload: serde_json::to_vec(&serde_json::json!({
                "expectedRevision": expected_revision,
            }))
            .unwrap_or_default(),
        };
        let dispatch = self.gateway.dispatch(&payload.machine_id, command);
        let outcome = match tokio::time::timeout(
            std::time::Duration::from_millis(u64::try_from(remaining).unwrap_or(u64::MAX)),
            dispatch,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => Err(DispatchError::Timeout {
                operation_id: operation.id.clone(),
            }),
        };

        let result = outcome.map_err(|error| error.to_string())?;
        if wire::ResultStatus::try_from(result.status)
            .map(|status| status != wire::ResultStatus::Succeeded)
            .unwrap_or(true)
        {
            let error_json = serde_json::json!({
                "reason": "inventory_refused",
                "detail": fleet_core::scrub_failure_detail(&String::from_utf8_lossy(&result.payload)),
            })
            .to_string();
            return complete(operations, &operation.id, "failed", None, Some(&error_json)).await;
        }
        let ingested =
            ingest_inventory_report(self.machines.as_ref(), &payload.machine_id, &result.payload)
                .await?;
        let report = &ingested.report;
        let facts = ingested.facts;

        // The operation result is small and fixed-shape: the mode is one of
        // two words, the revision a number, and a handful of probe errors
        // with short redacted strings. The full report is in the snapshot.
        let mode = match report["mode"].as_str() {
            Some(mode @ ("full" | "delta")) => serde_json::json!(mode),
            _ => serde_json::Value::Null,
        };
        let short = |value: &serde_json::Value| -> serde_json::Value {
            value.as_str().map_or(serde_json::Value::Null, |text| {
                text.chars()
                    .take(ECHOED_PROBE_ERROR_CHARS)
                    .collect::<String>()
                    .into()
            })
        };
        let probe_errors: Vec<serde_json::Value> = report["probeErrors"]
            .as_array()
            .map(|errors| {
                errors
                    .iter()
                    .take(MAX_ECHOED_PROBE_ERRORS)
                    .map(|error| {
                        serde_json::json!({
                            "probe": short(&error["probe"]),
                            "detail": short(&error["detail"]),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut result_json = serde_json::json!({
            "mode": mode,
            "revision": report["revision"].as_u64(),
            "facts": facts,
            "probeErrors": probe_errors,
        });
        if let Some(outcome) = self.setup_follow_up(operation, &payload.machine_id).await {
            result_json["skillsManager"] = serde_json::to_value(outcome).unwrap_or_default();
        }
        let result_json = result_json.to_string();
        complete(
            operations,
            &operation.id,
            "succeeded",
            Some(&result_json),
            None,
        )
        .await
    }
}

/// The most a node's inventory report may weigh as received, as stored
/// (after redaction), and in facts. Matches the use case's snapshot bound.
const MAX_REPORT_BYTES: usize = 256 * 1024;
const MAX_SNAPSHOT_BYTES: usize = 64 * 1024;
const MAX_REPORT_FACTS: usize = fleet_core::MAX_CAPABILITY_FACTS;
/// How many of a report's probe errors the operation result echoes.
const MAX_ECHOED_PROBE_ERRORS: usize = 8;
/// How much of each echoed probe error string is kept.
const ECHOED_PROBE_ERROR_CHARS: usize = 200;

/// What one ingested report stores and may echo: its redacted form.
pub(crate) struct IngestedReport {
    /// How many facts were recorded.
    pub(crate) facts: usize,
    /// The report with every string scrubbed and bounded.
    pub(crate) report: serde_json::Value,
}

/// Ingests one node inventory report: bounds its size, validates the
/// envelope, scrubs and bounds every node-supplied string (facts, source,
/// probe errors), then records the capability facts and the snapshot with
/// fleetd provenance. Shared by the `node.inventory` operation executor and
/// the install workflow's verification, so both ingest identically.
pub(crate) async fn ingest_inventory_report(
    machines: &dyn fleet_application::machine::MachinePort,
    machine_id: &str,
    report_payload: &[u8],
) -> Result<IngestedReport, String> {
    if report_payload.len() > MAX_REPORT_BYTES {
        return Err(format!(
            "the inventory report exceeds {} KiB",
            MAX_REPORT_BYTES / 1024
        ));
    }
    let mut report: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(report_payload))
            .map_err(|error| format!("the inventory report is not JSON: {error}"))?;
    if report["schemaVersion"].as_u64() != Some(1) {
        return Err("the inventory report does not carry schema version 1".to_owned());
    }
    // Node text is untrusted data: scrub before anything is parsed out of
    // it or stored, so a credential-shaped fact value never reaches storage.
    fleet_core::redact_json_strings(&mut report);
    let mut facts: Vec<fleet_core::CapabilityFact> =
        serde_json::from_value(report["facts"].clone())
            .map_err(|_| "the inventory report's facts are malformed".to_owned())?;
    if facts.len() > MAX_REPORT_FACTS {
        return Err("the inventory report carries too many facts".to_owned());
    }
    for fact in &facts {
        fact.validate()
            .map_err(|detail| format!("the inventory report has a malformed fact: {detail}"))?;
    }
    // A node-supplied observation time is a claim, not a fact: one in the
    // future would never age to stale, and a zero, negative or absurd one
    // would overflow the staleness arithmetic, so each is replaced by the
    // controller's clock (the SSH provider's rule), in both the recorded
    // facts and the stored snapshot.
    let now = fleet_core::SystemClock::now_unix_millis();
    let mut clamped = false;
    for fact in &mut facts {
        if fact.observed_at.unix_millis() <= 0 || fact.observed_at.unix_millis() > now {
            fact.observed_at = fleet_core::Timestamp::from_unix_millis(now);
            clamped = true;
        }
    }
    if clamped {
        report["facts"] = serde_json::to_value(&facts)
            .map_err(|error| format!("the report does not serialize: {error}"))?;
    }
    let snapshot = serde_json::to_string(&report)
        .map_err(|error| format!("the report does not serialize: {error}"))?;
    if snapshot.len() > MAX_SNAPSHOT_BYTES {
        return Err(format!(
            "the inventory report exceeds {} KiB once redacted",
            MAX_SNAPSHOT_BYTES / 1024
        ));
    }

    // Provenance: what observed it, when, at which schema version.
    let observed_at = now;
    machines
        .record_capabilities(machine_id, &facts)
        .await
        .map_err(|failure| format!("the facts could not be recorded: {failure}"))?;
    machines
        .record_snapshot(
            machine_id,
            &format!("fleetd/{}", env!("CARGO_PKG_VERSION")),
            &snapshot,
            observed_at,
        )
        .await
        .map_err(|failure| format!("the snapshot could not be recorded: {failure}"))?;
    Ok(IngestedReport {
        facts: facts.len(),
        report,
    })
}

fn fleet_result_status_name(status: wire::ResultStatus) -> String {
    match status {
        wire::ResultStatus::Succeeded => "succeeded".to_owned(),
        wire::ResultStatus::Failed => "failed".to_owned(),
        wire::ResultStatus::Cancelled => "cancelled".to_owned(),
        wire::ResultStatus::TimedOut => "timed_out".to_owned(),
        wire::ResultStatus::Rejected => "rejected".to_owned(),
        _ => "failed".to_owned(),
    }
}

async fn complete(
    operations: &fleet_application::operation::Operations,
    id: &str,
    state: &str,
    result_json: Option<&str>,
    error_json: Option<&str>,
) -> Result<(), String> {
    operations
        .complete(id, state, result_json, error_json)
        .await
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// The node-surface router fragment carrying the gateway route. The
/// controller merges this with `fleet_api::node::node_router` at
/// `/api/node/v1` so both share one nest.
pub fn gateway_router(service: Arc<GatewayService>) -> axum::Router {
    axum::Router::new()
        .route("/connect", axum::routing::get(GatewayService::connect))
        .with_state(service)
}

fn correlation() -> CorrelationId {
    CorrelationId::try_from(Uuid::now_v7()).expect("now_v7 identifiers are version 7")
}

/// Reads one binary frame, treating any close, error, or undecodable frame
/// as session end.
async fn receive_frame(
    receiver: &mut SplitStream<WebSocket>,
    machine_id: &str,
) -> Option<wire::Frame> {
    loop {
        match receiver.next().await {
            Some(Ok(WsMessage::Binary(bytes))) => {
                return match decode_frame(&bytes) {
                    Ok(frame) => Some(frame),
                    Err(fault) => {
                        eprintln!(
                            "node gateway: machine {machine_id} sent an undecodable frame: {}",
                            fault.message()
                        );
                        return None;
                    }
                };
            }
            Some(Ok(WsMessage::Close(_))) | None => return None,
            Some(Ok(_)) => continue,
            Some(Err(error)) => {
                eprintln!("node gateway: machine {machine_id} transport error: {error}");
                return None;
            }
        }
    }
}

async fn send_frame(sender: &mut SplitSink<WebSocket, WsMessage>, frame: wire::Frame) -> bool {
    match encode_frame(&frame) {
        Ok(bytes) => sender.send(WsMessage::Binary(bytes.into())).await.is_ok(),
        Err(fault) => {
            eprintln!("node gateway: cannot encode a frame: {}", fault.message());
            false
        }
    }
}

async fn send_fault(sender: &mut SplitSink<WebSocket, WsMessage>, fault: ProtocolFault) {
    let frame = wire::Frame {
        message_id: Uuid::now_v7().to_string(),
        correlation_id: String::new(),
        sent_at_unix_millis: fleet_core::SystemClock::now_unix_millis(),
        payload: Some(wire::frame::Payload::Fault(fault.to_wire())),
    };
    let _ = send_frame(sender, frame).await;
    let _ = sender.close().await;
}

#[cfg(test)]
mod ingest_tests {
    use super::{MAX_REPORT_BYTES, ingest_inventory_report};
    use fleet_application::machine::{MachinePort, NewEndpoint, RegisterMachine};
    use fleet_core::EndpointKind;
    use fleet_storage_sqlite::{MachineRepository, Store};

    async fn machine() -> (
        tempfile::TempDir,
        sqlx::SqlitePool,
        MachineRepository,
        String,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("fleet.db")).await.unwrap();
        let pool = store.pool().clone();
        std::mem::forget(store);
        let repository = MachineRepository::new(pool.clone());
        let machine = repository
            .register(&RegisterMachine {
                name: "ingest-target".to_owned(),
                description: String::new(),
                endpoints: vec![NewEndpoint {
                    kind: EndpointKind::Fleetd,
                    reference: "node-ingest".to_owned(),
                }],
                tags: vec![],
                groups: vec![],
            })
            .await
            .unwrap();
        (dir, pool, repository, machine.id)
    }

    fn report(facts: &[serde_json::Value], extra: serde_json::Value) -> Vec<u8> {
        let mut report = serde_json::json!({
            "schemaVersion": 1,
            "mode": "full",
            "revision": 1,
            "facts": facts,
        });
        for (key, value) in extra.as_object().unwrap() {
            report[key] = value.clone();
        }
        report.to_string().into_bytes()
    }

    fn fact(name: &str, value: &str) -> serde_json::Value {
        serde_json::json!({
            "namespace": "git",
            "name": name,
            "value": value,
            "status": "known",
            "observedAt": 1_800_000_000_000_i64,
            "source": "fleetd/1",
        })
    }

    #[tokio::test]
    async fn credential_shaped_fact_values_and_probe_errors_are_never_stored() {
        let (_dir, pool, repository, id) = machine().await;
        let payload = report(
            &[
                fact("remote", "https://user:hunter2pw@host.invalid/repo.git"),
                fact(
                    "proxy",
                    "http_proxy=http://user:hunter2pw@proxy.invalid:3128 token=fake-token-value",
                ),
                fact("huge", &"x".repeat(10_000)),
            ],
            serde_json::json!({
                "probeErrors": [{ "probe": "git", "detail": "Authorization: Bearer fake-bearer-value" }],
            }),
        );
        let ingested = ingest_inventory_report(&repository, &id, &payload)
            .await
            .unwrap();
        assert_eq!(ingested.facts, 3);
        assert!(!ingested.report.to_string().contains("fake-bearer"));
        let stored: Vec<(String,)> = sqlx::query_as(
            "SELECT value FROM machine_capabilities WHERE machine_id = ?1 AND value IS NOT NULL",
        )
        .bind(&id)
        .fetch_all(&pool)
        .await
        .unwrap();
        let snapshot: String = sqlx::query_scalar(
            "SELECT payload_json FROM inventory_snapshots WHERE machine_id = ?1",
        )
        .bind(&id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let everything = format!("{stored:?} {snapshot}");
        for leaked in ["hunter2", "fake-token", "fake-bearer"] {
            assert!(
                !everything.contains(leaked),
                "{leaked} stored: {everything}"
            );
        }
        assert!(stored.iter().all(|(value,)| value.len() <= 3_010));
        assert!(snapshot.len() <= 64 * 1024);
    }

    #[tokio::test]
    async fn an_oversized_report_or_too_many_facts_is_rejected_before_storing() {
        let (_dir, pool, repository, id) = machine().await;
        let huge = report(
            &[],
            serde_json::json!({ "pad": "y ".repeat(MAX_REPORT_BYTES) }),
        );
        let error = ingest_inventory_report(&repository, &id, &huge)
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(error.contains("exceeds"), "{error}");

        let many: Vec<_> = (0..300).map(|n| fact(&format!("f{n}"), "v")).collect();
        let error =
            ingest_inventory_report(&repository, &id, &report(&many, serde_json::json!({})))
                .await
                .map(|_| ())
                .unwrap_err();
        assert!(error.contains("too many"), "{error}");

        // Redacted size still over the snapshot bound: many 3000-byte values.
        let bulky: Vec<_> = (0..40)
            .map(|n| fact(&format!("b{n}"), &"z".repeat(3_000)))
            .collect();
        let error =
            ingest_inventory_report(&repository, &id, &report(&bulky, serde_json::json!({})))
                .await
                .map(|_| ())
                .unwrap_err();
        assert!(error.contains("once redacted"), "{error}");
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM inventory_snapshots")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 0, "nothing is stored for a rejected report");
    }

    #[tokio::test]
    async fn the_fact_cap_accepts_256_and_rejects_257() {
        let (_dir, _pool, repository, id) = machine().await;
        let at_cap: Vec<_> = (0..fleet_core::MAX_CAPABILITY_FACTS)
            .map(|n| fact(&format!("f{n}"), "v"))
            .collect();
        let ingested =
            ingest_inventory_report(&repository, &id, &report(&at_cap, serde_json::json!({})))
                .await
                .unwrap();
        assert_eq!(ingested.facts, fleet_core::MAX_CAPABILITY_FACTS);
        let over: Vec<_> = (0..=fleet_core::MAX_CAPABILITY_FACTS)
            .map(|n| fact(&format!("f{n}"), "v"))
            .collect();
        let error =
            ingest_inventory_report(&repository, &id, &report(&over, serde_json::json!({})))
                .await
                .map(|_| ())
                .unwrap_err();
        assert!(error.contains("too many"), "{error}");
    }

    #[tokio::test]
    async fn a_future_observation_time_is_clamped_to_the_controllers_clock() {
        let (_dir, pool, repository, id) = machine().await;
        let now = fleet_core::SystemClock::now_unix_millis();
        let mut future = fact("future", "v");
        future["observedAt"] = serde_json::json!(now + 365 * 24 * 3_600_000);
        let mut past = fact("past", "v");
        past["observedAt"] = serde_json::json!(1_000_i64);
        let mut facts = vec![future, past];
        for (name, at) in [("zero", 0_i64), ("negative", -5), ("minimum", i64::MIN)] {
            let mut bad = fact(name, "v");
            bad["observedAt"] = serde_json::json!(at);
            facts.push(bad);
        }
        ingest_inventory_report(&repository, &id, &report(&facts, serde_json::json!({})))
            .await
            .unwrap();
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT name, observed_at FROM machine_capabilities WHERE machine_id = ?1 ORDER BY name",
        )
        .bind(&id)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 5, "{rows:?}");
        let after = fleet_core::SystemClock::now_unix_millis();
        for (name, at) in &rows {
            if name == "past" {
                assert_eq!(*at, 1_000, "a positive past time is left alone");
            } else {
                assert!((now..=after).contains(at), "{name} not clamped: {rows:?}");
            }
        }
        let snapshot: String = sqlx::query_scalar(
            "SELECT payload_json FROM inventory_snapshots WHERE machine_id = ?1",
        )
        .bind(&id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            !snapshot.contains(&(now + 365 * 24 * 3_600_000).to_string()),
            "{snapshot}"
        );
    }
}
