//! End-to-end skills operations against a real sshd (FM-302): the probe
//! against a stub CLI, deploy/undeploy argument flow, the absent-CLI
//! honest answer, checksum-verified install, and redaction.

use fleet_application::machine::{MachinePort, NewEndpoint, RegisterMachine};
use fleet_application::operation::Operations;
use fleet_provider_ssh::ExecutionLimiter;
use fleet_storage_sqlite::{AuditSink, MachineRepository, OperationRepository, Store};
use sqlx::SqlitePool;
use std::time::Duration;

use std::process::Command;
mod common;
use common::{TestSshd, start_sshd, start_sshd_with_home, start_sshd_with_home_logged, whoami};

/// The composed fixture: store, operations, skills executor, and a
/// verified endpoint.
struct Fixture {
    _dir: tempfile::TempDir,
    operations: Operations,
    executor: fleet_controller::skills::SkillsExecutor,
    snapshots: std::sync::Arc<fleet_storage_sqlite::SkillsRepository>,
    pool: SqlitePool,
    machine_id: String,
    endpoint_id: String,
    identity_file: String,
}

async fn compose(sshd: &TestSshd) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("fleet.db")).await.unwrap();
    let pool: SqlitePool = store.pool().clone();
    std::mem::forget(store);
    let machines = MachineRepository::new(pool.clone());
    let machine = machines
        .register(&RegisterMachine {
            name: "box".to_owned(),
            description: String::new(),
            endpoints: vec![NewEndpoint {
                kind: fleet_core::EndpointKind::Ssh,
                reference: format!("{}@127.0.0.1:{}", whoami(), sshd.port),
            }],
            tags: vec![],
            groups: vec![],
        })
        .await
        .unwrap();
    let endpoint_id = machine.endpoints[0].id.clone();

    let provider = fleet_provider_ssh::SshProvider::new(dir.path().join("ssh")).unwrap();
    let observation = provider
        .probe_host_key("127.0.0.1", sshd.port, Duration::from_secs(10))
        .unwrap();
    provider.pin(&observation).unwrap();
    machines
        .confirm_fingerprint(&endpoint_id, &observation.fingerprint, 0)
        .await
        .unwrap();

    let executor_machines: std::sync::Arc<dyn MachinePort> =
        std::sync::Arc::new(MachineRepository::new(pool.clone()));
    let snapshots = std::sync::Arc::new(fleet_storage_sqlite::SkillsRepository::new(pool.clone()));
    let executor = fleet_controller::skills::SkillsExecutor::new(
        executor_machines,
        dir.path().join("ssh"),
        ExecutionLimiter::new(4),
    )
    .with_snapshot_port(snapshots.clone())
    .with_catalog_installs(snapshots.clone())
    .with_catalog_port(std::sync::Arc::new(
        fleet_storage_sqlite::SkillCatalogRepository::new(pool.clone()),
    ));
    let operations = Operations::new_with_events_and_catalog_rollout_targets(
        std::sync::Arc::new(OperationRepository::new(pool.clone())),
        std::sync::Arc::new(AuditSink::new(pool.clone())),
        std::sync::Arc::new(fleet_application::events::EventHub::new(16)),
        std::sync::Arc::new(MachineRepository::new(pool.clone())),
    );
    Fixture {
        _dir: dir,
        operations,
        executor,
        snapshots,
        pool,
        machine_id: machine.id,
        endpoint_id,
        identity_file: format!("{}/user_ed25519", sshd.keys_dir.path().display()),
    }
}

impl Fixture {
    fn auth_json(&self) -> serde_json::Value {
        serde_json::json!({"type": "identityFile", "path": self.identity_file})
    }

    async fn run_kind(
        &self,
        kind: &str,
        payload: serde_json::Value,
    ) -> (String, Option<String>, Option<String>) {
        let operation = self
            .operations
            .create(
                &fleet_auth::LanAllowAllAuthorizer,
                "anonymous-lan-admin",
                &fleet_application::operation::NewOperation {
                    kind: kind.to_owned(),
                    idempotency_key: None,
                    deadline_at: None,
                    correlation_id: None,
                    payload_json: Some(payload.to_string()),
                    review_token: None,
                },
            )
            .await
            .unwrap();
        self.operations
            .tick(
                &self.executor,
                "worker-a",
                fleet_core::SystemClock::now_unix_millis(),
                60_000,
            )
            .await
            .unwrap();
        let finished = self
            .operations
            .get(
                &fleet_auth::LanAllowAllAuthorizer,
                "anonymous-lan-admin",
                &operation.id,
            )
            .await
            .unwrap();
        (finished.state, finished.result_json, finished.error_json)
    }
}

/// Installs a stub CLI on the remote PATH: a shell script answering the
/// documented shapes and logging its arguments for assertions.
fn install_stub_cli(home: &str, sha_of_stub: Option<&str>) -> String {
    let bin_dir = format!("{home}/.local/bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let path = format!("{bin_dir}/skills-manager-cli");
    let stub = r#"#!/usr/bin/env bash
echo "$@" >> "$HOME/stub-cli.log"
printf '%q\n' "$@" >> "$HOME/stub-argv.log"
[ "$1" = "--json" ] && shift
[ -e "$HOME/stub-fail-deploy" ] && [ "$1" = skills ] && [ "$2" = deploy ] && { echo "deploy refused" >&2; exit 1; }
case "$1" in
  --version) echo 'skills-manager-cli 1.40.0' ;;
  agents) echo '[{"key":"claude_code","display_name":"Claude Code","installed":true,"skills_dir":"/secret/agent/path","enabled":true,"is_custom":false,"has_path_override":false,"project_relative_skills_dir":".claude/skills","has_project_path_override":false,"category":"coding"}]' ;;
  presets) echo '[{"id":"default","name":"Default","description":"private","icon":"x","sort_order":0,"skill_count":1,"active":true}]' ;;
  skills)
    shift
    case "$1" in
      list)
        deployed=$(cat "$HOME/stub-deployed" 2>/dev/null)
        echo "[{\"id\":\"hello\",\"name\":\"hello\",\"description\":\"private text\",\"path\":\"/secret/skill/path\",\"enabled\":true,\"preset_ids\":[\"default\"],\"deployed_to\":[\"claude_code\"],\"source_ref\":\"private\"}$deployed]"
        ;;
      check) echo '[{"skill_id":"hello","update_status":"update_available","last_check_error":"/secret/error"}]' ;;
      remove)
        if [ "$2" = conflict ]; then echo '{"ok":false,"code":"TARGET_CONFLICT","message":"blocked","error":{"target_conflict":true,"paths":["/tmp/conflict"],"held_back_removals":["managed"]}}'; exit 2; fi
        echo '{"ok":true}'
        ;;
      deploy)
        skill=$2; shift 2
        agents=""
        for agent in "$@"; do
          [ "$agent" = "--agent" ] && continue
          [ -z "$agent" ] && continue
          agents="$agents\"$agent\","
        done
        agents="${agents%,}"
        printf ',{"id":"%s","name":"%s","enabled":true,"preset_ids":[],"deployed_to":[%s]}' "$skill" "$skill" "$agents" > "$HOME/stub-deployed"
        echo "{\"skillId\":\"$skill\",\"deployedTo\":[$agents]}"
        ;;
      undeploy) echo "{\"skillId\":\"$2\",\"deployedTo\":[]}" ;;
    esac
    ;;
esac
exit 0
"#;
    std::fs::write(&path, stub).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    if let Some(expected) = sha_of_stub {
        let digest = Command::new("sha256sum").arg(&path).output().unwrap();
        let actual = String::from_utf8_lossy(&digest.stdout)
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned();
        assert_eq!(actual, expected, "the stub's digest must match the pin");
    }
    path
}

fn sha256_of(path: &str) -> String {
    let output = Command::new("sha256sum").arg(path).output().unwrap();
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn the_probe_answers_presence_version_and_agents() {
    // A private home per test: the stub CLI, its logs and the fail flag
    // never touch the real $HOME or shared /tmp paths.
    let home_dir = tempfile::tempdir().unwrap();
    let sshd = start_sshd_with_home(home_dir.path());
    let fixture = compose(&sshd).await;
    let home = home_dir.path().display().to_string();
    let _path = install_stub_cli(&home, None);

    let payload = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "timeoutSeconds": 30,
    });
    let (state, result, error) = fixture.run_kind("skills.probe", payload).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let result: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(result["snapshotRecorded"], true);
    assert_eq!(result["availability"], "available");
    let encoded = serde_json::to_string(&result).unwrap();
    assert!(!encoded.contains("hello"));
    let snapshot =
        fleet_application::skills::SkillsPort::get(fixture.snapshots.as_ref(), &fixture.machine_id)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(snapshot.cli_version.as_deref(), Some("1.40.0"));
    assert_eq!(
        snapshot.data["skills"][0]["updateStatus"],
        "update_available"
    );
    assert_eq!(snapshot.data["skills"][0]["deployedTo"][0], "claude_code");
    let encoded = serde_json::to_string(&snapshot).unwrap();
    assert!(!encoded.contains("/secret/"));
    assert!(!encoded.contains("private text"));
    assert!(!encoded.contains("private\""));
}

#[tokio::test]
async fn an_absent_cli_answers_honestly() {
    // A private home per test: the stub CLI, its logs and the fail flag
    // never touch the real $HOME or shared /tmp paths.
    let home_dir = tempfile::tempdir().unwrap();
    let sshd = start_sshd_with_home(home_dir.path());
    let fixture = compose(&sshd).await;
    // Run the probe through a shell whose PATH lacks the CLI: use a
    // dedicated stub-free PATH by pointing the probe at a root? The probe
    // scans `command -v`; instead remove the stub if present.
    let home = home_dir.path().display().to_string();
    let _ = std::fs::remove_file(format!("{home}/.local/bin/skills-manager-cli"));

    let payload = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "timeoutSeconds": 30,
    });
    let (state, result, error) = fixture.run_kind("skills.probe", payload).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let result: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(result["snapshotRecorded"], true);
    assert_eq!(result["availability"], "absent");
    let snapshot =
        fleet_application::skills::SkillsPort::get(fixture.snapshots.as_ref(), &fixture.machine_id)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(snapshot.update_check, "unavailable");
}

#[tokio::test]
async fn deploy_reaches_the_stub_with_an_argument_array() {
    // A private home per test: the stub CLI, its logs and the fail flag
    // never touch the real $HOME or shared /tmp paths.
    let home_dir = tempfile::tempdir().unwrap();
    let sshd = start_sshd_with_home(home_dir.path());
    let fixture = compose(&sshd).await;
    let home = home_dir.path().display().to_string();
    let _path = install_stub_cli(&home, None);

    let payload = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "skillId": "db",
        "agents": ["claude_code", "codex"],
        "timeoutSeconds": 30,
    });
    let (state, result, error) = fixture.run_kind("skills.deploy", payload).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let result: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(result["outcome"]["skillId"], "db");
    assert_eq!(
        result["outcome"]["deployedTo"],
        serde_json::json!(["claude_code", "codex"]),
        "each agent arrives as its own --agent pair, not a marker token"
    );

    let log = std::fs::read_to_string(format!("{home}/stub-cli.log")).unwrap();
    assert!(
        log.contains("skills deploy db --agent claude_code --agent codex"),
        "the arguments arrive as an array: {log}"
    );
    assert!(!log.contains("--dry-run"), "a real deploy is not a dry run");
}

#[tokio::test]
async fn install_and_confirmed_remove_use_the_pinned_cli_argv_contract() {
    // A private home per test: the stub CLI, its logs and the fail flag
    // never touch the real $HOME or shared /tmp paths.
    let home_dir = tempfile::tempdir().unwrap();
    let sshd = start_sshd_with_home(home_dir.path());
    let fixture = compose(&sshd).await;
    let home = home_dir.path().display().to_string();
    let _path = install_stub_cli(&home, None);

    let base = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "timeoutSeconds": 30,
    });
    let (state, _, error) = fixture.run_kind("skills.install", base.clone()).await;
    assert_eq!(state, "failed", "a reference is required: {error:?}");
    let mut references_only = base.clone();
    references_only["references"] = serde_json::json!(["org/repo/skill"]);
    let (state, _, error) = fixture.run_kind("skills.install", references_only).await;
    assert_eq!(
        state, "failed",
        "install requires one --reference: {error:?}"
    );
    let mut install = base.clone();
    install["reference"] = serde_json::json!("org/repo/skill one");
    install["git"] = serde_json::json!(true);
    install["name"] = serde_json::json!("Friendly Skill");
    install["syncPreset"] = serde_json::json!("default");
    let (state, _, error) = fixture.run_kind("skills.install", install).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let log = std::fs::read_to_string(format!("{home}/stub-cli.log")).unwrap();
    assert!(
        log.contains(
            "skills install org/repo/skill one --git --name Friendly Skill --sync-preset default"
        ),
        "{log}"
    );
    assert!(
        !log.contains("--yes"),
        "install never receives destructive confirmation: {log}"
    );

    let mut remove = base;
    remove["reference"] = serde_json::json!("skill-id");
    remove["confirm"] = serde_json::json!(true);
    remove["dryRun"] = serde_json::json!(true);
    let (state, _, error) = fixture.run_kind("skills.remove", remove).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let log = std::fs::read_to_string(format!("{home}/stub-cli.log")).unwrap();
    assert!(
        log.contains("skills remove skill-id --yes --dry-run"),
        "{log}"
    );

    let bulk_remove = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "references": ["skill-a", "skill b"],
        "confirm": true,
        "dryRun": true,
        "timeoutSeconds": 30,
    });
    let (state, _, error) = fixture.run_kind("skills.remove", bulk_remove).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let log = std::fs::read_to_string(format!("{home}/stub-cli.log")).unwrap();
    assert!(
        log.contains("skills remove skill-a skill b --yes --dry-run"),
        "{log}"
    );
    let argv = std::fs::read_to_string(format!("{home}/stub-argv.log")).unwrap();
    assert!(
        argv.lines()
            .collect::<Vec<_>>()
            .windows(5)
            .any(|args| { args == ["skills", "remove", "skill-a", "skill\\ b", "--yes"] }),
        "{argv}"
    );

    let adopt = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "path": "/tmp/one",
        "paths": ["/tmp/two"],
        "sourceUrl": "https://example.invalid/org/repo",
        "gitSubpath": "skills/sub",
        "dryRun": true,
        "timeoutSeconds": 30,
    });
    let (state, _, error) = fixture.run_kind("skills.adopt", adopt).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let log = std::fs::read_to_string(format!("{home}/stub-cli.log")).unwrap();
    assert!(
        log.contains("skills adopt /tmp/one /tmp/two --git-url https://example.invalid/org/repo --git-subpath skills/sub --dry-run"),
        "{log}"
    );

    let conflict = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "reference": "conflict",
        "confirm": true,
        "timeoutSeconds": 30,
    });
    let (state, _, error) = fixture.run_kind("skills.remove", conflict).await;
    assert_eq!(state, "failed", "{error:?}");
    let error: serde_json::Value = serde_json::from_str(&error.unwrap()).unwrap();
    assert_eq!(error["reason"], "TARGET_CONFLICT");
    assert_eq!(error["data"]["paths"][0], "/tmp/conflict");
    assert_eq!(error["data"]["held_back_removals"][0], "managed");

    let preset_update = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "reference": "preset",
        "name": "Renamed",
        "description": "Safe text",
        "icon": "book",
        "timeoutSeconds": 30,
    });
    let (state, _, error) = fixture.run_kind("presets.update", preset_update).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let log = std::fs::read_to_string(format!("{home}/stub-cli.log")).unwrap();
    assert!(
        log.contains("presets update preset --name Renamed --description Safe text --icon book"),
        "{log}"
    );
}

#[tokio::test]
async fn a_dry_run_stays_a_dry_run() {
    // A private home per test: the stub CLI, its logs and the fail flag
    // never touch the real $HOME or shared /tmp paths.
    let home_dir = tempfile::tempdir().unwrap();
    let sshd = start_sshd_with_home(home_dir.path());
    let fixture = compose(&sshd).await;
    let home = home_dir.path().display().to_string();
    let _path = install_stub_cli(&home, None);

    let payload = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "skillId": "db",
        "agents": ["claude_code"],
        "dryRun": true,
        "timeoutSeconds": 30,
    });
    let (state, _result, error) = fixture.run_kind("skills.deploy", payload).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let log = std::fs::read_to_string(format!("{home}/stub-cli.log")).unwrap();
    assert!(
        log.contains("--dry-run"),
        "the dry run reaches the CLI: {log}"
    );
}

#[tokio::test]
async fn a_leading_dash_id_is_refused_before_any_ssh_work() {
    let sshd = start_sshd();
    let fixture = compose(&sshd).await;
    let payload = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "skillId": "--flag",
        "agents": ["claude_code"],
        "timeoutSeconds": 10,
    });
    let (state, _result, error) = fixture.run_kind("skills.deploy", payload).await;
    assert_eq!(state, "failed");
    let error = error.expect("the refusal names its reason");
    assert!(error.contains("dash"), "{error}");
}

#[tokio::test]
async fn the_pinned_install_verifies_the_checksum() {
    // A private home per test: the stub CLI, its logs and the fail flag
    // never touch the real $HOME or shared /tmp paths.
    let home_dir = tempfile::tempdir().unwrap();
    let sshd = start_sshd_with_home(home_dir.path());
    let fixture = compose(&sshd).await;
    let home = home_dir.path().display().to_string();
    let _ = std::fs::remove_file(format!("{home}/.local/bin/skills-manager-cli"));
    // The stub serves as the "release artifact" served over a local file
    // URL; its digest pins the install.
    let staged = format!("{home}/release-artifact");
    install_stub_cli(&home, None);
    std::fs::copy(format!("{home}/.local/bin/skills-manager-cli"), &staged).unwrap();
    let digest = sha256_of(&staged);
    // The CLI must be absent for the pinned install to run.
    let _ = std::fs::remove_file(format!("{home}/.local/bin/skills-manager-cli"));

    let payload = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "artifactUrl": format!("file://{staged}"),
        "artifactSha256": digest,
        "timeoutSeconds": 60,
    });
    let (state, result, error) = fixture.run_kind("skills.probe", payload).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let result: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(result["snapshotRecorded"], true);
    assert_eq!(result["availability"], "available");
    assert!(
        std::path::Path::new(&format!("{home}/.local/bin/skills-manager-cli")).is_file(),
        "the binary landed"
    );

    // A mismatched digest refuses loudly.
    let _ = std::fs::remove_file(format!("{home}/.local/bin/skills-manager-cli"));
    let payload = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "artifactUrl": format!("file://{staged}"),
        "artifactSha256": "0".repeat(64),
        "timeoutSeconds": 60,
    });
    let (state, result, error) = fixture.run_kind("skills.probe", payload).await;
    assert_eq!(state, "failed");
    assert!(result.is_none());
    assert!(error.unwrap().contains("checksum did not match"));
    // The staged download beside the destination is gone too.
    let leftovers: Vec<_> = match std::fs::read_dir(format!("{home}/.local/bin")) {
        // A directory that was never created holds nothing.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        entries => entries
            .expect("the bin directory is readable")
            .collect::<Result<_, _>>()
            .expect("every bin entry is readable"),
    };
    assert!(leftovers.is_empty(), "{leftovers:?}");
    let retained =
        fleet_application::skills::SkillsPort::get(fixture.snapshots.as_ref(), &fixture.machine_id)
            .await
            .unwrap()
            .unwrap();
    assert!(matches!(
        retained.availability,
        fleet_application::skills::SkillsAvailability::Available
    ));

    let _ = std::fs::remove_file(&staged);
    let _ = std::fs::remove_file(format!("{home}/.local/bin/skills-manager-cli"));
}

/// A verified asset that cannot run on the machine (e.g. a glibc too old
/// for the Linux build) is never placed: it would shadow a working copy and
/// no later probe would replace it (#600).
#[tokio::test]
async fn a_pinned_binary_that_cannot_run_is_not_installed() {
    let home_dir = tempfile::tempdir().unwrap();
    let sshd = start_sshd_with_home(home_dir.path());
    let fixture = compose(&sshd).await;
    let home = home_dir.path().display().to_string();
    let _ = std::fs::remove_file(format!("{home}/.local/bin/skills-manager-cli"));
    let staged = format!("{home}/unusable-artifact");
    std::fs::write(
        &staged,
        "#!/bin/sh\necho 'version GLIBC_2.34 not found' >&2\nexit 1\n",
    )
    .unwrap();
    let digest = sha256_of(&staged);

    let payload = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "artifactUrl": format!("file://{staged}"),
        "artifactSha256": digest,
        "timeoutSeconds": 60,
    });
    let (state, result, error) = fixture.run_kind("skills.probe", payload).await;
    assert_eq!(state, "failed");
    assert!(result.is_none());
    let error = error.unwrap();
    assert!(error.contains("install_failed"), "{error}");
    assert!(error.contains("does not run on this machine"), "{error}");
    assert!(
        !std::path::Path::new(&format!("{home}/.local/bin/skills-manager-cli")).exists(),
        "nothing is left in ~/.local/bin"
    );
    let leftovers: Vec<_> = match std::fs::read_dir(format!("{home}/.local/bin")) {
        // A directory that was never created holds nothing.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        entries => entries
            .expect("the bin directory is readable")
            .collect::<Result<_, _>>()
            .expect("every bin entry is readable"),
    };
    assert!(leftovers.is_empty(), "{leftovers:?}");
    let _ = std::fs::remove_file(&staged);
}

#[tokio::test]
async fn credential_shaped_cli_output_is_redacted() {
    // A private home per test: the stub CLI, its logs and the fail flag
    // never touch the real $HOME or shared /tmp paths.
    let home_dir = tempfile::tempdir().unwrap();
    let sshd = start_sshd_with_home(home_dir.path());
    let fixture = compose(&sshd).await;
    let home = home_dir.path().display().to_string();
    // A stub that fails with a credential-bearing message.
    let bin_dir = format!("{home}/.local/bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let path = format!("{bin_dir}/skills-manager-cli");
    std::fs::write(
        &path,
        "#!/usr/bin/env bash\ncase \"$1\" in\n  --version) echo \"skills-manager-cli 1.40.0\"; exit 0 ;;\nesac\necho '{\"ok\":false,\"code\":\"TARGET_CONFLICT\",\"message\":\"refused https://user:secret@host.invalid/x\"}' >&2\nexit 2\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let payload = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "skillId": "db",
        "agents": ["claude_code"],
        "timeoutSeconds": 30,
    });
    let (state, _result, error) = fixture.run_kind("skills.deploy", payload).await;
    assert_eq!(state, "failed");
    let error = error.expect("the failure carries a detail");
    assert!(!error.contains("secret"), "{error}");
    assert!(error.contains("***@host.invalid"), "{error}");
    let _ = std::fs::remove_file(&path);
}

/// Seeds the built-in catalog entry and returns its published version id.
async fn builtin_version(fixture: &Fixture) -> String {
    use fleet_application::skill_catalog::SkillCatalogPort as _;
    fleet_controller::builtin_skills::seed_builtin_skills(
        &fixture.pool,
        fleet_core::SystemClock::now_unix_millis(),
    )
    .await
    .unwrap();
    fleet_storage_sqlite::SkillCatalogRepository::new(fixture.pool.clone())
        .get(fleet_core::BUILTIN_FLEET_SKILL_CATALOG_ID)
        .await
        .unwrap()
        .published_from
        .unwrap()
}

#[tokio::test]
async fn a_verified_catalog_rollout_records_the_installed_version_and_a_failed_one_does_not() {
    use fleet_application::catalog_installs::CatalogInstallPort as _;
    // A private home per test: the stub CLI, its logs and the fail flag
    // never touch the real $HOME or shared /tmp paths.
    let home_dir = tempfile::tempdir().unwrap();
    let sshd = start_sshd_with_home(home_dir.path());
    let fixture = compose(&sshd).await;
    let home = home_dir.path().display().to_string();
    let _path = install_stub_cli(&home, None);
    let version = builtin_version(&fixture).await;
    let payload = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "catalogId": "builtin-fleet",
        "versionId": version,
        "agents": ["codex", "claude_code"],
        "timeoutSeconds": 60,
    });

    // The CLI refuses the deploy: nothing verified, nothing recorded.
    std::fs::write(format!("{home}/stub-fail-deploy"), "").unwrap();
    let (state, _, error) = fixture
        .run_kind("skills.catalog-rollout", payload.clone())
        .await;
    std::fs::remove_file(format!("{home}/stub-fail-deploy")).ok();
    assert_eq!(state, "failed", "{error:?}");
    assert!(
        fixture
            .snapshots
            .list_installs(&fixture.machine_id)
            .await
            .unwrap()
            .is_empty()
    );

    // A verified rollout records the version for each explicit agent.
    let (state, _, error) = fixture.run_kind("skills.catalog-rollout", payload).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let recorded = fixture
        .snapshots
        .list_installs(&fixture.machine_id)
        .await
        .unwrap();
    let mut agents: Vec<_> = recorded.iter().map(|i| i.agent.as_str()).collect();
    agents.sort_unstable();
    assert_eq!(agents, ["claude_code", "codex"]);
    assert!(recorded.iter().all(|i| i.version_id == version
        && i.catalog_id == "builtin-fleet"
        && i.skill_name == "fleet"));
    // The inventory was taken after the rollout, so it shows the skill.
    use fleet_application::skills::SkillsPort as _;
    let snapshot = fixture.snapshots.get(&fixture.machine_id).await.unwrap();
    let skills = snapshot.expect("an inventory").data["skills"].clone();
    assert!(
        skills
            .as_array()
            .unwrap()
            .iter()
            .any(|skill| skill["name"] == "fleet"),
        "{skills}"
    );
}

#[tokio::test]
async fn a_failed_rollout_restores_a_regular_file_at_the_staging_target() {
    // The target check allows a user-owned regular file there; a failed
    // rollout must put it back as it was, not delete it.
    let home_dir = tempfile::tempdir().unwrap();
    let sshd = start_sshd_with_home(home_dir.path());
    let fixture = compose(&sshd).await;
    let home = home_dir.path().display().to_string();
    let _path = install_stub_cli(&home, None);
    let version = builtin_version(&fixture).await;
    let parent = format!("{home}/.local/share/fleet/skills");
    std::fs::create_dir_all(&parent).unwrap();
    let target = format!("{parent}/fleet");
    std::fs::write(&target, "keep me").unwrap();
    let payload = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "catalogId": "builtin-fleet",
        "versionId": version,
        "agents": ["codex"],
        "timeoutSeconds": 60,
    });

    std::fs::write(format!("{home}/stub-fail-deploy"), "").unwrap();
    let (state, _, error) = fixture.run_kind("skills.catalog-rollout", payload).await;
    assert_eq!(state, "failed", "{error:?}");
    assert!(
        std::path::Path::new(&target).is_file(),
        "the file is restored"
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep me");
    let mut entries: Vec<_> = std::fs::read_dir(&parent)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    entries.sort_unstable();
    assert_eq!(entries, ["fleet"], "no staging or backup is left");
}

#[tokio::test]
async fn a_probe_prunes_installs_for_skills_no_longer_deployed() {
    use fleet_application::catalog_installs::{CatalogInstall, CatalogInstallPort as _};
    // A private home per test: the stub CLI, its logs and the fail flag
    // never touch the real $HOME or shared /tmp paths.
    let home_dir = tempfile::tempdir().unwrap();
    let sshd = start_sshd_with_home(home_dir.path());
    let fixture = compose(&sshd).await;
    let home = home_dir.path().display().to_string();
    let _path = install_stub_cli(&home, None);
    let install = |skill: &str, agent: &str| CatalogInstall {
        machine_id: fixture.machine_id.clone(),
        catalog_id: format!("catalog-{skill}"),
        version_id: format!("catalog-{skill}@v"),
        agent: agent.to_owned(),
        skill_name: skill.to_owned(),
        installed_at: 1,
    };
    // The stub inventory lists only `hello`, deployed to claude_code.
    fixture
        .snapshots
        .record_installs(&[
            install("hello", "claude_code"),
            install("hello", "codex"),
            install("gone", "claude_code"),
        ])
        .await
        .unwrap();
    let payload = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "timeoutSeconds": 60,
    });
    let (state, _, error) = fixture.run_kind("skills.probe", payload).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let kept = fixture
        .snapshots
        .list_installs(&fixture.machine_id)
        .await
        .unwrap();
    use fleet_application::skills::SkillsPort as _;
    let snapshot = fixture.snapshots.get(&fixture.machine_id).await.unwrap();
    assert_eq!(kept.len(), 1, "{kept:?} {snapshot:?}");
    assert_eq!(
        (kept[0].skill_name.as_str(), kept[0].agent.as_str()),
        ("hello", "claude_code")
    );
}

/// #609: an endpoint recorded as Windows never receives a Bash script. The
/// library and preset kinds (no Windows scripts yet) refuse it, and a value
/// Windows PowerShell 5.1 cannot pass safely to a native program is refused
/// before any session starts: sshd's own log shows no login.
#[tokio::test]
async fn a_windows_endpoint_refuses_what_it_cannot_run_before_any_session() {
    let home_dir = tempfile::tempdir().unwrap();
    let log_dir = tempfile::tempdir().unwrap();
    let sshd_log = log_dir.path().join("sshd.log");
    let sshd = start_sshd_with_home_logged(home_dir.path(), &sshd_log);
    let logins = || {
        std::fs::read_to_string(&sshd_log)
            .unwrap_or_default()
            .matches("Accepted publickey")
            .count()
    };
    let fixture = compose(&sshd).await;
    let home = home_dir.path().display().to_string();
    let _path = install_stub_cli(&home, None);
    let catalog_version = builtin_version(&fixture).await;
    MachineRepository::new(fixture.pool.clone())
        .record_endpoint_os(&fixture.endpoint_id, fleet_core::GuestOs::Windows)
        .await
        .unwrap();
    let base = serde_json::json!({
        "machineId": fixture.machine_id,
        "endpointId": fixture.endpoint_id,
        "auth": fixture.auth_json(),
        "timeoutSeconds": 30,
    });
    let with = |extra: serde_json::Value| {
        let mut payload = base.clone();
        payload
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        payload
    };
    for (kind, payload, reason) in [
        (
            "skills.install",
            with(serde_json::json!({"reference": "org/repo/skill"})),
            "unsupported_guest_os",
        ),
        (
            "presets.deploy",
            with(serde_json::json!({"reference": "default", "agents": ["codex"]})),
            "unsupported_guest_os",
        ),
        (
            "skills.deploy",
            with(serde_json::json!({"skillId": "db", "agents": ["Claude Code"]})),
            "invalid_request",
        ),
        (
            "skills.undeploy",
            with(serde_json::json!({"skillId": "db\"x", "agents": ["codex"]})),
            "invalid_request",
        ),
        (
            "skills.deploy",
            with(
                serde_json::json!({"skillId": "db", "agents": ["codex"], "skillsRoot": "/srv/skills"}),
            ),
            "invalid_request",
        ),
        // A Windows root is refused as unsupported, not failed by the POSIX
        // root check first.
        (
            "skills.undeploy",
            with(
                serde_json::json!({"skillId": "db", "agents": ["codex"], "skillsRoot": "C:\\skills"}),
            ),
            "invalid_request",
        ),
        (
            "skills.install",
            with(serde_json::json!({"reference": "org/repo/skill", "skillsRoot": "C:\\skills"})),
            "unsupported_guest_os",
        ),
        (
            "skills.probe",
            with(serde_json::json!({"skillsRoot": "/srv/skills"})),
            "invalid_request",
        ),
        (
            "skills.probe",
            with(serde_json::json!({
                "artifactUrl": "https://example.invalid/a b.exe",
                "artifactSha256": "0".repeat(64),
            })),
            "invalid_request",
        ),
        // #649: a catalog rollout validates its native arguments before the
        // version gate opens the first session.
        (
            "skills.catalog-rollout",
            with(serde_json::json!({
                "catalogId": "builtin-fleet",
                "versionId": catalog_version,
                "agents": ["Claude Code"],
            })),
            "invalid_request",
        ),
    ] {
        let (state, _, error) = fixture.run_kind(kind, payload).await;
        assert_eq!(state, "failed", "{kind}: {error:?}");
        let error: serde_json::Value = serde_json::from_str(&error.unwrap()).unwrap();
        assert_eq!(error["reason"], reason, "{kind}: {error}");
    }
    assert_eq!(logins(), 0, "no login reached the endpoint");
    assert!(
        !std::path::Path::new(&format!("{home}/stub-cli.log")).exists(),
        "no script reached the endpoint"
    );

    // The log does record logins: the same endpoint recorded as Linux runs
    // the probe, and sshd logs it.
    MachineRepository::new(fixture.pool.clone())
        .record_endpoint_os(&fixture.endpoint_id, fleet_core::GuestOs::Linux)
        .await
        .unwrap();
    let (state, _, error) = fixture.run_kind("skills.probe", base.clone()).await;
    assert_eq!(state, "succeeded", "{error:?}");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while logins() == 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(logins() > 0, "the control login is logged");
}
